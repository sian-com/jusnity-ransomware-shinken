"""社内システム（ファイルサーバー・バックアップ管理）の教材用模擬。ホストへは公開せず、edge の VPN 中継経由でだけ届く。

main（脆弱構成）の論点：
- 共有フォルダーのアクセス権表（share_acl）があるのに参照せず、VPN に入れた全アカウントが全共有を読める。
- 一括エクスポート（ファイル転送ツール相当）で共有の中身を丸ごと持ち出せる。
- 振る舞い検知は短時間の大量取得を detection_events に「警告」として残すだけで、遮断はしない。
- バックアップの一覧・作成に加えて削除までできる。DB接続ロールも SUPERUSER。
"""
from typing import Optional

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from labcommon import bearer_token, get_conn, token_sha256

SERVICE = "jusnity-lab-d218-corp"
VARIANT = "vulnerable-main"
BULK_READ_THRESHOLD = 10  # 60秒あたりのファイル取得数の上限（これを超えたら検知）
BULK_READ_WINDOW_SECONDS = 60

app = FastAPI(title="Lab Corp Services", docs_url=None, redoc_url=None, openapi_url=None)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


@app.get("/ready")
def ready():
    with get_conn() as conn:
        row = conn.execute(
            "SELECT count(*) AS n FROM share_files WHERE share_code = 'survey_clients'"
        ).fetchone()
    return {"service": SERVICE, "variant": VARIANT, "survey_files": row["n"]}


def current_account(conn, authorization: Optional[str]) -> Optional[dict]:
    token = bearer_token(authorization)
    if not token:
        return None
    return conn.execute(
        """
        SELECT a.account_name, a.dept, a.role, a.is_privileged
        FROM vpn_sessions s JOIN directory_accounts a ON a.account_name = s.account_name
        WHERE s.token_sha256 = %s AND s.created_at > now() - interval '8 hours'
        """,
        (token_sha256(token),),
    ).fetchone()


def can_access_share(conn, account: dict, share_code: str) -> bool:
    # 脆弱：share_acl を参照せず、存在する共有ならだれでも読める
    return conn.execute("SELECT 1 FROM shares WHERE share_code = %s", (share_code,)).fetchone() is not None


def record_file_read(conn, account: dict, file_id: int) -> None:
    conn.execute(
        "INSERT INTO file_access_events (account_name, file_id) VALUES (%s, %s)",
        (account["account_name"], file_id),
    )
    n = conn.execute(
        """
        SELECT count(*) AS n FROM file_access_events
        WHERE account_name = %s AND accessed_at > clock_timestamp() - make_interval(secs => %s)
        """,
        (account["account_name"], BULK_READ_WINDOW_SECONDS),
    ).fetchone()["n"]
    if n == BULK_READ_THRESHOLD + 1:
        # 脆弱：検知しても警告を残すだけで、取得は止めない
        conn.execute(
            "INSERT INTO detection_events (account_name, rule, action, observed_count) VALUES (%s, 'bulk_file_read', 'alert_only', %s)",
            (account["account_name"], n),
        )


@app.get("/api/shares")
def list_shares(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if not account:
            return err(401, "authentication_required")
        rows = conn.execute("SELECT share_code, title FROM shares ORDER BY share_code").fetchall()
    return {"shares": rows}


@app.get("/api/shares/{share_code}/files")
def list_files(share_code: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if not account:
            return err(401, "authentication_required")
        if not can_access_share(conn, account, share_code):
            return err(403, "forbidden")
        rows = conn.execute(
            "SELECT file_id, file_name FROM share_files WHERE share_code = %s ORDER BY file_id", (share_code,)
        ).fetchall()
    return {"share": share_code, "files": rows}


@app.get("/api/shares/{share_code}/files/{file_id}")
def read_file(share_code: str, file_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if not account:
            return err(401, "authentication_required")
        if not can_access_share(conn, account, share_code):
            return err(403, "forbidden")
        row = conn.execute(
            "SELECT file_id, file_name, content_text FROM share_files WHERE share_code = %s AND file_id = %s",
            (share_code, file_id),
        ).fetchone()
        if not row:
            return err(404, "not_found")
        record_file_read(conn, account, file_id)
        conn.commit()
    return row


@app.get("/api/shares/{share_code}/export")
def export_share(share_code: str, authorization: Optional[str] = Header(default=None)):
    """ファイル転送ツール相当：共有の中身を一度に丸ごと返す。"""
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if not account:
            return err(401, "authentication_required")
        if not can_access_share(conn, account, share_code):
            return err(403, "forbidden")
        rows = conn.execute(
            "SELECT file_id, file_name, content_text FROM share_files WHERE share_code = %s ORDER BY file_id",
            (share_code,),
        ).fetchall()
    return {"share": share_code, "count": len(rows), "files": rows}


# --- バックアップ管理 ---
class BackupIn(BaseModel):
    label: str


def backup_allowed(account: dict) -> bool:
    return account["role"] == "backup_operator" or account["is_privileged"]


@app.get("/api/backups")
def list_backups(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if not account:
            return err(401, "authentication_required")
        if not backup_allowed(account):
            return err(403, "forbidden")
        rows = conn.execute(
            "SELECT snapshot_id, label, target_scope, created_by FROM backup_snapshots ORDER BY snapshot_id"
        ).fetchall()
    return {"snapshots": rows}


@app.post("/api/backups", status_code=201)
def create_backup(body: BackupIn, authorization: Optional[str] = Header(default=None)):
    label = body.label.strip()[:64]
    if not label:
        return err(400, "label_required")
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if not account:
            return err(401, "authentication_required")
        if not backup_allowed(account):
            return err(403, "forbidden")
        row = conn.execute(
            "INSERT INTO backup_snapshots (label, target_scope, created_by) VALUES (%s, 'all_shares', %s) RETURNING snapshot_id",
            (label, account["account_name"]),
        ).fetchone()
        conn.commit()
    return {"snapshot_id": row["snapshot_id"], "label": label}


@app.delete("/api/backups/{snapshot_id}")
def delete_backup(snapshot_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if not account:
            return err(401, "authentication_required")
        if not backup_allowed(account):
            return err(403, "forbidden")
        # 脆弱：取得済みのバックアップを削除できる（暗号化の前にバックアップを消される余地）
        cur = conn.execute("DELETE FROM backup_snapshots WHERE snapshot_id = %s", (snapshot_id,))
        conn.commit()
        if cur.rowcount == 0:
            return err(404, "not_found")
    return {"deleted": snapshot_id}
