"""社内システム（ファイルサーバー・バックアップ管理）の教材用模擬。ホストへは公開せず、edge の VPN 中継経由でだけ届く。

solution（修正済み）：
- 横展開・持ち出し検知層：share_acl に基づく最小権限。一括エクスポートは無効化。
  振る舞い検知が 60秒あたり10件を超える取得を見つけたら、アカウントを account_blocks に登録して自動で遮断する。
- バックアップ保全層：バックアップ台帳の削除 API は常に拒否（作成・一覧は可）。DB 側も権限とトリガーで改ざんを止める。
"""
from typing import Optional

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from labcommon import bearer_token, get_conn, token_sha256

SERVICE = "jusnity-lab-d218-corp"
VARIANT = "hardened-solution"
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


def is_blocked(conn, account: dict) -> bool:
    return conn.execute(
        "SELECT 1 FROM account_blocks WHERE account_name = %s", (account["account_name"],)
    ).fetchone() is not None


def guard(conn, authorization: Optional[str]):
    """認証と自動遮断の確認。(account, error_response) を返す。"""
    account = current_account(conn, authorization)
    if not account:
        return None, err(401, "authentication_required")
    if is_blocked(conn, account):
        return None, err(403, "blocked_by_behavior_detection")
    return account, None


def can_access_share(conn, account: dict, share_code: str) -> bool:
    # 最小権限：share_acl に載っている共有だけ（存在しない共有も同じ 403 にして列挙させない）
    return conn.execute(
        "SELECT 1 FROM share_acl WHERE account_name = %s AND share_code = %s",
        (account["account_name"], share_code),
    ).fetchone() is not None


def block_account(conn, account: dict, rule: str, observed: int) -> None:
    conn.execute(
        "INSERT INTO detection_events (account_name, rule, action, observed_count) VALUES (%s, %s, 'account_blocked', %s)",
        (account["account_name"], rule, observed),
    )
    conn.execute(
        "INSERT INTO account_blocks (account_name, reason) VALUES (%s, %s) ON CONFLICT (account_name) DO NOTHING",
        (account["account_name"], rule),
    )


def record_file_read(conn, account: dict, file_id: int) -> bool:
    """取得を記録し、閾値を超えたらアカウントを遮断して False を返す。"""
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (account["account_name"],))
    if is_blocked(conn, account):
        return False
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
    if n > BULK_READ_THRESHOLD:
        block_account(conn, account, "bulk_file_read", n)
        return False
    return True


@app.get("/api/shares")
def list_shares(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account, denied = guard(conn, authorization)
        if denied:
            return denied
        rows = conn.execute(
            """
            SELECT s.share_code, s.title FROM shares s
            JOIN share_acl a ON a.share_code = s.share_code AND a.account_name = %s
            ORDER BY s.share_code
            """,
            (account["account_name"],),
        ).fetchall()
    return {"shares": rows}


@app.get("/api/shares/{share_code}/files")
def list_files(share_code: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account, denied = guard(conn, authorization)
        if denied:
            return denied
        if not can_access_share(conn, account, share_code):
            return err(403, "forbidden")
        rows = conn.execute(
            "SELECT file_id, file_name FROM share_files WHERE share_code = %s ORDER BY file_id", (share_code,)
        ).fetchall()
    return {"share": share_code, "files": rows}


@app.get("/api/shares/{share_code}/files/{file_id}")
def read_file(share_code: str, file_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account, denied = guard(conn, authorization)
        if denied:
            return denied
        if not can_access_share(conn, account, share_code):
            return err(403, "forbidden")
        row = conn.execute(
            "SELECT file_id, file_name, content_text FROM share_files WHERE share_code = %s AND file_id = %s",
            (share_code, file_id),
        ).fetchone()
        if not row:
            return err(404, "not_found")
        allowed = record_file_read(conn, account, file_id)
        conn.commit()
    if not allowed:
        return err(403, "blocked_by_behavior_detection")
    return row


@app.get("/api/shares/{share_code}/export")
def export_share(share_code: str, authorization: Optional[str] = Header(default=None)):
    """ファイル転送ツール相当の一括エクスポートは無効化。試みは検知として記録する。"""
    with get_conn() as conn:
        account, denied = guard(conn, authorization)
        if denied:
            return denied
        conn.execute(
            "INSERT INTO detection_events (account_name, rule, action, observed_count) VALUES (%s, 'bulk_export_attempt', 'denied', 0)",
            (account["account_name"],),
        )
        conn.commit()
    return err(403, "bulk_export_disabled")


# --- バックアップ管理 ---
class BackupIn(BaseModel):
    label: str


def backup_allowed(account: dict) -> bool:
    return account["role"] == "backup_operator"


@app.get("/api/backups")
def list_backups(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account, denied = guard(conn, authorization)
        if denied:
            return denied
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
        account, denied = guard(conn, authorization)
        if denied:
            return denied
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
        account, denied = guard(conn, authorization)
        if denied:
            return denied
        if not backup_allowed(account):
            return err(403, "forbidden")
    # 取得済みのバックアップは保持期間中は不変。API からは削除させない（DB 側も権限とトリガーで拒否）
    return err(403, "backup_immutable")
