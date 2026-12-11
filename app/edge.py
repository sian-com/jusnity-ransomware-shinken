"""境界ネットワーク機器（VPN装置）の教材用模擬。実在製品の実装・脆弱性とは無関係。

- 外部側インターフェース（ホストの 127.0.0.1:${LAB_PORT} に公開）で VPN ログインと社内システムへの中継を行う。
- solution（修正済み）：
  - 境界機器層：管理API（/mgmt/*）を外部側インターフェースから外した（管理は帯域外コンソール edge_console のみ）。
  - 特権アカウント・認証層：特権アカウントは正しいパスワードでも VPN に入れない。一般アカウントはワンタイムコード必須。
  - 自動遮断：振る舞い検知で遮断されたアカウントのセッションは中継しない。
"""
import hmac
import json
import os
import pathlib
import posixpath
import secrets
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from labcommon import bearer_token, get_conn, token_sha256, verify_password

SERVICE = "jusnity-lab-d218-edge"
VARIANT = "hardened-solution"
CORP_URL = os.environ.get("CORP_URL", "http://corp:8000")
CONFIG_PATH = pathlib.Path(os.environ.get("EDGE_CONFIG", "/app/device_config.json"))

app = FastAPI(title="Lab Edge Appliance", docs_url=None, redoc_url=None, openapi_url=None)


def load_config() -> dict:
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def corp_ready() -> Optional[dict]:
    try:
        with urllib.request.urlopen(f"{CORP_URL}/ready", timeout=3) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


@app.get("/ready")
def ready():
    corp = corp_ready()
    body = {"service": SERVICE, "variant": VARIANT, "firmware": load_config().get("firmware"), "corp": corp}
    return JSONResponse(status_code=200 if corp else 503, content=body)


# 管理API（/mgmt/*）は外部側インターフェースに置かない（修正版ファームウェア 4.2.1 相当）。


# --- VPN ---
class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None


@app.post("/vpn/login")
def vpn_login(body: LoginIn):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT account_name, account_type, is_privileged, password_hash, mfa_demo_code FROM directory_accounts WHERE account_name = %s",
            (body.username,),
        ).fetchone()
        if not row or row["account_type"] == "service" or not verify_password(body.password, row["password_hash"]):
            return JSONResponse(status_code=401, content={"detail": "invalid_credentials"})
        # 特権アカウント（ドメイン管理者など）は、認証情報が正しくてもリモートアクセスに使わせない
        if row["is_privileged"] or row["account_type"] == "admin":
            return JSONResponse(status_code=403, content={"detail": "privileged_remote_login_denied"})
        # 多要素認証：パスワードに加えてワンタイムコードを必須にする（教材用の固定コード）
        expected_otp = row["mfa_demo_code"]
        if not expected_otp or not body.otp or not hmac.compare_digest(body.otp.encode("utf-8"), expected_otp.encode("utf-8")):
            return JSONResponse(status_code=401, content={"detail": "mfa_required"})
        if conn.execute("SELECT 1 FROM account_blocks WHERE account_name = %s", (row["account_name"],)).fetchone():
            return JSONResponse(status_code=403, content={"detail": "blocked_by_behavior_detection"})
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO vpn_sessions (token_sha256, account_name) VALUES (%s, %s)",
            (token_sha256(token), row["account_name"]),
        )
        conn.commit()
    return {"session_token": token, "account": row["account_name"]}


def session_account(authorization: Optional[str]) -> Optional[dict]:
    token = bearer_token(authorization)
    if not token:
        return None
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT s.account_name,
                   EXISTS (SELECT 1 FROM account_blocks b WHERE b.account_name = s.account_name) AS blocked
            FROM vpn_sessions s
            WHERE s.token_sha256 = %s AND s.created_at > now() - interval '8 hours'
            """,
            (token_sha256(token),),
        ).fetchone()
    return row


def forward(method: str, url: str, headers: dict, data: Optional[bytes]) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def is_safe_corp_path(path: str) -> bool:
    """中継先パスが api/ 配下に収まり、ドットセグメント等によるトラバーサルを含まないことを検証する。"""
    if not path.startswith("api/"):
        return False
    decoded = urllib.parse.unquote(path)
    if "\\" in decoded or "\x00" in decoded:
        return False
    parts = decoded.split("/")
    if any(seg in (".", "..") for seg in parts):
        return False
    return posixpath.normpath("/" + decoded).startswith("/api/")


@app.api_route("/vpn/corp/{path:path}", methods=["GET", "POST", "DELETE"])
async def vpn_corp_proxy(path: str, request: Request, authorization: Optional[str] = Header(default=None)):
    if not is_safe_corp_path(path):
        return JSONResponse(status_code=404, content={"detail": "not_found"})
    account = await run_in_threadpool(session_account, authorization)
    if not account:
        return JSONResponse(status_code=401, content={"detail": "vpn_session_required"})
    if account["blocked"]:
        return JSONResponse(status_code=403, content={"detail": "blocked_by_behavior_detection"})
    url = f"{CORP_URL}/{path}"
    if request.url.query:
        url += f"?{request.url.query}"
    headers = {"Authorization": authorization}
    if request.headers.get("content-type"):
        headers["Content-Type"] = request.headers["content-type"]
    data = await request.body() if request.method == "POST" else None
    status, content = await run_in_threadpool(forward, request.method, url, headers, data)
    return Response(content=content, status_code=status, media_type="application/json")
