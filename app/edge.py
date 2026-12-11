"""境界ネットワーク機器（VPN装置）の教材用模擬。実在製品の実装・脆弱性とは無関係。

- 外部側インターフェース（ホストの 127.0.0.1:${LAB_PORT} に公開）で VPN ログインと社内システムへの中継を行う。
- main（脆弱構成）では、修正前ファームウェアの管理API（診断エクスポート）が外部側から無認証で届き、
  機器設定に保存されたディレクトリ連携用の認証情報（ドメイン管理者）まで返してしまう。
"""
import json
import os
import secrets
import pathlib
import urllib.error
import urllib.request
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from labcommon import bearer_token, get_conn, token_sha256, verify_password

SERVICE = "jusnity-lab-d218-edge"
VARIANT = "vulnerable-main"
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


# --- 管理API（修正前ファームウェア：外部側インターフェースから無認証で到達できる） ---
@app.get("/mgmt/status")
def mgmt_status():
    cfg = load_config()
    return {"device": cfg.get("device"), "firmware": cfg.get("firmware")}


@app.get("/mgmt/diag/export")
def mgmt_diag_export():
    # 脆弱：認証も接続元の確認もなく、設定ファイル全体（平文の認証情報を含む）を返す
    return load_config()


# --- VPN ---
class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None


@app.post("/vpn/login")
def vpn_login(body: LoginIn):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT account_name, account_type, password_hash FROM directory_accounts WHERE account_name = %s",
            (body.username,),
        ).fetchone()
        if not row or row["account_type"] == "service" or not verify_password(body.password, row["password_hash"]):
            return JSONResponse(status_code=401, content={"detail": "invalid_credentials"})
        # 脆弱：パスワードだけで通す（多要素認証なし）。ドメイン管理者などの特権アカウントもそのまま VPN に入れる
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO vpn_sessions (token_sha256, account_name) VALUES (%s, %s)",
            (token_sha256(token), row["account_name"]),
        )
        conn.commit()
    return {"session_token": token, "account": row["account_name"]}


def session_account(authorization: Optional[str]) -> Optional[str]:
    token = bearer_token(authorization)
    if not token:
        return None
    with get_conn() as conn:
        row = conn.execute(
            "SELECT account_name FROM vpn_sessions WHERE token_sha256 = %s AND created_at > now() - interval '8 hours'",
            (token_sha256(token),),
        ).fetchone()
    return row["account_name"] if row else None


def forward(method: str, url: str, headers: dict, data: Optional[bytes]) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@app.api_route("/vpn/corp/{path:path}", methods=["GET", "POST", "DELETE"])
async def vpn_corp_proxy(path: str, request: Request, authorization: Optional[str] = Header(default=None)):
    if not path.startswith("api/"):
        return JSONResponse(status_code=404, content={"detail": "not_found"})
    account = await run_in_threadpool(session_account, authorization)
    if not account:
        return JSONResponse(status_code=401, content={"detail": "vpn_session_required"})
    url = f"{CORP_URL}/{path}"
    if request.url.query:
        url += f"?{request.url.query}"
    headers = {"Authorization": authorization}
    if request.headers.get("content-type"):
        headers["Content-Type"] = request.headers["content-type"]
    data = await request.body() if request.method == "POST" else None
    status, content = await run_in_threadpool(forward, request.method, url, headers, data)
    return Response(content=content, status_code=status, media_type="application/json")
