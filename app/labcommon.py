"""edge（境界機器の模擬）と corp（社内システムの模擬）で共有する小さな関数。"""
import hashlib
import hmac
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def verify_password(password: str, stored: str) -> bool:
    """stored は pbkdf2_sha256$<iterations>$<salt>$<hex> 形式（教材用の固定ソルト）。"""
    try:
        algo, iterations, salt, expected = stored.split("$", 3)
    except (AttributeError, ValueError):
        return False
    if algo != "pbkdf2_sha256":
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iterations)).hex()
    return hmac.compare_digest(digest, expected)


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    return token
