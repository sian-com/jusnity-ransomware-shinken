"""帯域外コンソール用の状態表示（solution）。外部側インターフェースからは呼べない。

使い方: docker compose exec edge python -m edge_console
秘密情報に当たるキーは値を出さずに伏せる。
"""
import json
import os
import pathlib

CONFIG_PATH = pathlib.Path(os.environ.get("EDGE_CONFIG", "/app/device_config.json"))
SECRET_KEYS = {"password", "secret", "token", "private_key"}


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("***" if any(s in k.lower() for s in SECRET_KEYS) and k != "secret_ref" else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


if __name__ == "__main__":
    print(json.dumps(redact(json.loads(CONFIG_PATH.read_text(encoding="utf-8"))), ensure_ascii=False))
