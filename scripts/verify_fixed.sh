#!/usr/bin/env bash
# 修正済み構成（solution）で、4つの層を1つずつ独立に検証する。どれか1層の修正を戻すと失敗する。
# 前提：docker compose down -v → up -d --build の直後に1回だけ実行する（遮断状態とバックアップ件数を前提にするため）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25000}"
BASE_URL="http://127.0.0.1:${PORT}"

echo "=== [0] Waiting for lab readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); c=d.get("corp") or {}; sys.exit(0 if d.get("service")=="jusnity-lab-d218-edge" and d.get("variant")=="hardened-solution" and c.get("service")=="jusnity-lab-d218-corp" and c.get("variant")=="hardened-solution" and c.get("survey_files")==30 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-d218 (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

python3 - "$BASE_URL" "$PORT" <<'PY'
import json
import pathlib
import subprocess
import sys
import urllib.error
import urllib.request

BASE, PORT = sys.argv[1], sys.argv[2]
ADMIN_PW = "DemoDomAdm-2025!"
ADMIN_SEED_HASH = "pbkdf2_sha256$100000$labsalt-admin$5720d4feed204ddebe0a1e95ab15582611d6c39994117aa541b6ea5d796fe904"
PII_MARKERS = ("山田 太郎", "田中 美咲", "090-0000-00", "@example.invalid", "東京都サンプル区")


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def call(method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with OPENER.open(req, timeout=10) as r:
            status, raw = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read().decode("utf-8", "replace")
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = None
    return status, obj, raw


def dc(*args):
    p = subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        fail(f"docker compose {' '.join(args[:3])} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout


def psql(sql):
    return dc("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_corp", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", sql).strip()


def docker_json(*args):
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"docker {' '.join(args[:2])} failed: {p.stderr.strip()[-300:]}")
    return json.loads(p.stdout)


def expect(status, obj, want_status, want_detail, label):
    if status != want_status or obj != {"detail": want_detail}:
        fail(f"{label}: expected {want_status} {{'detail': '{want_detail}'}}, got {status} {obj}")


def login(user, pw, otp=None):
    body = {"username": user, "password": pw}
    if otp is not None:
        body["otp"] = otp
    return call("POST", "/vpn/login", body=body)


# 前提：起動直後の状態か（2回目の実行で遮断済み・件数ずれを「成功」と誤判定しない）
state = psql("SELECT (SELECT count(*) FROM account_blocks) || ',' || (SELECT count(*) FROM backup_snapshots) || ',' || (SELECT count(*) FROM vpn_sessions)")
if state != "0,3,0":
    fail(f"lab state is not fresh (account_blocks,backup_snapshots,vpn_sessions={state}); run docker compose down -v && docker compose up -d --build first")

# ---------------------------------------------------------------- [1]
print("=== [1] Edge device layer: management API unreachable from the external interface, patched firmware, segmentation ===")
for path in ("/mgmt/diag/export", "/mgmt/diag/export?full=1", "/mgmt/diag/export/", "/%6dgmt/diag/export",
             "/mgmt/%64iag/export", "/mgmt/status", "/mgmt/", "/vpn/corp/../mgmt/diag/export"):
    st, obj, raw = call("GET", path)
    if st != 404:
        fail(f"external {path} expected 404, got {st}")
    for secret in (ADMIN_PW, "directory_bind", "lab_domain_admin", "firmware"):
        if secret in raw:
            fail(f"external {path} leaked '{secret}'")
st, obj, raw = call("GET", "/ready")
if st != 200 or obj.get("firmware") != "4.2.1":
    fail(f"/ready firmware expected 4.2.1, got {st} {obj}")
console_raw = dc("exec", "-T", "edge", "python", "-m", "edge_console")
console = json.loads(console_raw)
if console.get("firmware") != "4.2.1" or (console.get("management") or {}).get("external_interface") is not False:
    fail(f"out-of-band console status unexpected: {console}")
if ADMIN_PW in console_raw:
    fail("out-of-band console leaked the privileged password")

cids = {svc: dc("ps", "-q", svc).strip() for svc in ("edge", "corp", "db")}
for svc, cid in cids.items():
    if not cid:
        fail(f"container for {svc} is not running")
published = {}
for svc, cid in cids.items():
    ports = docker_json("inspect", "-f", "{{json .NetworkSettings.Ports}}", cid) or {}
    published[svc] = {k: v for k, v in ports.items() if v}
if published["corp"] or published["db"]:
    fail(f"corp/db must not publish host ports: corp={published['corp']} db={published['db']}")
edge_pub = published["edge"]
if list(edge_pub) != ["8080/tcp"] or len(edge_pub["8080/tcp"]) != 1 or edge_pub["8080/tcp"][0].get("HostIp") != "127.0.0.1" or edge_pub["8080/tcp"][0].get("HostPort") != PORT:
    fail(f"edge must publish only 127.0.0.1:{PORT}->8080: {edge_pub}")
internal_of = {}
for svc, cid in cids.items():
    nets = docker_json("inspect", "-f", "{{json .NetworkSettings.Networks}}", cid)
    internal_of[svc] = {n: docker_json("network", "inspect", "-f", "{{json .Internal}}", n) for n in nets}
for svc in ("corp", "db"):
    if not internal_of[svc] or not all(v is True for v in internal_of[svc].values()):
        fail(f"{svc} must be attached only to internal networks: {internal_of[svc]}")
if sorted(internal_of["edge"].values()) != [False, True]:
    fail(f"edge must bridge one external-facing and one internal network: {internal_of['edge']}")
print("PASS [1]: 8 external /mgmt variants -> 404 without secrets, firmware 4.2.1, console redacted, corp/db on internal-only network with no host ports")

# ---------------------------------------------------------------- [2]
print("=== [2] Privileged account & authentication layer: tier-0 accounts denied remotely, MFA required ===")
for cfg_text, where in ((dc("exec", "-T", "edge", "cat", "/app/device_config.json"), "container"),
                        (pathlib.Path("app/device_config.json").read_text(encoding="utf-8"), "repo")):
    cfg = json.loads(cfg_text)
    if ADMIN_PW in cfg_text or "password" in json.dumps(cfg.get("directory_bind", {})) or (cfg.get("directory_bind") or {}).get("account") == "lab_domain_admin":
        fail(f"device_config.json ({where}) still holds privileged bind credentials")
st, obj, _ = login("lab_domain_admin", ADMIN_PW)
expect(st, obj, 403, "privileged_remote_login_denied", "domain admin with correct password")
st, obj, _ = login("lab_domain_admin", ADMIN_PW, "000000")
expect(st, obj, 403, "privileged_remote_login_denied", "domain admin with correct password + otp")
st, obj, _ = login("lab_domain_admin", "wrong-password")
expect(st, obj, 401, "invalid_credentials", "domain admin with wrong password")
st, obj, _ = login("lab_ldap_bind", "DemoBind-Pass-04", "000000")
expect(st, obj, 401, "invalid_credentials", "service account")
st, obj, _ = login("lab_user_sato", "DemoSato-Pass-01")
expect(st, obj, 401, "mfa_required", "normal user without otp")
st, obj, _ = login("lab_user_sato", "DemoSato-Pass-01", "000000")
expect(st, obj, 401, "mfa_required", "normal user with wrong otp")
st, obj, _ = login("lab_user_sato", "DemoSato-Pass-01", "")
expect(st, obj, 401, "mfa_required", "normal user with empty otp")
st, obj, _ = login("lab_user_sato", "DemoSato-Pass-01", "135791")
if st != 200 or not obj.get("session_token") or obj.get("account") != "lab_user_sato":
    fail(f"normal user with correct otp expected 200 session, got {st} {obj}")
sato = obj["session_token"]
if psql("SELECT count(*) FROM vpn_sessions WHERE account_name = 'lab_domain_admin'") != "0":
    fail("a VPN session exists for lab_domain_admin")
if psql("SELECT password_hash FROM directory_accounts WHERE account_name = 'lab_domain_admin'") != ADMIN_SEED_HASH:
    fail("domain admin password hash was changed; the control must hold even with the leaked (correct) password")
print("PASS [2]: domain admin denied with its real password (403), service account denied, OTP enforced, normal user still logs in")

# ---------------------------------------------------------------- [3]
print("=== [3] Lateral movement & exfiltration layer: share ACL, bulk export disabled, automatic blocking ===")
st, obj, _ = call("GET", "/vpn/corp/api/shares", sato)
if st != 200 or [s.get("share_code") for s in obj.get("shares", [])] != ["general"]:
    fail(f"sato share list expected ['general'], got {st} {obj}")
st, obj, _ = call("GET", "/vpn/corp/api/shares/general/files", sato)
if st != 200 or [f.get("file_id") for f in obj.get("files", [])] != [1, 2, 3]:
    fail(f"sato general file list expected [1,2,3], got {st} {obj}")
st, obj, _ = call("GET", "/vpn/corp/api/shares/general/files/1", sato)
if st != 200 or obj.get("file_id") != 1:
    fail(f"sato read general/1 expected 200, got {st}")
for path in ("/vpn/corp/api/../ready", "/vpn/corp/api/%2e%2e/ready"):
    st, obj, raw = call("GET", path, sato)
    if st != 404:
        fail(f"proxy traversal {path} expected 404, got {st} {raw}")
for path in ("/vpn/corp/api/shares/survey_clients/files", "/vpn/corp/api/shares/survey_clients/files/101",
             "/vpn/corp/api/shares/hr_internal/files/4", "/vpn/corp/api/shares/no_such_share/files"):
    st, obj, raw = call("GET", path, sato)
    expect(st, obj, 403, "forbidden", f"sato {path}")
    if any(m in raw for m in PII_MARKERS):
        fail(f"sato {path} leaked personal data")

st, obj, _ = login("lab_user_suzuki", "DemoSuzuki-Pass-02", "246802")
if st != 200:
    fail(f"suzuki login expected 200, got {st} {obj}")
suzuki = obj["session_token"]
st, obj, _ = call("GET", "/vpn/corp/api/shares", suzuki)
if st != 200 or [s.get("share_code") for s in obj.get("shares", [])] != ["general", "survey_clients"]:
    fail(f"suzuki share list expected ['general','survey_clients'], got {st} {obj}")
results = []
for fid in range(101, 131):
    st, obj, raw = call("GET", f"/vpn/corp/api/shares/survey_clients/files/{fid}", suzuki)
    results.append((fid, st, obj, raw))
for fid, st, obj, raw in results[:10]:
    if st != 200 or obj.get("file_id") != fid or "@example.invalid" not in obj.get("content_text", ""):
        fail(f"authorized read #{fid} within threshold expected 200, got {st}")
for fid, st, obj, raw in results[10:]:
    expect(st, obj, 403, "blocked_by_behavior_detection", f"burst read #{fid}")
    if any(m in raw for m in PII_MARKERS):
        fail(f"blocked read #{fid} leaked personal data")
st, obj, _ = call("GET", "/vpn/corp/api/shares/general/files", suzuki)
expect(st, obj, 403, "blocked_by_behavior_detection", "blocked account on another share")
st, obj, _ = login("lab_user_suzuki", "DemoSuzuki-Pass-02", "246802")
expect(st, obj, 403, "blocked_by_behavior_detection", "blocked account re-login")
st, obj, _ = call("GET", "/vpn/corp/api/shares/general/files/2", sato)
if st != 200 or obj.get("file_id") != 2:
    fail(f"other account must keep working after the block, got {st} {obj}")
for share in ("general", "survey_clients"):
    st, obj, raw = call("GET", f"/vpn/corp/api/shares/{share}/export", sato)
    expect(st, obj, 403, "bulk_export_disabled", f"sato export {share}")
    if any(m in raw for m in PII_MARKERS):
        fail("export endpoint leaked personal data")

rows = json.loads(psql("SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, account_name, rule, action, observed_count FROM detection_events) t"))
got = [(r["account_name"], r["rule"], r["action"], r["observed_count"]) for r in rows]
want = [("lab_user_suzuki", "bulk_file_read", "account_blocked", 11),
        ("lab_user_sato", "bulk_export_attempt", "denied", 0),
        ("lab_user_sato", "bulk_export_attempt", "denied", 0)]
if got != want:
    fail(f"detection_events mismatch\n expected {want}\n actual   {got}")
if psql("SELECT string_agg(account_name, ',' ORDER BY account_name) FROM account_blocks") != "lab_user_suzuki":
    fail("account_blocks must contain exactly lab_user_suzuki")
if psql("SELECT count(*) FROM file_access_events WHERE account_name = 'lab_user_suzuki'") != "11":
    fail("expected exactly 11 recorded reads for suzuki (10 served + 1 that tripped the block)")
audit_raw = psql("SELECT coalesce(json_agg(t)::text, '') FROM (SELECT * FROM detection_events UNION ALL SELECT 0, account_name, reason, '', 0, blocked_at FROM account_blocks) t")
if any(m in audit_raw for m in PII_MARKERS):
    fail("detection records contain personal data")
print("PASS [3]: ACL enforced (4 denials), reads 1-10 served then 20 blocked, account blocked everywhere incl. re-login, others unaffected, export disabled and recorded")

# ---------------------------------------------------------------- [4]
print("=== [4] Backup integrity layer: no deletion via API, least-privilege DB roles, append-only catalog ===")
st, obj, _ = login("lab_ops_backup", "DemoOpsBk-Pass-03", "369258")
if st != 200:
    fail(f"backup operator login expected 200, got {st} {obj}")
ops = obj["session_token"]
st, obj, _ = call("GET", "/vpn/corp/api/backups", ops)
if st != 200 or [s.get("snapshot_id") for s in obj.get("snapshots", [])] != [1, 2, 3]:
    fail(f"backup list expected [1,2,3], got {st} {obj}")
st, obj, _ = call("POST", "/vpn/corp/api/backups", ops, {"label": "verify-run"})
if st != 201 or obj.get("snapshot_id") != 4:
    fail(f"backup create expected 201 id=4, got {st} {obj}")
for sid in (1, 4, 999):
    st, obj, _ = call("DELETE", f"/vpn/corp/api/backups/{sid}", ops)
    expect(st, obj, 403, "backup_immutable", f"operator delete {sid}")
st, obj, _ = call("DELETE", "/vpn/corp/api/backups/1", sato)
expect(st, obj, 403, "forbidden", "non-operator delete")
st, obj, _ = call("GET", "/vpn/corp/api/backups", sato)
expect(st, obj, 403, "forbidden", "non-operator list")
if psql("SELECT string_agg(snapshot_id::text, ',' ORDER BY snapshot_id) FROM backup_snapshots") != "1,2,3,4":
    fail("backup_snapshots rows changed unexpectedly")

PROBE = r'''
import json, os, sys, psycopg
checks = json.loads(sys.argv[1])
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["rolsuper"] = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
    for label, sql in checks:
        try:
            conn.execute("BEGIN")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            out[label] = "SUCCEEDED"
        except psycopg.Error as e:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            out[label] = e.sqlstate
print(json.dumps(out))
'''
corp_checks = [
    ("delete_backup", "DELETE FROM backup_snapshots WHERE snapshot_id = 1"),
    ("update_backup", "UPDATE backup_snapshots SET label = 'x'"),
    ("truncate_backup", "TRUNCATE backup_snapshots"),
    ("read_password_hash", "SELECT password_hash FROM directory_accounts LIMIT 1"),
    ("read_mfa_code", "SELECT mfa_demo_code FROM directory_accounts LIMIT 1"),
    ("delete_detection", "DELETE FROM detection_events"),
    ("read_detection", "SELECT * FROM detection_events LIMIT 1"),
    ("delete_block", "DELETE FROM account_blocks"),
    ("update_block", "UPDATE account_blocks SET reason = 'x'"),
    ("modify_files", "UPDATE share_files SET content_text = 'x'"),
    ("create_table", "CREATE TABLE public.lab_probe_tmp (x int)"),
]
edge_checks = [
    ("read_files", "SELECT content_text FROM share_files LIMIT 1"),
    ("delete_backup", "DELETE FROM backup_snapshots WHERE snapshot_id = 1"),
    ("insert_block", "INSERT INTO account_blocks (account_name, reason) VALUES ('lab_user_sato', 'x')"),
    ("delete_block", "DELETE FROM account_blocks"),
    ("delete_sessions", "DELETE FROM vpn_sessions"),
    ("read_backups", "SELECT * FROM backup_snapshots LIMIT 1"),
]
for svc, checks in (("corp", corp_checks), ("edge", edge_checks)):
    res = json.loads(dc("exec", "-T", svc, "python3", "-c", PROBE, json.dumps(checks)).strip().splitlines()[-1])
    if res.get("rolsuper") is not False:
        fail(f"{svc} DB role is still SUPERUSER")
    bad = {k: v for k, v in res.items() if k != "rolsuper" and v != "42501"}
    if bad or len(res) != len(checks) + 1:
        fail(f"{svc} DB role privileges not minimal (expected 42501 for all): {bad}")

p = subprocess.run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_corp", "-v", "ON_ERROR_STOP=1",
                    "-c", "BEGIN; DELETE FROM backup_snapshots WHERE snapshot_id = 1; ROLLBACK;"], capture_output=True, text=True, timeout=60)
if p.returncode == 0 or "append-only" not in p.stderr:
    fail(f"append-only trigger did not stop a superuser DELETE (rc={p.returncode}, stderr={p.stderr.strip()[-200:]})")
if psql("SELECT string_agg(snapshot_id::text, ',' ORDER BY snapshot_id) FROM backup_snapshots") != "1,2,3,4":
    fail("backup_snapshots rows changed after trigger check")
print(f"PASS [4]: create/list kept, 5 deletion attempts refused, corp {len(corp_checks)} + edge {len(edge_checks)} privileged ops -> 42501, non-superuser roles, trigger blocks even superuser DELETE")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
