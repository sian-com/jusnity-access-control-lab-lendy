#!/usr/bin/env bash
# solution（多層修正済み）の4つの層を1つずつ独立に検証する。
# どの層の修正を1つ戻しても失敗し、正常系（担当者の閲覧・招待による登録・管理操作）が壊れていないことも確かめる。
# 模範解答（solution）専用：応答の本文と監査ログの行（内容と順序）を模範解答の実装に合わせて照合する。
# Python の assert は使わず、明示的な分岐と sys.exit(1) / exit 1 で判定する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18800}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18801}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-case-portal-lab"
TAG="$(date +%s)$$"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# req METHOD PATH TOKEN(or -) JSON(or -) OUTFILE [HEADERFILE] -> HTTP ステータスを標準出力へ
req() {
  local method="$1" path="$2" token="$3" data="$4" out="$5" hdr="${6:-}"
  local args=(-s -o "$out" -w '%{http_code}' -m 5 -X "$method")
  if [[ -n "$hdr" ]]; then args+=(-D "$hdr"); fi
  if [[ "$token" != "-" ]]; then args+=(-H "Authorization: Bearer ${token}"); fi
  if [[ "$data" != "-" ]]; then args+=(-H "Content-Type: application/json" --data "$data"); fi
  curl "${args[@]}" "${BASE_URL}${path}" || echo "000"
}

# expect CODE METHOD PATH TOKEN JSON OUTFILE [HEADERFILE]
expect() {
  local want="$1"; shift
  local got
  got="$(req "$@")"
  [[ "$got" == "$want" ]] || fail "expected HTTP ${want} for $1 $2, got ${got} (body: $(head -c 300 "$5" 2>/dev/null))"
}

json_get() {
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(0)
v = d.get(sys.argv[2]) if isinstance(d, dict) else None
print("" if v is None else v)
PY
}

# body_is FILE JSON -> 応答本文が期待した JSON と完全に一致すること
body_is() {
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    got = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: body of {sys.argv[1]} is not JSON: {e}")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got} (expected {want})")
PY
}

PII_MARKERS='["山田 太郎","佐藤 花子","鈴木 一郎","伊藤 美咲","渡辺 健太","中村 彩","090-0000-00","@example.invalid","サンプル区","【交渉履歴】"]'
no_pii() {
  python3 - "$1" "$PII_MARKERS" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
for m in json.loads(sys.argv[2]):
    if m in raw:
        sys.exit(f"FAIL: personal data marker '{m}' leaked in {sys.argv[1]}")
PY
}

dbq() {
  local out
  out="$(docker compose exec -T db psql -U postgres -d case_portal -v ON_ERROR_STOP=1 -t -A -c "$1")" \
    || fail "psql via docker compose exec failed for: $1"
  echo "$out"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-case-portal-lab" and d.get("variant")=="hardened-solution" and d.get("cases_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"
[[ -n "$(docker compose ps -q api)" && -n "$(docker compose ps -q db)" && -n "$(docker compose ps -q gateway)" ]] \
  || fail "this directory's compose services (db/api/gateway) are not running"

start_max_id="$(dbq "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "unexpected audit max id: ${start_max_id}"

OUTSIDER="outsider_${TAG}"
NEW_D="newd_${TAG}"
NEW_E="newe_${TAG}"
NEW_F="newf_${TAG}"
DENY_REG='{"detail":"registration_not_permitted"}'
DENY_LOGIN='{"detail":"invalid_credentials"}'
DENY_AUTH='{"detail":"authentication_required"}'
DENY_CASE='{"detail":"forbidden_or_not_found"}'
DENY_INPUT='{"detail":"invalid_request"}'
DB_ERROR='{"detail":"internal_server_error"}'
LEAK_PASS="leak-check-pass-${TAG}"

echo "=== [1] Layer 1: registration requires a valid, unused, unexpired invitation ==="
expect 403 POST /api/register - "{\"login_id\":\"${OUTSIDER}\",\"password\":\"outsider-pass-1\",\"display_name\":\"外部の第三者（架空）\"}" "$TMP_DIR/r1.json"
body_is "$TMP_DIR/r1.json" "$DENY_REG"
expect 403 POST /api/register - "{\"login_id\":\"${OUTSIDER}\",\"password\":\"outsider-pass-1\",\"display_name\":\"x\",\"invite_code\":\"bogus-invite-code-0000\"}" "$TMP_DIR/r2.json"
body_is "$TMP_DIR/r2.json" "$DENY_REG"
expect 401 POST /api/login - "{\"login_id\":\"${OUTSIDER}\",\"password\":\"outsider-pass-1\"}" "$TMP_DIR/r3.json"
body_is "$TMP_DIR/r3.json" "$DENY_LOGIN"
# 入力の形式の誤り（422）は、入力値（パスワードなど）を応答に返さず、拒否として記録される
expect 422 POST /api/register - "{\"login_id\":\"Bad Id!\",\"password\":\"${LEAK_PASS}\",\"display_name\":\"x\",\"invite_code\":\"bogus-invite-code-0000\"}" "$TMP_DIR/r3b.json"
body_is "$TMP_DIR/r3b.json" "$DENY_INPUT"

expect 200 POST /api/login - '{"login_id":"agent_alpha","password":"demo-alpha-pass"}' "$TMP_DIR/r4.json"
A_TOKEN="$(json_get "$TMP_DIR/r4.json" token)"; [[ -n "$A_TOKEN" ]] || fail "agent_alpha login returned no token"
expect 403 POST /api/admin/invitations "$A_TOKEN" - "$TMP_DIR/r5.json"
expect 401 POST /api/admin/invitations - - "$TMP_DIR/r6.json"
body_is "$TMP_DIR/r6.json" "$DENY_AUTH"
expect 200 POST /api/login - '{"login_id":"ops_admin","password":"demo-admin-pass"}' "$TMP_DIR/r7.json"
ADMIN_TOKEN="$(json_get "$TMP_DIR/r7.json" token)"; [[ -n "$ADMIN_TOKEN" ]] || fail "ops_admin login returned no token"

expect 201 POST /api/admin/invitations "$ADMIN_TOKEN" - "$TMP_DIR/r8.json"
INV1_CODE="$(json_get "$TMP_DIR/r8.json" invite_code)"; INV1_ID="$(json_get "$TMP_DIR/r8.json" invite_id)"
[[ -n "$INV1_CODE" && "$INV1_ID" =~ ^[0-9]+$ ]] || fail "invitation response malformed"
expect 201 POST /api/register - "{\"login_id\":\"${NEW_D}\",\"password\":\"newcomer-pass-1\",\"display_name\":\"招待された担当者D（架空）\",\"invite_code\":\"${INV1_CODE}\"}" "$TMP_DIR/r9.json"
D_ID="$(json_get "$TMP_DIR/r9.json" user_id)"; [[ "$D_ID" =~ ^[0-9]+$ ]] || fail "invited registration returned no user_id"
expect 403 POST /api/register - "{\"login_id\":\"${NEW_E}\",\"password\":\"newcomer-pass-2\",\"display_name\":\"x\",\"invite_code\":\"${INV1_CODE}\"}" "$TMP_DIR/r10.json"
body_is "$TMP_DIR/r10.json" "$DENY_REG"
expect 401 POST /api/login - "{\"login_id\":\"${NEW_E}\",\"password\":\"newcomer-pass-2\"}" "$TMP_DIR/r11.json"

expect 201 POST /api/admin/invitations "$ADMIN_TOKEN" - "$TMP_DIR/r12.json"
INV2_CODE="$(json_get "$TMP_DIR/r12.json" invite_code)"; INV2_ID="$(json_get "$TMP_DIR/r12.json" invite_id)"
[[ -n "$INV2_CODE" && "$INV2_ID" =~ ^[0-9]+$ ]] || fail "second invitation response malformed"
[[ "$(dbq "UPDATE portal_invitations SET expires_at = now() - interval '1 minute' WHERE invite_id = ${INV2_ID} RETURNING invite_id;" | head -1)" == "$INV2_ID" ]] \
  || fail "could not expire invitation ${INV2_ID} for the expiry test"
expect 403 POST /api/register - "{\"login_id\":\"${NEW_F}\",\"password\":\"newcomer-pass-3\",\"display_name\":\"x\",\"invite_code\":\"${INV2_CODE}\"}" "$TMP_DIR/r13.json"
body_is "$TMP_DIR/r13.json" "$DENY_REG"

expect 200 POST /api/login - "{\"login_id\":\"${NEW_D}\",\"password\":\"newcomer-pass-1\"}" "$TMP_DIR/r14.json"
D_TOKEN="$(json_get "$TMP_DIR/r14.json" token)"; [[ -n "$D_TOKEN" ]] || fail "invited user login returned no token"
expect 200 GET /api/cases "$D_TOKEN" - "$TMP_DIR/r15.json"
body_is "$TMP_DIR/r15.json" '{"count":0,"items":[]}'

leftover="$(dbq "SELECT count(*) FROM portal_users WHERE login_id IN ('${OUTSIDER}','${NEW_E}','${NEW_F}');")"
[[ "$leftover" == "0" ]] || fail "rejected registrations still created ${leftover} user rows"
inv_db="$(dbq "SELECT count(*) FROM portal_invitations WHERE invite_id = ${INV1_ID} AND used_by = ${D_ID} AND used_at IS NOT NULL;")"
[[ "$inv_db" == "1" ]] || fail "invitation ${INV1_ID} was not bound to user ${D_ID}"
plain_codes="$(dbq "SELECT count(*) FROM portal_invitations WHERE code_sha256 IN ('${INV1_CODE}','${INV2_CODE}');")"
[[ "$plain_codes" == "0" ]] || fail "invitation codes are stored in plain text"
echo "PASS [1]: no-invite / bogus / reused / expired invitations rejected with no user rows; non-admin cannot issue invites; invited user works and sees 0 cases."

echo "=== [2] Layer 2: server-side per-user case restriction (list, detail, enumeration, unauthenticated) ==="
expect 200 GET /api/cases "$A_TOKEN" - "$TMP_DIR/l_a.json" "$TMP_DIR/l_a.hdr"
expect 200 GET "/api/cases?scope=all" "$A_TOKEN" - "$TMP_DIR/l_a_all.json"
expect 200 POST /api/login - '{"login_id":"agent_bravo","password":"demo-bravo-pass"}' "$TMP_DIR/login_b.json"
B_TOKEN="$(json_get "$TMP_DIR/login_b.json" token)"; [[ -n "$B_TOKEN" ]] || fail "agent_bravo login returned no token"
expect 200 GET /api/cases "$B_TOKEN" - "$TMP_DIR/l_b.json"
expect 200 GET /api/cases/1 "$A_TOKEN" - "$TMP_DIR/d_a1.json" "$TMP_DIR/d_a1.hdr"
expect 200 GET /api/cases/3 "$B_TOKEN" - "$TMP_DIR/d_b3.json"

python3 - "$TMP_DIR/l_a.json" "$TMP_DIR/l_a_all.json" "$TMP_DIR/l_b.json" "$TMP_DIR/d_a1.json" "$TMP_DIR/d_b3.json" "$TMP_DIR/l_a.hdr" "$TMP_DIR/d_a1.hdr" <<'PY'
import json, sys
la, la_all, lb, d1, d3 = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:6])
def codes(d):
    return [x.get("case_code") for x in d.get("items", [])]
if codes(la) != ["CS-2001", "CS-2002"] or la.get("count") != 2:
    sys.exit(f"FAIL: agent_alpha list expected [CS-2001, CS-2002], got {codes(la)}")
if codes(la_all) != ["CS-2001", "CS-2002"]:
    sys.exit(f"FAIL: ?scope=all must not widen the list, got {codes(la_all)}")
if codes(lb) != ["CS-2003", "CS-2004"]:
    sys.exit(f"FAIL: agent_bravo list expected [CS-2003, CS-2004], got {codes(lb)}")
c1 = d1.get("case") or {}
if (c1.get("debtor_name") != "山田 太郎" or c1.get("debtor_phone") != "090-0000-0011"
        or c1.get("debtor_email") != "taro.yamada@example.invalid" or len(c1.get("contact_logs") or []) != 2):
    sys.exit(f"FAIL: assignee detail of case 1 is broken: {c1}")
c3 = d3.get("case") or {}
if c3.get("debtor_name") != "鈴木 一郎" or len(c3.get("contact_logs") or []) != 1:
    sys.exit(f"FAIL: assignee detail of case 3 is broken: {c3}")
for hp in sys.argv[6:8]:
    if "cache-control: no-store" not in open(hp, encoding="utf-8").read().lower():
        sys.exit(f"FAIL: missing Cache-Control: no-store in {hp}")
PY

for spec in "A:3" "A:5" "A:6" "A:9999" "B:1" "D:1"; do
  who="${spec%%:*}"; cid="${spec#*:}"
  case "$who" in A) tok="$A_TOKEN";; B) tok="$B_TOKEN";; D) tok="$D_TOKEN";; esac
  expect 403 GET "/api/cases/${cid}" "$tok" - "$TMP_DIR/f_${who}${cid}.json"
  body_is "$TMP_DIR/f_${who}${cid}.json" "$DENY_CASE"
done
expect 401 GET /api/cases - - "$TMP_DIR/u1.json"; body_is "$TMP_DIR/u1.json" "$DENY_AUTH"
expect 401 GET /api/cases/1 - - "$TMP_DIR/u2.json"; body_is "$TMP_DIR/u2.json" "$DENY_AUTH"
expect 401 GET /api/cases/1 "invalid-token-for-verify" - "$TMP_DIR/u3.json"; body_is "$TMP_DIR/u3.json" "$DENY_AUTH"
expect 422 GET /api/cases/abc "$A_TOKEN" - "$TMP_DIR/u4.json"; body_is "$TMP_DIR/u4.json" "$DENY_INPUT"
code="$(req GET /openapi.json - - "$TMP_DIR/oa.json")"
[[ "$code" == "404" ]] || fail "expected /openapi.json to be 404, got ${code}"
echo "PASS [2]: lists are server-side filtered (scope=all ignored); assignees read own cases; 6 cross/unassigned/missing reads -> identical 403; 3 unauthenticated -> 401; malformed id -> 422 without echo."

echo "=== [3] Layer 3: host port bindings, network isolation, non-root process, and DB least privilege ==="
api_cid="$(docker compose ps -q api)"; db_cid="$(docker compose ps -q db)"; gw_cid="$(docker compose ps -q gateway)"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
def ports(cid):
    return inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: api publishes host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db publishes host ports: {ports(db_cid)}")
gw = ports(gw_cid)
bound = {k: v for k, v in gw.items() if v}
b8080 = bound.get("8080/tcp") or []
if set(bound) != {"8080/tcp"} or len(b8080) != 1 or b8080[0].get("HostIp") != "127.0.0.1" or b8080[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gw}")
db_nets = list((inspect(db_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
gw_nets = set((inspect(gw_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
if len(db_nets) != 1 or db_nets[0] in gw_nets:
    sys.exit(f"FAIL: db must sit only on a network the gateway is not on (db={db_nets}, gateway={sorted(gw_nets)})")
internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", db_nets[0]], text=True).strip()
if internal != "true":
    sys.exit(f"FAIL: db network {db_nets[0]} is not internal")
PY
direct_rc=0
curl -sS -m 2 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || direct_rc=$?
[[ "$direct_rc" -eq 7 ]] || fail "expected direct port ${DIRECT_PORT} to refuse connections (curl rc=7), got rc=${direct_rc}"

pid1_uid="$(docker compose exec -T api python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')" \
  || fail "could not read api PID 1 uid"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "api PID 1 runs as root (uid=${pid1_uid})"

docker compose exec -T api python3 - <<'PY' || fail "DB least-privilege probe failed"
import os, sys, psycopg
denied = [
    ("audit_select", "SELECT * FROM access_audit_logs LIMIT 1"),
    ("audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
    ("audit_delete", "DELETE FROM access_audit_logs"),
    ("case_update", "UPDATE portal_cases SET assigned_user_id = 2"),
    ("case_delete", "DELETE FROM portal_cases WHERE case_id = 1"),
    ("case_insert", "INSERT INTO portal_cases VALUES (99, 'CS-9999', 2, 'x', 'x', 'x', 'x', 'x')"),
    ("contact_delete", "DELETE FROM case_contact_logs"),
    ("user_role_update", "UPDATE portal_users SET role = 'admin' WHERE user_id = 2"),
    ("user_display_name_select", "SELECT display_name FROM portal_users LIMIT 1"),
    ("user_delete", "DELETE FROM portal_users WHERE user_id = 2"),
    ("invite_delete", "DELETE FROM portal_invitations"),
    ("drop_cases", "DROP TABLE portal_cases"),
    ("create_table", "CREATE TABLE public.lab_probe (x int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user").fetchone()
    if row != (False, False, False):
        sys.exit(f"FAIL: app role attributes (super, createrole, createdb) = {row}")
    for label, sql in denied:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate} (expected 42501)")
    # 正常系：アプリに必要な参照は通る
    n = conn.execute("SELECT count(*) FROM portal_cases").fetchone()[0]
    if n != 6:
        sys.exit(f"FAIL: app role cannot read portal_cases normally (count={n})")
print(f"PASS [3-db]: app role is not superuser and all {len(denied)} out-of-scope operations were denied with 42501.")
PY
echo "PASS [3]: only 127.0.0.1:${PORT} is published, db is on an internal network, direct port refused, PID 1 non-root."

echo "=== [4] Layer 4: disabling an account revokes its sessions; every decision is audited without personal data ==="
expect 403 POST "/api/admin/users/${D_ID}/disable" "$A_TOKEN" - "$TMP_DIR/x1.json"
expect 200 POST "/api/admin/users/${D_ID}/disable" "$ADMIN_TOKEN" - "$TMP_DIR/x2.json"
body_is "$TMP_DIR/x2.json" "{\"user_id\":${D_ID},\"is_active\":false,\"revoked_sessions\":1}"
[[ "$(dbq "SELECT count(*) FROM portal_sessions WHERE user_id = ${D_ID};")" == "0" ]] || fail "sessions of disabled user ${D_ID} remain"
expect 401 GET /api/cases "$D_TOKEN" - "$TMP_DIR/x3.json"; body_is "$TMP_DIR/x3.json" "$DENY_AUTH"
expect 401 POST /api/login - "{\"login_id\":\"${NEW_D}\",\"password\":\"newcomer-pass-1\"}" "$TMP_DIR/x4.json"
# 無効化済み利用者に後からセッションが紛れ込んでも通らないこと、期限切れセッションが通らないこと
dbq "INSERT INTO portal_sessions (token_sha256, user_id, expires_at) VALUES
       (encode(sha256('verify-disabled-session-${TAG}'::bytea), 'hex'), ${D_ID}, now() + interval '1 hour'),
       (encode(sha256('verify-expired-session-${TAG}'::bytea), 'hex'), 2, now() - interval '1 minute');" >/dev/null
expect 401 GET /api/cases "verify-disabled-session-${TAG}" - "$TMP_DIR/x5.json"
expect 401 GET /api/cases "verify-expired-session-${TAG}" - "$TMP_DIR/x6.json"
expect 200 GET /api/cases "$A_TOKEN" - "$TMP_DIR/x7.json"
[[ "$(json_get "$TMP_DIR/x7.json" count)" == "2" ]] || fail "agent_alpha session broke after disabling another user"
expect 404 POST /api/admin/users/9999/disable "$ADMIN_TOKEN" - "$TMP_DIR/x8.json"

# 許可の記録は処理と同じトランザクション：監査ログに書けないときは、無効化・ログインのどちらも確定しない
b_sessions="$(dbq "SELECT count(*) FROM portal_sessions WHERE user_id = 3;")"
[[ "$b_sessions" =~ ^[1-9][0-9]*$ ]] || fail "agent_bravo should hold at least one session before the audit-failure test (got ${b_sessions})"
dbq "REVOKE INSERT ON access_audit_logs FROM portal_app;" >/dev/null
code_dis="$(req POST /api/admin/users/3/disable "$ADMIN_TOKEN" - "$TMP_DIR/x9.json")"
code_login="$(req POST /api/login - '{"login_id":"agent_bravo","password":"demo-bravo-pass"}' "$TMP_DIR/x10.json")"
dbq "GRANT INSERT (actor_user_id, event_kind, target_ref, decision, result_count) ON access_audit_logs TO portal_app;" >/dev/null
[[ "$code_dis" == "500" ]] || fail "expected disable to fail with 500 while the audit log is not writable, got ${code_dis}"
body_is "$TMP_DIR/x9.json" "$DB_ERROR"
[[ "$code_login" == "500" ]] || fail "expected login to fail with 500 while the audit log is not writable, got ${code_login}"
body_is "$TMP_DIR/x10.json" "$DB_ERROR"
[[ "$(dbq "SELECT is_active FROM portal_users WHERE user_id = 3;")" == "t" ]] || fail "agent_bravo was disabled although its audit row could not be written"
[[ "$(dbq "SELECT count(*) FROM portal_sessions WHERE user_id = 3;")" == "$b_sessions" ]] \
  || fail "agent_bravo's sessions changed although the audit row could not be written"
expect 200 GET /api/cases "$B_TOKEN" - "$TMP_DIR/x11.json"
[[ "$(json_get "$TMP_DIR/x11.json" count)" == "2" ]] || fail "agent_bravo session should still work after the rolled-back disable"

dbq "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_user_id, event_kind, target_ref, decision, result_count FROM access_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" > "$TMP_DIR/audit.json"

D_ID="$D_ID" INV1_ID="$INV1_ID" INV2_ID="$INV2_ID" \
SECRETS="$(printf '%s\n' "$A_TOKEN" "$B_TOKEN" "$ADMIN_TOKEN" "$D_TOKEN" "$INV1_CODE" "$INV2_CODE" "verify-disabled-session-${TAG}" "verify-expired-session-${TAG}" "outsider-pass-1" "newcomer-pass-1" "$LEAK_PASS" "demo-alpha-pass" "demo-admin-pass" "demo-bravo-pass")" \
python3 - "$TMP_DIR/audit.json" "$PII_MARKERS" <<'PY'
import json, os, sys
raw = open(sys.argv[1], encoding="utf-8").read()
rows = json.loads(raw)
D, I1, I2 = int(os.environ["D_ID"]), os.environ["INV1_ID"], os.environ["INV2_ID"]
N = None
expected = [
    # [1] registration
    (N, "register", "self_registration", "denied_no_invite", 0),
    (N, "register", "self_registration", "denied_invalid_invite", 0),
    (N, "login", "login", "denied_invalid_credentials", 0),
    (N, "register", "self_registration", "denied_invalid_input", 0),
    (2, "login", "login", "allowed", 1),
    (2, "invite_create", "invitation", "denied_forbidden", 0),
    (N, "invite_create", "invitation", "denied_unauthenticated", 0),
    (1, "login", "login", "allowed", 1),
    (1, "invite_create", f"invite:{I1}", "allowed", 1),
    (D, "register", f"invite:{I1}", "allowed", 1),
    (N, "register", "self_registration", "denied_invalid_invite", 0),
    (N, "login", "login", "denied_invalid_credentials", 0),
    (1, "invite_create", f"invite:{I2}", "allowed", 1),
    (N, "register", "self_registration", "denied_invalid_invite", 0),
    (D, "login", "login", "allowed", 1),
    (D, "case_list", "my_cases", "allowed", 0),
    # [2] per-user restriction
    (2, "case_list", "my_cases", "allowed", 2),
    (2, "case_list", "my_cases", "allowed", 2),
    (3, "login", "login", "allowed", 1),
    (3, "case_list", "my_cases", "allowed", 2),
    (2, "case_detail", "case:1", "allowed", 1),
    (3, "case_detail", "case:3", "allowed", 1),
    (2, "case_detail", "case:3", "denied_forbidden", 0),
    (2, "case_detail", "case:5", "denied_forbidden", 0),
    (2, "case_detail", "case:6", "denied_forbidden", 0),
    (2, "case_detail", "case:9999", "denied_forbidden", 0),
    (3, "case_detail", "case:1", "denied_forbidden", 0),
    (D, "case_detail", "case:1", "denied_forbidden", 0),
    (N, "case_list", "my_cases", "denied_unauthenticated", 0),
    (N, "case_detail", "case:1", "denied_unauthenticated", 0),
    (N, "case_detail", "case:1", "denied_unauthenticated", 0),
    (2, "case_detail", "case:invalid", "denied_invalid_input", 0),
    # [4] disable / sessions
    (2, "user_disable", f"user:{D}", "denied_forbidden", 0),
    (1, "user_disable", f"user:{D}", "allowed", 1),
    (N, "case_list", "my_cases", "denied_unauthenticated", 0),
    (N, "login", "login", "denied_invalid_credentials", 0),
    (N, "case_list", "my_cases", "denied_unauthenticated", 0),
    (N, "case_list", "my_cases", "denied_unauthenticated", 0),
    (2, "case_list", "my_cases", "allowed", 2),
    (1, "user_disable", "user:9999", "denied_not_found", 0),
    # 監査ログに書けなかった無効化・ログインは、記録も処理も残らない
    (3, "case_list", "my_cases", "allowed", 2),
]
actual = [(r["actor_user_id"], r["event_kind"], r["target_ref"], r["decision"], r["result_count"]) for r in rows]
if actual != expected:
    for i in range(max(len(actual), len(expected))):
        a = actual[i] if i < len(actual) else None
        e = expected[i] if i < len(expected) else None
        if a != e:
            sys.exit(f"FAIL: audit row #{i + 1} mismatch: expected {e}, got {a} (expected {len(expected)} rows, got {len(actual)})")
for m in json.loads(sys.argv[2]):
    if m in raw:
        sys.exit(f"FAIL: personal data marker '{m}' leaked into access_audit_logs")
for s in os.environ["SECRETS"].splitlines():
    if s and s in raw:
        sys.exit("FAIL: a password, session token or invitation code leaked into access_audit_logs")
print(f"PASS [4]: disable revoked sessions; an unwritable audit log rolled back disable/login; all {len(actual)} audited decisions matched 1-to-1 with zero personal data or secrets.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
