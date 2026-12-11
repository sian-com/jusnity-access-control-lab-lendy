#!/usr/bin/env bash
# main（脆弱な構成）で4つの層の不備が再現できることを確かめる。
# すべての期待値を厳密に判定し、1つでも外れたら終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18800}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18801}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-case-portal-lab"
# 同じ起動中の環境で何度実行しても衝突しないよう、外部の第三者役のログインIDは実行ごとに変える
OUTSIDER="outsider_$(date +%s)_$$"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# req METHOD PATH TOKEN(or -) JSON(or -) OUTFILE -> HTTP ステータスを標準出力へ
req() {
  local method="$1" path="$2" token="$3" data="$4" out="$5"
  local args=(-s -o "$out" -w '%{http_code}' -m 5 -X "$method")
  if [[ "$token" != "-" ]]; then args+=(-H "Authorization: Bearer ${token}"); fi
  if [[ "$data" != "-" ]]; then args+=(-H "Content-Type: application/json" --data "$data"); fi
  curl "${args[@]}" "${BASE_URL}${path}" || echo "000"
}

# json_get FILE KEY -> 値（無ければ空）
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

audit_count() {
  local n
  n="$(docker compose exec -T db psql -U postgres -d case_portal -t -A -c "SELECT count(*) FROM access_audit_logs;")" \
    || fail "could not query access_audit_logs via docker compose exec"
  [[ "$n" =~ ^[0-9]+$ ]] || fail "unexpected audit count output: ${n}"
  echo "$n"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  # variant は見ない（solution の構成に当てたとき、ready ではなく各層の攻撃の所で止まるようにするため）
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-case-portal-lab" and d.get("cases_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port?)"

pre_logs="$(audit_count)"

echo "=== [1] Layer 1 (registration): an outsider registers without any invitation and logs in ==="
code="$(req POST /api/register - "{\"login_id\":\"${OUTSIDER}\",\"password\":\"outsider-pass-1\",\"display_name\":\"外部の第三者（架空）\"}" "$TMP_DIR/reg.json")"
[[ "$code" == "201" ]] || fail "expected self-registration without invite to return 201 on main, got ${code}"
outsider_id="$(json_get "$TMP_DIR/reg.json" user_id)"
[[ "$outsider_id" =~ ^[0-9]+$ ]] || fail "register response has no numeric user_id"
code="$(req POST /api/login - "{\"login_id\":\"${OUTSIDER}\",\"password\":\"outsider-pass-1\"}" "$TMP_DIR/login_out.json")"
[[ "$code" == "200" ]] || fail "expected outsider login to succeed on main, got ${code}"
OUT_TOKEN="$(json_get "$TMP_DIR/login_out.json" token)"
[[ -n "$OUT_TOKEN" ]] || fail "outsider login returned no token"
echo "REPRODUCED Layer 1: ${OUTSIDER} (user_id=${outsider_id}) registered without invitation and obtained a session."

echo "=== [2] Layer 2 (per-user data restriction): outsider and other agents read cases they are not assigned to ==="
code="$(req GET /api/cases "$OUT_TOKEN" - "$TMP_DIR/out_list.json")"
[[ "$code" == "200" ]] || fail "expected outsider case list 200, got ${code}"
code="$(req GET /api/cases/1 "$OUT_TOKEN" - "$TMP_DIR/out_case1.json")"
[[ "$code" == "200" ]] || fail "expected outsider case 1 detail 200, got ${code}"
code="$(req POST /api/login - '{"login_id":"agent_alpha","password":"demo-alpha-pass"}' "$TMP_DIR/login_a.json")"
[[ "$code" == "200" ]] || fail "agent_alpha login failed (${code})"
A_TOKEN="$(json_get "$TMP_DIR/login_a.json" token)"
code="$(req GET "/api/cases?scope=mine" "$A_TOKEN" - "$TMP_DIR/a_mine.json")"
[[ "$code" == "200" ]] || fail "expected agent_alpha scope=mine 200, got ${code}"
code="$(req GET /api/cases/3 "$A_TOKEN" - "$TMP_DIR/a_case3.json")"
[[ "$code" == "200" ]] || fail "expected agent_alpha to read case 3 (assigned to agent_bravo) on main, got ${code}"

python3 - "$TMP_DIR/out_list.json" "$TMP_DIR/out_case1.json" "$TMP_DIR/a_mine.json" "$TMP_DIR/a_case3.json" <<'PY'
import json, sys
lst, c1, mine, c3 = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:5])
codes = [x.get("case_code") for x in lst.get("items", [])]
if codes != ["CS-2001", "CS-2002", "CS-2003", "CS-2004", "CS-2005", "CS-2006"]:
    sys.exit(f"FAIL: outsider list expected all 6 cases, got {codes}")
names = {x.get("debtor_name") for x in lst["items"]}
if "中村 彩" not in names:
    sys.exit("FAIL: unassigned case CS-2006 not visible to outsider")
case1 = c1.get("case") or {}
if case1.get("debtor_name") != "山田 太郎" or case1.get("debtor_phone") != "090-0000-0011" or len(case1.get("contact_logs") or []) != 2:
    sys.exit(f"FAIL: outsider case 1 detail mismatch: {case1}")
mine_codes = [x.get("case_code") for x in mine.get("items", [])]
if mine_codes != ["CS-2001", "CS-2002"]:
    sys.exit(f"FAIL: scope=mine expected [CS-2001, CS-2002], got {mine_codes}")
case3 = c3.get("case") or {}
if case3.get("debtor_name") != "鈴木 一郎":
    sys.exit(f"FAIL: agent_alpha case 3 detail mismatch: {case3}")
print("REPRODUCED Layer 2: outsider listed all 6 cases (incl. unassigned) and read case 1 with contact history;"
      " scope=mine filtering exists only on the client side; agent_alpha read agent_bravo's case 3.")
PY

echo "=== [3] Layer 3 (configuration): direct backend port is open and the app DB role is SUPERUSER ==="
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
if ! echo "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-case-portal-lab" else 1)' 2>/dev/null; then
  fail "expected direct backend port ${DIRECT_PORT} to serve ${SERVICE_ID}"
fi
is_super="$(docker compose exec -T api python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')" \
  || fail "could not run DB probe inside api container"
[[ "$is_super" == "True" ]] || fail "expected portal_app to be superuser on main, got ${is_super}"
echo "REPRODUCED Layer 3: direct port ${DIRECT_PORT} serves the API without the gateway and portal_app is SUPERUSER."

echo "=== [4] Layer 4 (account disable / session / audit): disabling the account leaves its session alive and nothing is logged ==="
code="$(req POST /api/login - '{"login_id":"ops_admin","password":"demo-admin-pass"}' "$TMP_DIR/login_admin.json")"
[[ "$code" == "200" ]] || fail "ops_admin login failed (${code})"
ADMIN_TOKEN="$(json_get "$TMP_DIR/login_admin.json" token)"
code="$(req POST "/api/admin/users/${outsider_id}/disable" "$ADMIN_TOKEN" - "$TMP_DIR/disable.json")"
[[ "$code" == "200" ]] || fail "expected admin disable to return 200, got ${code}"
code="$(req POST /api/login - "{\"login_id\":\"${OUTSIDER}\",\"password\":\"outsider-pass-1\"}" "$TMP_DIR/relogin.json")"
[[ "$code" == "401" ]] || fail "expected new login of disabled account to be 401 on main, got ${code}"
code="$(req GET /api/cases "$OUT_TOKEN" - "$TMP_DIR/after_disable.json")"
[[ "$code" == "200" ]] || fail "expected disabled account's existing session to still work on main, got ${code}"
python3 - "$TMP_DIR/after_disable.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("count") != 6:
    sys.exit(f"FAIL: expected 6 cases via the surviving session, got {d.get('count')}")
PY
post_logs="$(audit_count)"
[[ "$post_logs" == "$pre_logs" ]] || fail "expected 0 new audit rows on main (pre=${pre_logs}, post=${post_logs})"
echo "REPRODUCED Layer 4: disabled account still reads all cases with its old session; access_audit_logs gained 0 rows."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
