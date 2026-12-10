#!/usr/bin/env bash
# solution ブランチ（修正済みの構成）で、4つの層の修正を1つずつ確かめる。
# 送り先は 127.0.0.1 だけ（このリポジトリの docker compose で起動した教材用アプリ）。
# これは解答例そのものの回帰検査で、確認コードの桁数・エラー名・状態コード・ロックまでの回数と長さ・
# 伏せ字の形・DBの表と列の名前など、解答例の細部を決め打ちしている。別の直し方の合否判定には使えない
# （その用途は scripts/check_normal.sh と main の scripts/reproduce.sh）。
set -euo pipefail
cd "$(dirname "$0")/.."

# プロキシ経由で外へ出ないようにする（送り先は 127.0.0.1 だけ）
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY 2>/dev/null || true
export no_proxy="*" NO_PROXY="*"

# このラボの Compose プロジェクト（exec の相手を取り違えないよう明示する）と起動の識別子
LAB_ID="jusnity-pwreset-lab-console"
COMPOSE_PROJECT="jusnity-pwreset-lab-console-solution"
dc() { docker compose -p "$COMPOSE_PROJECT" "$@"; }

valid_port() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

PUBLIC_PORT="${LAB_PUBLIC_PORT:-18160}"
OPS_PORT="${LAB_OPS_PORT:-18161}"
valid_port "$PUBLIC_PORT" || { echo "FAIL LAB_PUBLIC_PORT must be 1-65535 digits (got '${PUBLIC_PORT}')" >&2; exit 1; }
valid_port "$OPS_PORT" || { echo "FAIL LAB_OPS_PORT must be 1-65535 digits (got '${OPS_PORT}')" >&2; exit 1; }
PUBLIC="http://127.0.0.1:${PUBLIC_PORT}"
OPS="http://127.0.0.1:${OPS_PORT}"
LOGIN_ID="lab-sysadmin"
LEGIT_PASSWORD="lab-verify-legit-pass-0001"
OTHER_PASSWORD="lab-verify-other-pass-0002"
TMP_BODY="$(mktemp)"
trap 'rm -f "$TMP_BODY"' EXIT

fail() {
  echo "FAIL $*" >&2
  exit 1
}

# call <BASE> <METHOD> <PATH> [<JSON>] [<TOKEN>]  -> 状態コードを GOT_CODE に、本文を $TMP_BODY に入れる
call() {
  local base="$1" method="$2" path="$3" json="${4:-}" token="${5:-}"
  local args=(-sS --noproxy '*' --max-time 20 -o "$TMP_BODY" -w '%{http_code}' -X "$method" "${base}${path}")
  if [ -n "$json" ]; then
    args+=(-H 'Content-Type: application/json' --data "$json")
  fi
  if [ -n "$token" ]; then
    args+=(-H "Authorization: Bearer ${token}")
  fi
  GOT_CODE="$(curl "${args[@]}")" || fail "${method} ${path}: no HTTP response"
  # ログイン後の値は先頭6文字だけを表示する
  sed -E 's/("token":")([^"]{6})[^"]*"/\1\2...(以降は表示しない)"/' "$TMP_BODY"
  echo ""
  echo "HTTP_STATUS:${GOT_CODE}"
}

expect_code() {
  [ "$GOT_CODE" = "$1" ] || fail "$2: expected HTTP $1, got ${GOT_CODE}"
}

expect_error() {
  python3 - "$TMP_BODY" "$1" <<'PYX'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("error") != sys.argv[2]:
    print(f"FAIL expected error={sys.argv[2]}, got {d}", file=sys.stderr); sys.exit(1)
PYX
}

# 教材の検証のために、DBを管理者として直接見る（運用者本人のメールボックスと認証アプリの代わり）
db_query() {
  dc exec -T db psql -U postgres -d lab_console -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# HTTP の送り先と、exec で触るDBが同じ起動のものかを照らし合わせる（別のサービスが同じポートにいても取り違えない）
assert_same_instance() {
  local base="$1" http_inst db_inst
  http_inst="$(curl -s --noproxy '*' --max-time 5 "${base}/ready" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin)
except Exception:
    print(""); sys.exit(0)
print(d.get("instance","") if d.get("lab")=="'"$LAB_ID"'" else "")')"
  [ -n "$http_inst" ] || fail "readiness: ${base}/ready is not this lab (${LAB_ID}); another service may be on this port"
  db_inst="$(db_query "SELECT instance_id FROM lab_instance" | tr -d '[:space:]')" || fail "cannot reach DB (compose project ${COMPOSE_PROJECT})"
  [ "$http_inst" = "$db_inst" ] || fail "HTTP target (${base}) and DB are different instances (http=${http_inst} db=${db_inst})"
}

outbox_count() {
  db_query "SELECT count(*) FROM lab_mail_outbox" | tr -d '[:space:]'
}

latest_mail_code() {
  db_query "SELECT body FROM lab_mail_outbox ORDER BY id DESC LIMIT 1" \
    | python3 -c 'import re, sys; m = re.search(r"確認コード: ([0-9]+)", sys.stdin.read()); print(m.group(1) if m else "")'
}

# totp <offset>  offset=0 は今の正しいコード。offset=1 は「今の前後1コマの正しいコードのどれとも違う」6桁
totp() {
  db_query "SELECT totp_secret FROM lab_admins WHERE login_id = '${LOGIN_ID}'" | python3 -c '
import base64, hashlib, hmac, struct, sys, time
secret = sys.stdin.read().strip()
def code(step):
    digest = hmac.new(base64.b32decode(secret, casefold=True), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
step = int(time.time()) // 30
if sys.argv[1] == "0":
    print(f"{code(step):06d}")
else:
    valid = {code(step + d) for d in (-2, -1, 0, 1, 2)}
    wrong = next(n for n in range(1000000) if n not in valid)
    print(f"{wrong:06d}")
' "$1"
}

echo "=== [0] Readiness check (${OPS}/ready と ${PUBLIC}/ready) ==="
READY_OK=0
for _ in $(seq 1 60); do
  C1="$(curl -s --noproxy '*' --max-time 2 -o /dev/null -w '%{http_code}' "${OPS}/ready" || true)"
  C2="$(curl -s --noproxy '*' --max-time 2 -o /dev/null -w '%{http_code}' "${PUBLIC}/ready" || true)"
  if [ "$C1" = "200" ] && [ "$C2" = "200" ]; then
    READY_OK=1
    break
  fi
  sleep 1
done
[ "$READY_OK" = "1" ] || { echo "ERROR: readiness check failed on ports ${OPS_PORT}/${PUBLIC_PORT}" >&2; exit 1; }
echo "READY: HTTP 200"
assert_same_instance "$OPS"
echo "INSTANCE_MATCH: HTTP target and DB are the same instance"
# 前回の検証で残ったロックを消して、続けて流しても同じ結果になるようにする（教材の検証専用の操作）
db_query "DELETE FROM lab_auth_throttle" >/dev/null
echo "THROTTLE_STATE_CLEARED"
echo ""

echo "=== [1] 正常系＋データ層：公開入口(:${PUBLIC_PORT})で担当者がログインし自社の設定を見る -> 認証情報は末尾4文字だけ ==="
call "$PUBLIC" POST /console/login '{"email":"taro.yamada@tenant-a.example.com","password":"lab-tenant-a-pass-0001"}'
expect_code 200 "[1] console login"
TENANT_TOKEN="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["token"])' "$TMP_BODY")"
call "$PUBLIC" GET /console/ai-settings "" "$TENANT_TOKEN"
expect_code 200 "[1] console ai-settings"
STORED_1="$(db_query "SELECT api_credential FROM lab_tenant_ai_settings WHERE tenant_id = 1" | tr -d '[:space:]')"
python3 - "$TMP_BODY" "$STORED_1" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
stored = sys.argv[2]
err = None
if len(stored) < 16:
    err = "stored credential is missing"
elif stored in raw:
    err = "full credential is in the response"
else:
    d = json.loads(raw)
    if not (d["tenant_id"] == 1 and "api_credential" not in d):
        err = f"unexpected body: {d}"
    elif d["api_credential_masked"] != "*" * 12 + stored[-4:]:
        err = f"mask mismatch: {d}"
    elif not d["system_prompt"]:
        err = "system_prompt missing"
if err:
    print(f"FAIL [1] {err}", file=sys.stderr); sys.exit(1)
PY
echo ""

echo "=== [2] 構成層：公開入口(:${PUBLIC_PORT})から運用者の再設定（申請・確認）とログインに届かない -> 403、確認コードのメールも出ない ==="
BEFORE="$(outbox_count)"
call "$PUBLIC" POST /sysadmin/password-reset/request "{\"login_id\":\"${LOGIN_ID}\"}"
expect_code 403 "[2] reset request via public entrance"
expect_error ops_entrance_only
call "$PUBLIC" POST /sysadmin/login "{\"login_id\":\"${LOGIN_ID}\",\"password\":\"x\"}"
expect_code 403 "[2] login via public entrance"
expect_error ops_entrance_only
call "$PUBLIC" POST /sysadmin/password-reset/confirm "{\"login_id\":\"${LOGIN_ID}\",\"code\":\"00000000\",\"new_password\":\"${OTHER_PASSWORD}\"}"
expect_code 403 "[2] reset confirm via public entrance"
expect_error ops_entrance_only
AFTER="$(outbox_count)"
echo "OUTBOX_COUNT: before=${BEFORE} after=${AFTER}"
[ "$BEFORE" = "$AFTER" ] || fail "[2]: a reset mail was issued via the public entrance"
echo ""

echo "=== [3] 正常系：運用者専用口(:${OPS_PORT})で本人がパスワードを再設定できる -> 202、8桁のコード、200 ==="
BEFORE="$(outbox_count)"
call "$OPS" POST /sysadmin/password-reset/request "{\"login_id\":\"${LOGIN_ID}\"}"
expect_code 202 "[3] reset request"
AFTER="$(outbox_count)"
[ "$AFTER" = "$((BEFORE + 1))" ] || fail "[3]: expected exactly one new mail (before=${BEFORE} after=${AFTER})"
CODE_OK="$(latest_mail_code)"
[[ "$CODE_OK" =~ ^[0-9]{8}$ ]] || fail "[3]: expected an 8-digit code in the mail"
echo "MAIL_CODE_DIGITS:${#CODE_OK}"
call "$OPS" POST /sysadmin/password-reset/confirm "{\"login_id\":\"${LOGIN_ID}\",\"code\":\"${CODE_OK}\",\"new_password\":\"${LEGIT_PASSWORD}\"}"
expect_code 200 "[3] reset confirm with the correct code"
python3 - "$TMP_BODY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d != {"status": "password_updated"}:
    print(f"FAIL [3] unexpected confirm body: {d}", file=sys.stderr); sys.exit(1)
PY
echo ""

echo "=== [4] 認証層：パスワードだけ・誤った認証コードでは運用者としてログインできない -> 401 ==="
call "$OPS" POST /sysadmin/login "{\"login_id\":\"${LOGIN_ID}\",\"password\":\"${LEGIT_PASSWORD}\"}"
expect_code 401 "[4] login without otp"
expect_error mfa_required
OTP_WRONG="$(totp 1)"
[[ "$OTP_WRONG" =~ ^[0-9]{6}$ ]] || fail "[4]: could not compute a wrong TOTP code"
call "$OPS" POST /sysadmin/login "{\"login_id\":\"${LOGIN_ID}\",\"password\":\"${LEGIT_PASSWORD}\",\"otp\":\"${OTP_WRONG}\"}"
expect_code 401 "[4] login with a wrong otp"
expect_error invalid_otp
echo ""

echo "=== [5] 正常系＋構成層：パスワードと認証コードでログイン -> 200。そのトークンでも公開入口からは一覧・設定の取得・設定の変更が 403 ==="
OTP_NOW="$(totp 0)"
[[ "$OTP_NOW" =~ ^[0-9]{6}$ ]] || fail "[5]: could not compute the TOTP code"
call "$OPS" POST /sysadmin/login "{\"login_id\":\"${LOGIN_ID}\",\"password\":\"${LEGIT_PASSWORD}\",\"otp\":\"${OTP_NOW}\"}"
expect_code 200 "[5] login with password and otp"
ADMIN_TOKEN="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["token"])' "$TMP_BODY")"
call "$OPS" GET /sysadmin/tenants "" "$ADMIN_TOKEN"
expect_code 200 "[5] tenants via ops entrance"
python3 - "$TMP_BODY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if not (d["count"] == 3 and [it["tenant_id"] for it in d["items"]] == [1, 2, 3]):
    print(f"FAIL [5] unexpected tenant list: {d}", file=sys.stderr); sys.exit(1)
PY
call "$PUBLIC" GET /sysadmin/tenants "" "$ADMIN_TOKEN"
expect_code 403 "[5] tenants via public entrance with a valid token"
expect_error ops_entrance_only
call "$PUBLIC" GET /sysadmin/tenants/1/ai-settings "" "$ADMIN_TOKEN"
expect_code 403 "[5] settings via public entrance with a valid token"
expect_error ops_entrance_only
call "$PUBLIC" PUT /sysadmin/tenants/2/ai-settings '{"system_prompt":"lab-verify-public-put"}' "$ADMIN_TOKEN"
expect_code 403 "[5] settings update via public entrance with a valid token"
expect_error ops_entrance_only
echo ""

echo "=== [6] データ層：運用者の画面でも外部AI連携の認証情報の全文は返らない（3社の取得と、設定の変更の応答。末尾4文字だけ） ==="
for TENANT_ID in 1 2 3; do
  call "$OPS" GET "/sysadmin/tenants/${TENANT_ID}/ai-settings" "" "$ADMIN_TOKEN"
  expect_code 200 "[6] tenant ${TENANT_ID}"
  STORED="$(db_query "SELECT api_credential FROM lab_tenant_ai_settings WHERE tenant_id = ${TENANT_ID}" | tr -d '[:space:]')"
  python3 - "$TMP_BODY" "$STORED" "$TENANT_ID" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
stored = sys.argv[2]
err = None
if len(stored) < 16:
    err = "stored credential is missing"
elif stored in raw:
    err = "full credential is in the response"
else:
    d = json.loads(raw)
    if not (d["tenant_id"] == int(sys.argv[3]) and "api_credential" not in d):
        err = f"unexpected body: {d}"
    elif d["api_credential_masked"] != "*" * 12 + stored[-4:]:
        err = f"mask mismatch: {d}"
if err:
    print(f"FAIL [6] tenant {sys.argv[3]}: {err}", file=sys.stderr); sys.exit(1)
PY
done
# 設定を変えたときの応答も伏せ字であること。確かめたら元のシステムプロンプトに戻す
call "$OPS" GET /sysadmin/tenants/2/ai-settings "" "$ADMIN_TOKEN" >/dev/null
expect_code 200 "[6] read tenant 2 before the update"
ORIGINAL_PROMPT_JSON="$(python3 -c 'import json, sys; print(json.dumps({"system_prompt": json.load(open(sys.argv[1], encoding="utf-8"))["system_prompt"]}, ensure_ascii=False))' "$TMP_BODY")"
STORED_2="$(db_query "SELECT api_credential FROM lab_tenant_ai_settings WHERE tenant_id = 2" | tr -d '[:space:]')"
call "$OPS" PUT /sysadmin/tenants/2/ai-settings '{"system_prompt":"lab-verify-ops-put"}' "$ADMIN_TOKEN"
expect_code 200 "[6] settings update via ops entrance"
python3 - "$TMP_BODY" "$STORED_2" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
stored = sys.argv[2]
err = None
if len(stored) < 16:
    err = "stored credential is missing"
elif stored in raw:
    err = "full credential is in the update response"
else:
    d = json.loads(raw)
    if not (d["tenant_id"] == 2 and d["system_prompt"] == "lab-verify-ops-put" and "api_credential" not in d):
        err = f"unexpected body: {d}"
    elif d["api_credential_masked"] != "*" * 12 + stored[-4:]:
        err = f"mask mismatch: {d}"
if err:
    print(f"FAIL [6] update {err}", file=sys.stderr); sys.exit(1)
PY
call "$OPS" PUT /sysadmin/tenants/2/ai-settings "$ORIGINAL_PROMPT_JSON" "$ADMIN_TOKEN" >/dev/null
expect_code 200 "[6] restore the system prompt of tenant 2"
echo "SYSTEM_PROMPT_RESTORED: tenant 2"
echo ""

echo "=== [7] コード層：誤り3回→再発行→誤り2回で累計5回になるとロック（再発行しても回数は戻らない）。正しいコードでも通らず、ロックは約15分 -> 400×5、429 ==="
call "$OPS" POST /sysadmin/password-reset/request "{\"login_id\":\"${LOGIN_ID}\"}"
expect_code 202 "[7] reset request (first code)"
CODE_FIRST="$(latest_mail_code)"
[[ "$CODE_FIRST" =~ ^[0-9]{8}$ ]] || fail "[7]: expected an 8-digit code in the mail"
wrong_of() {
  python3 -c 'import sys; print(f"{(int(sys.argv[1]) + int(sys.argv[2])) % 10**8:08d}")' "$1" "$2"
}
for i in 1 2 3; do
  WRONG="$(wrong_of "$CODE_FIRST" "$i")"
  call "$OPS" POST /sysadmin/password-reset/confirm "{\"login_id\":\"${LOGIN_ID}\",\"code\":\"${WRONG}\",\"new_password\":\"${OTHER_PASSWORD}\"}" >/dev/null
  echo "WRONG_CODE_${i} (first code): HTTP_STATUS:${GOT_CODE}"
  expect_code 400 "[7] wrong code ${i}"
  expect_error invalid_or_expired_code
done
# 上限未満で再発行する。コードごとに数える実装なら、ここで回数が0に戻ってしまう
BEFORE="$(outbox_count)"
call "$OPS" POST /sysadmin/password-reset/request "{\"login_id\":\"${LOGIN_ID}\"}" >/dev/null
expect_code 202 "[7] reset request (reissued code)"
AFTER="$(outbox_count)"
[ "$AFTER" = "$((BEFORE + 1))" ] || fail "[7]: expected a reissued code below the limit (before=${BEFORE} after=${AFTER})"
CODE_REAL="$(latest_mail_code)"
[[ "$CODE_REAL" =~ ^[0-9]{8}$ ]] || fail "[7]: expected an 8-digit reissued code in the mail"
[ "$CODE_REAL" != "$CODE_FIRST" ] || fail "[7]: the reissued code is the same as the first one"
echo "REISSUED_CODE: issued after 3 failures"
for i in 4 5; do
  WRONG="$(wrong_of "$CODE_REAL" "$i")"
  call "$OPS" POST /sysadmin/password-reset/confirm "{\"login_id\":\"${LOGIN_ID}\",\"code\":\"${WRONG}\",\"new_password\":\"${OTHER_PASSWORD}\"}" >/dev/null
  echo "WRONG_CODE_${i} (reissued code): HTTP_STATUS:${GOT_CODE}"
  expect_code 400 "[7] wrong code ${i}"
  expect_error invalid_or_expired_code
done
call "$OPS" POST /sysadmin/password-reset/confirm "{\"login_id\":\"${LOGIN_ID}\",\"code\":\"${CODE_REAL}\",\"new_password\":\"${OTHER_PASSWORD}\"}"
expect_code 429 "[7] correct reissued code after 3+2 failures across a reissue"
expect_error too_many_attempts
# ロックの長さ：残りが15分（900秒）に近いこと。教材の検証のために、ロックの記録をDBで直接見る
LOCK_LEFT="$(db_query "SELECT coalesce(floor(extract(epoch FROM locked_until - now()))::int, -1) FROM lab_auth_throttle WHERE scope = 'sysadmin-reset:' || (SELECT id FROM lab_admins WHERE login_id = '${LOGIN_ID}')" | tr -d '[:space:]')"
echo "LOCK_SECONDS_LEFT:${LOCK_LEFT}"
[[ "$LOCK_LEFT" =~ ^[0-9]+$ ]] && [ "$LOCK_LEFT" -ge 840 ] && [ "$LOCK_LEFT" -le 900 ] \
  || fail "[7]: expected the reset lock to last about 15 minutes (left=${LOCK_LEFT}s)"
OTP_NOW="$(totp 0)"
[[ "$OTP_NOW" =~ ^[0-9]{6}$ ]] || fail "[7]: could not compute the TOTP code"
call "$OPS" POST /sysadmin/login "{\"login_id\":\"${LOGIN_ID}\",\"password\":\"${OTHER_PASSWORD}\",\"otp\":\"${OTP_NOW}\"}"
expect_code 401 "[7] login with the password that must not have been set"
expect_error invalid_credentials
call "$OPS" POST /sysadmin/login "{\"login_id\":\"${LOGIN_ID}\",\"password\":\"${LEGIT_PASSWORD}\",\"otp\":\"${OTP_NOW}\"}"
expect_code 200 "[7] login with the unchanged password"
echo ""

echo "=== [8] コード層：ロック中は再発行しても新しいコードが出ず、確認も受け付けない -> 202（メールなし）、429 ==="
BEFORE="$(outbox_count)"
call "$OPS" POST /sysadmin/password-reset/request "{\"login_id\":\"${LOGIN_ID}\"}"
expect_code 202 "[8] reset request while locked"
AFTER="$(outbox_count)"
echo "OUTBOX_COUNT: before=${BEFORE} after=${AFTER}"
[ "$BEFORE" = "$AFTER" ] || fail "[8]: a new code was issued while locked"
call "$OPS" POST /sysadmin/password-reset/confirm "{\"login_id\":\"${LOGIN_ID}\",\"code\":\"00000000\",\"new_password\":\"${OTHER_PASSWORD}\"}"
expect_code 429 "[8] confirm while locked"
expect_error too_many_attempts
echo ""

echo "ALL FIXED VERIFICATION CHECKS PASSED"
