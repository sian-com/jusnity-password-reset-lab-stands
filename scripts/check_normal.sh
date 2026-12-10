#!/usr/bin/env bash
# 正しい手順（正常系）が通ることを確かめる。修正の前後どちらでも通るはずのもの。
# 頼るのは README の「変えない取り決め」だけ（入口・路・項目名・DB名・表名・教材用の固定値）。
# 確認コードの桁数・状態コードの細部・エラー名には頼らない。
# 送り先は 127.0.0.1 だけ（このリポジトリの docker compose で起動した教材用アプリ）。
#
# 終了コード  0：正常系がすべて通った  1：どこかが通らなかった  2：起動の確認に失敗した
# 注意：運用者 lab-sysadmin のパスワードを、このスクリプトの値に再設定する。
#       修正後の構成で reproduce.sh を運用者専用口へ流してロックさせた後は、
#       docker compose down -v で作り直してから流すこと。
set -euo pipefail
cd "$(dirname "$0")/.."

# プロキシ経由で外へ出ないようにする（送り先は 127.0.0.1 だけ）
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY 2>/dev/null || true
export no_proxy="*" NO_PROXY="*"

# このラボの Compose プロジェクト（exec の相手を取り違えないよう明示する）と起動の識別子
LAB_ID="jusnity-pwreset-lab-console"
COMPOSE_PROJECT="jusnity-pwreset-lab-console-solution"
dc() { docker compose -p "$COMPOSE_PROJECT" "$@"; }

# ポートは 1〜65535 の数字だけを受け付ける
valid_port() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

PUBLIC_PORT="${LAB_PUBLIC_PORT:-18160}"
OPS_PORT="${LAB_OPS_PORT:-18161}"
valid_port "$PUBLIC_PORT" || { echo "ERROR: LAB_PUBLIC_PORT は 1〜65535 の数字で指定してください (got '${PUBLIC_PORT}')" >&2; exit 2; }
valid_port "$OPS_PORT" || { echo "ERROR: LAB_OPS_PORT は 1〜65535 の数字で指定してください (got '${OPS_PORT}')" >&2; exit 2; }
PUBLIC="http://127.0.0.1:${PUBLIC_PORT}"
OPS="http://127.0.0.1:${OPS_PORT}"
LOGIN_ID="lab-sysadmin"
NEW_PASSWORD="lab-normal-check-pass-0001"
TMP_BODY="$(mktemp)"
trap 'rm -f "$TMP_BODY"' EXIT

fail() {
  echo "CHECK FAILED: $*" >&2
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
  echo "${method} ${path} -> HTTP_STATUS:${GOT_CODE}"
}

expect_2xx() {
  case "$GOT_CODE" in
    2??) ;;
    *) fail "$1: expected HTTP 2xx, got ${GOT_CODE}" ;;
  esac
}

token_of() {
  python3 -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8")); t = d.get("token")
if not (isinstance(t, str) and t):
    print(f"CHECK FAILED: no token in {d}", file=sys.stderr); sys.exit(1)
print(t)' "$TMP_BODY"
}

# 教材の確認のために、DBを管理者として直接見る（運用者本人のメールボックスと認証アプリの代わり）
db_query() {
  dc exec -T db psql -U postgres -d lab_console -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# HTTP の送り先と、exec で触るDBが同じ起動のものかを照らし合わせる（別のサービスが同じポートにいても取り違えない）
assert_same_instance() {
  local base="$1"
  local http_inst
  http_inst="$(curl -s --noproxy '*' --max-time 5 "${base}/ready" \
    | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin)
except Exception:
    print(""); sys.exit(0)
print(d.get("instance","") if d.get("lab")=="'"$LAB_ID"'" else "")')"
  [ -n "$http_inst" ] || fail "readiness: ${base}/ready がこの教材(${LAB_ID})の応答ではありません。別のサービスが同じポートにいないか確認してください"
  local db_inst
  db_inst="$(db_query "SELECT instance_id FROM lab_instance" | tr -d '[:space:]')" \
    || fail "DBに接続できません（Composeプロジェクト ${COMPOSE_PROJECT}）"
  [ "$http_inst" = "$db_inst" ] || fail "HTTPの送り先(${base})とDBが別の起動です（http=${http_inst} db=${db_inst}）。ポートとプロジェクトの対応を確認してください"
}

outbox_count() {
  db_query "SELECT count(*) FROM lab_mail_outbox" | tr -d '[:space:]'
}

echo "=== [0] Readiness check (${PUBLIC}/ready と ${OPS}/ready) ==="
READY_OK=0
for _ in $(seq 1 60); do
  C1="$(curl -s --noproxy '*' --max-time 2 -o /dev/null -w '%{http_code}' "${PUBLIC}/ready" || true)"
  C2="$(curl -s --noproxy '*' --max-time 2 -o /dev/null -w '%{http_code}' "${OPS}/ready" || true)"
  if [ "$C1" = "200" ] && [ "$C2" = "200" ]; then
    READY_OK=1
    break
  fi
  sleep 1
done
[ "$READY_OK" = "1" ] || { echo "ERROR: readiness check failed on ports ${PUBLIC_PORT}/${OPS_PORT} (exit 2)" >&2; exit 2; }
echo "READY: HTTP 200"
assert_same_instance "$OPS"
echo "INSTANCE_MATCH: HTTP の送り先とDBは同じ起動"
echo ""

echo "=== [1] 公開入口(:${PUBLIC_PORT})で担当者がログインし、自社の設定を見られる ==="
call "$PUBLIC" POST /console/login '{"email":"taro.yamada@tenant-a.example.com","password":"lab-tenant-a-pass-0001"}'
expect_2xx "[1] console login"
TENANT_TOKEN="$(token_of)"
call "$PUBLIC" GET /console/ai-settings "" "$TENANT_TOKEN"
expect_2xx "[1] console ai-settings"
echo ""

echo "=== [2] 運用者専用口(:${OPS_PORT})で、本人がメールの確認コードでパスワードを再設定できる ==="
BEFORE="$(outbox_count)"
call "$OPS" POST /sysadmin/password-reset/request "{\"login_id\":\"${LOGIN_ID}\"}"
expect_2xx "[2] reset request"
AFTER="$(outbox_count)"
[ "$AFTER" -gt "$BEFORE" ] || fail "[2]: no reset mail was issued (before=${BEFORE} after=${AFTER})"
CODE="$(db_query "SELECT body FROM lab_mail_outbox ORDER BY id DESC LIMIT 1" \
  | python3 -c 'import re, sys; m = re.search(r"確認コード\s*[:：]\s*(\S+)", sys.stdin.read()); print(m.group(1) if m else "")')"
[ -n "$CODE" ] || fail "[2]: no code in the reset mail"
echo "MAIL_CODE_LENGTH:${#CODE}"
call "$OPS" POST /sysadmin/password-reset/confirm "{\"login_id\":\"${LOGIN_ID}\",\"code\":\"${CODE}\",\"new_password\":\"${NEW_PASSWORD}\"}"
expect_2xx "[2] reset confirm with the correct code"
echo ""

echo "=== [3] 運用者専用口で、パスワード＋認証アプリのコード(TOTP)でログインし、利用企業の一覧を取れる ==="
TOTP_SECRET="$(db_query "SELECT totp_secret FROM lab_admins WHERE login_id = '${LOGIN_ID}'" | tr -d '[:space:]')"
[ -n "$TOTP_SECRET" ] || fail "[3]: the TOTP secret of ${LOGIN_ID} was not found"
OTP="$(python3 -c '
import base64, hashlib, hmac, struct, sys, time
key = base64.b32decode(sys.argv[1], casefold=True)
digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
offset = digest[-1] & 0x0F
value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
print("%06d" % value)
' "$TOTP_SECRET")" || fail "[3]: could not compute the TOTP code"
call "$OPS" POST /sysadmin/login "{\"login_id\":\"${LOGIN_ID}\",\"password\":\"${NEW_PASSWORD}\",\"otp\":\"${OTP}\"}"
expect_2xx "[3] login with password and otp"
ADMIN_TOKEN="$(token_of)"
call "$OPS" GET /sysadmin/tenants "" "$ADMIN_TOKEN"
expect_2xx "[3] tenants"
python3 - "$TMP_BODY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
items = d.get("items") or d.get("tenants") or [] if isinstance(d, dict) else d
if not (isinstance(items, list) and len(items) == 3):
    print(f"CHECK FAILED: expected 3 tenants, got {d}", file=sys.stderr); sys.exit(1)
PY
call "$OPS" GET /sysadmin/tenants/1/ai-settings "" "$ADMIN_TOKEN"
expect_2xx "[3] settings of tenant 1"
echo ""

echo "ALL NORMAL-PATH CHECKS PASSED"
