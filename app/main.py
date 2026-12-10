"""教材用の小さな管理コンソールAPI（修正済みの構成。解答例）。

利用企業（テナント）ごとのAI機能の設定を持つSaaSの管理画面を、学習用に小さく創作したものです。
実在するサービスの実装を写したものではありません。データはすべて架空です。

入口：
  /console/*   利用企業の担当者が使う機能（自社の設定だけ見られる）
  /sysadmin/*  運用者（システム管理者）が使う機能（全社の設定を見られる・変えられる）
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

DB_DSN = os.environ.get(
    "DATABASE_URL",
    "postgresql://lab_app:lab_app_local_only_pw@db:5432/lab_console",
)

RESET_CODE_DIGITS = 8            # 確認コードの桁数（1億通り）
RESET_CODE_TTL_SECONDS = 600     # 確認コードの有効期限（10分）
RESET_MAX_FAILURES = 5           # 確認コードの失敗がこの回数に達したら再設定をロックする（コードを再発行しても回数は戻らない）
RESET_WINDOW_SECONDS = 900       # 失敗を数える時間の幅（15分）
RESET_LOCK_SECONDS = 900         # ロックの長さ（15分）。この間は確認も再発行も受け付けない
SESSION_TTL_SECONDS = 1800       # ログイン後のトークンの有効期限（30分）
LOGIN_MAX_FAILURES = 5           # ログインの失敗がこの回数に達したらロックする
LOGIN_WINDOW_SECONDS = 900       # 失敗を数える時間の幅（15分）
LOGIN_LOCK_SECONDS = 900         # ロックの長さ（15分）
LAB_ID = "jusnity-pwreset-lab-console"  # /ready で返す、この教材の識別子（スクリプトが別のサービスと取り違えないため）

# 行ロックを待つのは最大5秒まで（待ちが長引いた要求は失敗させる）
pool = ConnectionPool(DB_DSN, min_size=1, max_size=8, open=False,
                      kwargs={"options": "-c lock_timeout=5000"})


@asynccontextmanager
async def lifespan(_app: FastAPI):
    pool.open(wait=False)
    yield
    pool.close()


# 自動生成のAPI一覧（/docs など）は出さない
app = FastAPI(
    title="Lab Admin Console (Fixed Lab)",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


# ---------- 入力の形 ----------

class ConsoleLoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=128)
    password: str = Field(min_length=1, max_length=128)


class SysadminLoginIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    otp: Optional[str] = Field(default=None, max_length=16)


class ResetRequestIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)


class ResetConfirmIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    code: str = Field(min_length=1, max_length=32)
    new_password: str = Field(min_length=12, max_length=128)


class AiSettingsUpdateIn(BaseModel):
    system_prompt: str = Field(min_length=1, max_length=2000)


# ---------- 部品 ----------

def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_hex, hash_hex = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
            n=int(n), r=int(r), p=int(p), dklen=len(hash_hex) // 2,
        )
        return hmac.compare_digest(digest.hex(), hash_hex)
    except Exception:
        return False


# 存在しないIDでも同じだけ計算して、応答の速さでIDの有無が分からないようにするための値
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))


def totp_code(secret_b32: str, step: int) -> str:
    """TOTP（RFC 6238。SHA-1・30秒・6桁）"""
    key = base64.b32decode(secret_b32, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def verify_totp(secret_b32: str, otp: Optional[str]) -> bool:
    if not otp or not re.fullmatch(r"[0-9]{6}", otp):
        return False
    now_step = int(time.time()) // 30
    ok = False
    for delta in (-1, 0, 1):  # 時計のずれを前後1コマまで許す
        if hmac.compare_digest(totp_code(secret_b32, now_step + delta), otp):
            ok = True
    return ok


# 時刻は行ロックを取ったあとの実時刻（clock_timestamp()）で比べる。
# now() はトランザクションの開始時刻なので、ロックを待った分だけ古くなる。

def unknown_scope(kind: str, login_id: str) -> str:
    """存在しないIDにも、存在するIDと同じ数え方とロックを当てるための scope（IDそのものは保存しない）。"""
    return f"{kind}:unknown:{sha256_hex(login_id)}"


def throttle_is_locked(cur, scope: str) -> bool:
    """scope の行を作ってロックを取り（同じ scope の要求を1件ずつ処理する）、ロック中かどうかを返す。"""
    cur.execute(
        "INSERT INTO lab_auth_throttle (scope) VALUES (%s) ON CONFLICT (scope) DO NOTHING",
        (scope,),
    )
    cur.execute(
        "SELECT locked_until IS NOT NULL AND locked_until > clock_timestamp() "
        "FROM lab_auth_throttle WHERE scope = %s FOR UPDATE",
        (scope,),
    )
    return bool(cur.fetchone()[0])


def throttle_record_failure(cur, scope: str, max_failures: int, window_seconds: int, lock_seconds: int) -> bool:
    """失敗を1回数える。上限に達したらロックして True を返す。先に throttle_is_locked を呼んでおくこと。"""
    cur.execute(
        """
        UPDATE lab_auth_throttle
           SET failed_count = CASE
                   WHEN window_started_at IS NULL OR window_started_at < clock_timestamp() - make_interval(secs => %(win)s)
                   THEN 1 ELSE failed_count + 1 END,
               window_started_at = CASE
                   WHEN window_started_at IS NULL OR window_started_at < clock_timestamp() - make_interval(secs => %(win)s)
                   THEN clock_timestamp() ELSE window_started_at END
         WHERE scope = %(scope)s
     RETURNING failed_count
        """,
        {"scope": scope, "win": window_seconds},
    )
    if cur.fetchone()[0] < max_failures:
        return False
    cur.execute(
        "UPDATE lab_auth_throttle SET locked_until = clock_timestamp() + make_interval(secs => %s), "
        "failed_count = 0, window_started_at = NULL WHERE scope = %s",
        (lock_seconds, scope),
    )
    return True


def throttle_prune_unknown(cur) -> None:
    """存在しないIDの記録は、ロックと窓が切れて1日たったら消す（表が増え続けないように）。"""
    cur.execute(
        "DELETE FROM lab_auth_throttle WHERE scope LIKE '%%:unknown:%%' "
        "AND coalesce(greatest(locked_until, window_started_at), '-infinity') < clock_timestamp() - interval '1 day'"
    )


def throttle_clear(cur, scope: str) -> None:
    cur.execute(
        "UPDATE lab_auth_throttle SET failed_count = 0, window_started_at = NULL, locked_until = NULL "
        "WHERE scope = %s",
        (scope,),
    )


def new_session(cur, kind: str, subject_id: int, tenant_id: Optional[int]) -> str:
    token = secrets.token_urlsafe(32)
    cur.execute("DELETE FROM lab_sessions WHERE expires_at < clock_timestamp()")
    cur.execute(
        "INSERT INTO lab_sessions (token_hash, subject_kind, subject_id, tenant_id, expires_at) "
        "VALUES (%s, %s, %s, %s, clock_timestamp() + make_interval(secs => %s))",
        (sha256_hex(token), kind, subject_id, tenant_id, SESSION_TTL_SECONDS),
    )
    return token


def session_of(cur, authorization: Optional[str], kind: str):
    """Authorization: Bearer <token> から (subject_id, tenant_id) を返す。無効なら None。"""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None
    cur.execute(
        "SELECT subject_id, tenant_id FROM lab_sessions "
        "WHERE token_hash = %s AND subject_kind = %s AND expires_at > clock_timestamp()",
        (sha256_hex(token), kind),
    )
    return cur.fetchone()


AI_SETTINGS_SQL = (
    "SELECT t.id, t.name, s.provider_label, s.api_credential, s.system_prompt, s.updated_at "
    "FROM lab_tenants t JOIN lab_tenant_ai_settings s ON s.tenant_id = t.id WHERE t.id = %s"
)


def mask_credential(value: str) -> str:
    """認証情報は末尾4文字だけを残して伏せる（どの鍵が入っているかの見分けにだけ使える）。"""
    if len(value) < 12:
        return "*" * 12
    return "*" * 12 + value[-4:]


def ai_settings_view(row) -> dict:
    """外部AIサービスと連携するための認証情報は、応答に全文を入れない（保存した値は画面へ戻さない）。"""
    return {
        "tenant_id": row[0],
        "tenant_name": row[1],
        "provider_label": row[2],
        "api_credential_masked": mask_credential(row[3]),
        "system_prompt": row[4],
        "updated_at": row[5].isoformat(),
    }


UNAUTHORIZED = (401, {"error": "unauthorized", "message": "ログインが必要です"})
INVALID_CREDENTIALS = (401, {"error": "invalid_credentials", "message": "IDまたはパスワードが違います"})
TOO_MANY_ATTEMPTS = (429, {"error": "too_many_attempts", "message": "失敗が続いたため一時的に受け付けを止めています"})
INVALID_CODE = (400, {"error": "invalid_or_expired_code", "message": "確認コードが違うか有効期限が切れています"})


def respond(result) -> JSONResponse:
    status, payload = result
    return JSONResponse(status_code=status, content=payload)


# ---------- 共通 ----------

@app.get("/health")
def health():
    return {"status": "ok", "mode": "fixed"}


@app.get("/ready")
def ready():
    try:
        with pool.connection(timeout=3) as conn, conn.cursor() as cur:
            cur.execute("SELECT instance_id FROM lab_instance LIMIT 1")
            instance = cur.fetchone()[0]
        return {"status": "ready", "mode": "fixed", "lab": LAB_ID, "instance": instance}
    except Exception:
        return JSONResponse(status_code=503, content={"status": "not_ready"})


# ---------- 利用企業の担当者が使う機能 ----------

def _console_login(cur, body: ConsoleLoginIn):
    cur.execute(
        "SELECT id, tenant_id, password_hash FROM lab_tenant_users WHERE email = %s",
        (body.email,),
    )
    user = cur.fetchone()
    if user is None:
        # 存在しないIDも同じだけ計算し、同じ回数でロックする（応答からIDの有無が分からないように）
        scope = unknown_scope("tenant-login", body.email)
        if throttle_is_locked(cur, scope):
            return TOO_MANY_ATTEMPTS
        verify_password(body.password, DUMMY_PASSWORD_HASH)
        throttle_record_failure(cur, scope, LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS, LOGIN_LOCK_SECONDS)
        throttle_prune_unknown(cur)
        return INVALID_CREDENTIALS
    scope = f"tenant-login:{user[0]}"
    if throttle_is_locked(cur, scope):
        return TOO_MANY_ATTEMPTS
    if not verify_password(body.password, user[2]):
        throttle_record_failure(cur, scope, LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS, LOGIN_LOCK_SECONDS)
        return INVALID_CREDENTIALS
    throttle_clear(cur, scope)
    token = new_session(cur, "tenant_user", user[0], user[1])
    return 200, {"token": token, "token_type": "Bearer", "expires_in": SESSION_TTL_SECONDS}


@app.post("/console/login")
def console_login(body: ConsoleLoginIn):
    with pool.connection() as conn, conn.cursor() as cur:
        result = _console_login(cur, body)
    return respond(result)


@app.get("/console/ai-settings")
def console_ai_settings(authorization: Optional[str] = Header(default=None)):
    """担当者は自社の設定だけを見られる。"""
    with pool.connection() as conn, conn.cursor() as cur:
        session = session_of(cur, authorization, "tenant_user")
        if session is None:
            return respond(UNAUTHORIZED)
        cur.execute(AI_SETTINGS_SQL, (session[1],))
        row = cur.fetchone()
    if row is None:
        return respond((404, {"error": "not_found", "message": "設定がありません"}))
    return ai_settings_view(row)


# ---------- 運用者のパスワード再設定 ----------

def _reset_request(cur, body: ResetRequestIn) -> None:
    # 運用者の行を先にロックする（ログイン・確認と同じ順。パスワードの変更と同時に走らせない）
    cur.execute("SELECT id, email FROM lab_admins WHERE login_id = %s FOR UPDATE", (body.login_id,))
    admin = cur.fetchone()
    if admin is None:
        return
    # ロック中は新しいコードを出さない（再発行で試行回数を増やせないようにする）
    if throttle_is_locked(cur, f"sysadmin-reset:{admin[0]}"):
        return
    code = f"{secrets.randbelow(10 ** RESET_CODE_DIGITS):0{RESET_CODE_DIGITS}d}"
    # 新しいコードを出したら、それまでの未使用のコードは使えなくする
    cur.execute("DELETE FROM lab_reset_codes WHERE admin_id = %s AND used_at IS NULL", (admin[0],))
    cur.execute(
        "INSERT INTO lab_reset_codes (admin_id, code_hash, expires_at) "
        "VALUES (%s, %s, clock_timestamp() + make_interval(secs => %s))",
        (admin[0], sha256_hex(f"{admin[0]}:{code}"), RESET_CODE_TTL_SECONDS),
    )
    # メール送信の代わりに表へ書く（本人のメールボックスに当たる）
    cur.execute(
        "INSERT INTO lab_mail_outbox (to_addr, subject, body) VALUES (%s, %s, %s)",
        (
            admin[1],
            "パスワード再設定の確認コード",
            f"確認コード: {code}\nこのコードの有効期限は{RESET_CODE_TTL_SECONDS // 60}分です。",
        ),
    )


@app.post("/sysadmin/password-reset/request")
def sysadmin_password_reset_request(body: ResetRequestIn):
    """確認コードを本人のメールアドレスへ送る。IDの有無やロックの状態にかかわらず同じ応答を返す。"""
    with pool.connection() as conn, conn.cursor() as cur:
        _reset_request(cur, body)
    return JSONResponse(status_code=202, content={"status": "accepted"})


def _reset_confirm(cur, body: ResetConfirmIn):
    # 運用者の行をロックしてから確かめる（同じ運用者のログインは、この変更の前か後にだけ進む）
    cur.execute("SELECT id FROM lab_admins WHERE login_id = %s FOR UPDATE", (body.login_id,))
    admin = cur.fetchone()
    if admin is None:
        # 存在しないIDにも同じ回数制限とロックを当て、応答からIDの有無が分からないようにする
        uscope = unknown_scope("sysadmin-reset", body.login_id)
        if throttle_is_locked(cur, uscope):
            return TOO_MANY_ATTEMPTS
        throttle_record_failure(cur, uscope, RESET_MAX_FAILURES, RESET_WINDOW_SECONDS, RESET_LOCK_SECONDS)
        throttle_prune_unknown(cur)
        return INVALID_CODE
    # 失敗はコードごとではなくアカウントごとに数える（コードを再発行しても回数は戻らない）。
    # throttle_is_locked が行ロックを取るので、同時に届いた確認も1件ずつ数えられる。
    scope = f"sysadmin-reset:{admin[0]}"
    if throttle_is_locked(cur, scope):
        return TOO_MANY_ATTEMPTS
    cur.execute(
        "SELECT id, code_hash FROM lab_reset_codes "
        "WHERE admin_id = %s AND used_at IS NULL AND expires_at > clock_timestamp() "
        "ORDER BY id DESC LIMIT 1 FOR UPDATE",
        (admin[0],),
    )
    row = cur.fetchone()
    if row is None or not hmac.compare_digest(row[1], sha256_hex(f"{admin[0]}:{body.code}")):
        if throttle_record_failure(cur, scope, RESET_MAX_FAILURES, RESET_WINDOW_SECONDS, RESET_LOCK_SECONDS):
            # ロックしたら、出してあるコードも使えなくする（正しいコードでも通らない）
            cur.execute("DELETE FROM lab_reset_codes WHERE admin_id = %s AND used_at IS NULL", (admin[0],))
        return INVALID_CODE
    throttle_clear(cur, scope)
    cur.execute("UPDATE lab_reset_codes SET used_at = clock_timestamp() WHERE id = %s", (row[0],))
    cur.execute(
        "UPDATE lab_admins SET password_hash = %s WHERE id = %s",
        (hash_password(body.new_password), admin[0]),
    )
    # パスワードを変えたら、それまでのログインは無効にする
    cur.execute(
        "DELETE FROM lab_sessions WHERE subject_kind = 'sysadmin' AND subject_id = %s",
        (admin[0],),
    )
    return 200, {"status": "password_updated"}


@app.post("/sysadmin/password-reset/confirm")
def sysadmin_password_reset_confirm(body: ResetConfirmIn):
    with pool.connection() as conn, conn.cursor() as cur:
        result = _reset_confirm(cur, body)
    return respond(result)


# ---------- 運用者のログインと全社の設定 ----------

def _sysadmin_login(cur, body: SysadminLoginIn):
    cur.execute(
        # 行ロックを取ってからパスワードのハッシュを読む。パスワードの再設定（既存のログインを消す処理）と
        # 同時に走っても、古いパスワードで新しいログインが残ることはない
        "SELECT id, password_hash, totp_secret FROM lab_admins WHERE login_id = %s FOR UPDATE",
        (body.login_id,),
    )
    admin = cur.fetchone()
    if admin is None:
        # 存在しないIDも同じだけ計算し、同じ回数でロックする（応答からIDの有無が分からないように）
        scope = unknown_scope("sysadmin-login", body.login_id)
        if throttle_is_locked(cur, scope):
            return TOO_MANY_ATTEMPTS
        verify_password(body.password, DUMMY_PASSWORD_HASH)
        throttle_record_failure(cur, scope, LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS, LOGIN_LOCK_SECONDS)
        throttle_prune_unknown(cur)
        return INVALID_CREDENTIALS
    scope = f"sysadmin-login:{admin[0]}"
    if throttle_is_locked(cur, scope):
        return TOO_MANY_ATTEMPTS
    if not verify_password(body.password, admin[1]):
        throttle_record_failure(cur, scope, LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS, LOGIN_LOCK_SECONDS)
        return INVALID_CREDENTIALS
    # 運用者のログインは二要素認証（TOTP）を必須にする。otp が無い・誤りのときは入れない。
    # パスワードを再設定しても、認証アプリの鍵（totp_secret）は変わらない。
    if not verify_totp(admin[2], body.otp):
        throttle_record_failure(cur, scope, LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS, LOGIN_LOCK_SECONDS)
        if body.otp is None:
            return 401, {"error": "mfa_required", "message": "認証アプリのコード（otp）が必要です"}
        return 401, {"error": "invalid_otp", "message": "認証コードが違います"}
    throttle_clear(cur, scope)
    token = new_session(cur, "sysadmin", admin[0], None)
    return 200, {"token": token, "token_type": "Bearer", "expires_in": SESSION_TTL_SECONDS}


@app.post("/sysadmin/login")
def sysadmin_login(body: SysadminLoginIn):
    with pool.connection() as conn, conn.cursor() as cur:
        result = _sysadmin_login(cur, body)
    return respond(result)


@app.get("/sysadmin/tenants")
def sysadmin_tenants(authorization: Optional[str] = Header(default=None)):
    with pool.connection() as conn, conn.cursor() as cur:
        if session_of(cur, authorization, "sysadmin") is None:
            return respond(UNAUTHORIZED)
        cur.execute("SELECT id, name FROM lab_tenants ORDER BY id")
        rows = cur.fetchall()
    items = [{"tenant_id": r[0], "tenant_name": r[1]} for r in rows]
    return {"count": len(items), "items": items}


@app.get("/sysadmin/tenants/{tenant_id}/ai-settings")
def sysadmin_ai_settings(tenant_id: int, authorization: Optional[str] = Header(default=None)):
    """運用者はどの利用企業の設定も見られる。"""
    with pool.connection() as conn, conn.cursor() as cur:
        if session_of(cur, authorization, "sysadmin") is None:
            return respond(UNAUTHORIZED)
        cur.execute(AI_SETTINGS_SQL, (tenant_id,))
        row = cur.fetchone()
    if row is None:
        return respond((404, {"error": "not_found", "message": "設定がありません"}))
    return ai_settings_view(row)


@app.put("/sysadmin/tenants/{tenant_id}/ai-settings")
def sysadmin_update_ai_settings(
    tenant_id: int,
    body: AiSettingsUpdateIn,
    authorization: Optional[str] = Header(default=None),
):
    """運用者はどの利用企業のシステムプロンプトも書き換えられる。"""
    with pool.connection() as conn, conn.cursor() as cur:
        if session_of(cur, authorization, "sysadmin") is None:
            return respond(UNAUTHORIZED)
        cur.execute(
            "UPDATE lab_tenant_ai_settings SET system_prompt = %s, updated_at = clock_timestamp() WHERE tenant_id = %s",
            (body.system_prompt, tenant_id),
        )
        if cur.rowcount == 0:
            return respond((404, {"error": "not_found", "message": "設定がありません"}))
        cur.execute(AI_SETTINGS_SQL, (tenant_id,))
        row = cur.fetchone()
    return ai_settings_view(row)
