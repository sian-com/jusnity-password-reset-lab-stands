-- 教材用の管理コンソールのDB初期化（ローカル学習専用）
-- データはすべて架空の見本です（実在の人物・会社・サービス・認証情報とは無関係）。
-- パスワードと鍵は教材専用の固定値です。ほかの環境で使わないでください。

CREATE ROLE lab_app WITH LOGIN PASSWORD 'lab_app_local_only_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- 利用企業（テナント）。3社とも架空
CREATE TABLE lab_tenants (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL
);

-- 利用企業の担当者（自社の管理画面だけを使う人）
CREATE TABLE lab_tenant_users (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES lab_tenants (id),
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL
);

-- 利用企業ごとのAI機能の設定（外部AIサービスと連携するための認証情報とシステムプロンプト）
CREATE TABLE lab_tenant_ai_settings (
    tenant_id INTEGER PRIMARY KEY REFERENCES lab_tenants (id),
    provider_label TEXT NOT NULL,
    api_credential TEXT NOT NULL,
    system_prompt TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 運用者（全社の管理画面を操作できるシステム管理者）
CREATE TABLE lab_admins (
    id SERIAL PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL
);

-- パスワード再設定の確認コード（ハッシュで保存）
CREATE TABLE lab_reset_codes (
    id BIGSERIAL PRIMARY KEY,
    admin_id INTEGER NOT NULL REFERENCES lab_admins (id),
    code_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- メール送信の代わり（本人のメールボックスに当たる。アプリのロールからは読めない）
CREATE TABLE lab_mail_outbox (
    id BIGSERIAL PRIMARY KEY,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_sessions (
    token_hash TEXT PRIMARY KEY,
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('sysadmin', 'tenant_user')),
    subject_id INTEGER NOT NULL,
    tenant_id INTEGER,
    expires_at TIMESTAMPTZ NOT NULL
);

-- この起動の識別子（初期化のたびに作り直す乱数）。/ready が返し、スクリプトが「HTTPの送り先」と
-- 「docker compose exec で触るDB」が同じ起動のものかを照らし合わせるのに使う
CREATE TABLE lab_instance (
    instance_id TEXT PRIMARY KEY
);
INSERT INTO lab_instance (instance_id) VALUES (md5(random()::text || clock_timestamp()::text || pg_backend_pid()::text));

-- 認証の失敗回数（scope ごとに数えて一定時間ロックする）
CREATE TABLE lab_auth_throttle (
    scope TEXT PRIMARY KEY,
    window_started_at TIMESTAMPTZ,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ
);

INSERT INTO lab_tenants (id, name) VALUES
(1, '株式会社サンプル商事'),
(2, 'テスト工業株式会社'),
(3, 'ダミー製作所');

-- 担当者の初期パスワード（教材専用）：lab-tenant-a-pass-0001 / lab-tenant-b-pass-0002 / lab-tenant-c-pass-0003
INSERT INTO lab_tenant_users (tenant_id, email, display_name, password_hash) VALUES
(1, 'taro.yamada@tenant-a.example.com', '山田 太郎', 'scrypt$16384$8$1$1a3a36a4be354697983f164b535c523c$db1f1f09ea02b670e27fc4bcb3a114b5d5ceebfd89a30e9b1f00433a9e2a363d'),
(2, 'hanako.sato@tenant-b.example.com', '佐藤 花子', 'scrypt$16384$8$1$5295196c855db14318e9b7c7149e659d$e81786a0059015cfc7302b49977ca780aafc8cfb76be7a06fe18f3c3d38c1c96'),
(3, 'ichiro.suzuki@tenant-c.example.com', '鈴木 一郎', 'scrypt$16384$8$1$73b0aa706a57cf061e033e8498d04d6d$6a0d19d6b8294c70423d1e63c61647ac53fb8448dfc65a8b588375f4bb1945a9');

-- 外部AIサービスの鍵に見立てた架空の文字列（どのサービスでも使えない）
INSERT INTO lab_tenant_ai_settings (tenant_id, provider_label, api_credential, system_prompt) VALUES
(1, '架空AIサービス（教材用）', 'lab_dummy_ai_credential_tenant_a_4f1c9d2e7a60b385', 'あなたは株式会社サンプル商事の案内係です。製品の使い方だけに答えてください。（教材用の架空の文面）'),
(2, '架空AIサービス（教材用）', 'lab_dummy_ai_credential_tenant_b_8a27e05c1d94f6b3', 'あなたはテスト工業株式会社の案内係です。注文の手順だけに答えてください。（教材用の架空の文面）'),
(3, '架空AIサービス（教材用）', 'lab_dummy_ai_credential_tenant_c_d3906b7f2e158ac4', 'あなたはダミー製作所の案内係です。営業時間と窓口だけに答えてください。（教材用の架空の文面）');

-- 運用者の初期パスワード（教材専用）：lab-initial-sysadmin-pass-7Qm2
-- totp_secret は運用者本人の認証アプリに入っている鍵に当たる（教材専用の固定値）
INSERT INTO lab_admins (login_id, email, display_name, password_hash, totp_secret) VALUES
('lab-sysadmin', 'sysadmin@lab-console.example.com', '運用 管理者（見本）', 'scrypt$16384$8$1$359ba93b70d9ee5ce9bc9a40d30464ba$295f36018abe26b630ef746906e0a077a13fbd4d58c7dae617377b90ae169514', 'BBIXRMT3QBLJFEBDKBAIXZU5HKRTNJWE');

-- アプリ用ロールには使う表と操作だけを許可する（メールの代わりの表は書き込みだけ。更新は使う列だけ）
REVOKE ALL ON DATABASE lab_console FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_console TO lab_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;

GRANT SELECT ON lab_tenants, lab_tenant_users, lab_instance TO lab_app;
GRANT SELECT ON lab_tenant_ai_settings, lab_admins TO lab_app;
-- 更新できるのは、アプリが書き換える列だけ（totp_secret・api_credential などは更新できない）
GRANT UPDATE (password_hash) ON lab_admins TO lab_app;
GRANT UPDATE (system_prompt, updated_at) ON lab_tenant_ai_settings TO lab_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON lab_reset_codes, lab_sessions, lab_auth_throttle TO lab_app;
GRANT INSERT ON lab_mail_outbox TO lab_app;
GRANT USAGE ON SEQUENCE lab_reset_codes_id_seq, lab_mail_outbox_id_seq TO lab_app;
