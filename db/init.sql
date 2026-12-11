-- 教材用の架空データベース初期化スクリプト（solution：最小権限・ハッシュ保管・招待制・追記専用監査ログ）
-- 実在の組織・システム・人物とは関係ありません。氏名・住所・電話番号・メールアドレスはすべて架空です。

-- 層3：アプリ接続ロールは非スーパーユーザー。必要な表・列・操作だけを個別に許可する
CREATE ROLE portal_app WITH
    LOGIN
    PASSWORD 'portal_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE case_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE case_portal TO portal_app;
GRANT USAGE ON SCHEMA public TO portal_app;

CREATE TABLE portal_users (
    user_id SERIAL PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE CHECK (char_length(login_id) BETWEEN 3 AND 64),
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'agent')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- パスワードは「salt:password」の SHA-256（教材用の簡略化。本番では専用の鍵導出関数を使う）
INSERT INTO portal_users (user_id, login_id, password_salt, password_hash, display_name, role) VALUES
    (1, 'ops_admin', 'salt-admin', encode(sha256('salt-admin:demo-admin-pass'::bytea), 'hex'), '運用管理者（架空）', 'admin'),
    (2, 'agent_alpha', 'salt-alpha', encode(sha256('salt-alpha:demo-alpha-pass'::bytea), 'hex'), '担当者A（架空）', 'agent'),
    (3, 'agent_bravo', 'salt-bravo', encode(sha256('salt-bravo:demo-bravo-pass'::bytea), 'hex'), '担当者B（架空）', 'agent'),
    (4, 'agent_charlie', 'salt-charlie', encode(sha256('salt-charlie:demo-charlie-pass'::bytea), 'hex'), '担当者C（架空）', 'agent');
SELECT setval('portal_users_user_id_seq', 100);

-- セッションはトークンそのものではなく SHA-256 だけを保管し、期限を持たせる
CREATE TABLE portal_sessions (
    token_sha256 TEXT PRIMARY KEY CHECK (char_length(token_sha256) = 64),
    user_id INTEGER NOT NULL REFERENCES portal_users(user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- 層1：招待コードもハッシュで保管。1回限り・期限付き
CREATE TABLE portal_invitations (
    invite_id SERIAL PRIMARY KEY,
    code_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(code_sha256) = 64),
    created_by INTEGER NOT NULL REFERENCES portal_users(user_id),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    used_by INTEGER REFERENCES portal_users(user_id)
);

CREATE TABLE portal_cases (
    case_id INTEGER PRIMARY KEY,
    case_code TEXT NOT NULL UNIQUE,
    assigned_user_id INTEGER REFERENCES portal_users(user_id),
    case_status TEXT NOT NULL,
    debtor_name TEXT NOT NULL,
    debtor_address TEXT NOT NULL,
    debtor_phone TEXT NOT NULL,
    debtor_email TEXT NOT NULL
);

INSERT INTO portal_cases (case_id, case_code, assigned_user_id, case_status, debtor_name, debtor_address, debtor_phone, debtor_email) VALUES
    (1, 'CS-2001', 2, '交渉中', '山田 太郎', '東京都サンプル区架空町1-1-1', '090-0000-0011', 'taro.yamada@example.invalid'),
    (2, 'CS-2002', 2, '連絡待ち', '佐藤 花子', '東京都サンプル区見本町2-2-2', '090-0000-0022', 'hanako.sato@example.invalid'),
    (3, 'CS-2003', 3, '交渉中', '鈴木 一郎', '東京都サンプル区教材町3-3-3', '090-0000-0033', 'ichiro.suzuki@example.invalid'),
    (4, 'CS-2004', 3, '完了', '伊藤 美咲', '東京都サンプル区演習町4-4-4', '090-0000-0044', 'misaki.ito@example.invalid'),
    (5, 'CS-2005', 4, '連絡待ち', '渡辺 健太', '東京都サンプル区試験町5-5-5', '090-0000-0055', 'kenta.watanabe@example.invalid'),
    (6, 'CS-2006', NULL, '未割当', '中村 彩', '東京都サンプル区仮名町6-6-6', '090-0000-0066', 'aya.nakamura@example.invalid');

-- 交渉履歴（架空）
CREATE TABLE case_contact_logs (
    log_id SERIAL PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES portal_cases(case_id),
    contacted_on DATE NOT NULL,
    channel TEXT NOT NULL,
    note TEXT NOT NULL
);

INSERT INTO case_contact_logs (case_id, contacted_on, channel, note) VALUES
    (1, '2026-09-01', '電話', '【交渉履歴】本人と通話。来月の連絡を約束（架空）'),
    (1, '2026-09-15', '郵便', '【交渉履歴】案内文書を送付（架空）'),
    (2, '2026-09-03', 'メール', '【交渉履歴】返信待ち（架空）'),
    (3, '2026-09-05', '電話', '【交渉履歴】折り返し希望あり（架空）'),
    (4, '2026-08-20', '電話', '【交渉履歴】手続き完了を確認（架空）'),
    (5, '2026-09-10', 'メール', '【交渉履歴】連絡先変更の申し出（架空）'),
    (6, '2026-09-12', '郵便', '【交渉履歴】担当未割当のまま受付（架空）');

-- 層4：監査ログ（アプリは追記だけ。個人情報・パスワード・トークンは入れない）
CREATE TABLE access_audit_logs (
    log_id BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id INTEGER,
    event_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) <= 160),
    decision TEXT NOT NULL,
    result_count INTEGER NOT NULL DEFAULT 0
);

-- 層3：表・列・操作ごとの最小権限
GRANT SELECT (user_id, login_id, password_salt, password_hash, role, is_active),
      INSERT (login_id, password_salt, password_hash, display_name, role, is_active),
      UPDATE (is_active)
    ON portal_users TO portal_app;
GRANT USAGE ON SEQUENCE portal_users_user_id_seq TO portal_app;

GRANT SELECT, INSERT, DELETE ON portal_sessions TO portal_app;

GRANT SELECT (invite_id, code_sha256, expires_at, used_at),
      INSERT (code_sha256, created_by, expires_at),
      UPDATE (used_at, used_by)
    ON portal_invitations TO portal_app;
GRANT USAGE ON SEQUENCE portal_invitations_invite_id_seq TO portal_app;

GRANT SELECT ON portal_cases TO portal_app;
GRANT SELECT ON case_contact_logs TO portal_app;

GRANT INSERT (actor_user_id, event_kind, target_ref, decision, result_count) ON access_audit_logs TO portal_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO portal_app;
