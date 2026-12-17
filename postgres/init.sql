-- Initialisation sécurisée de la base de données `seculogos`
-- Illustre : PostgreSQL 15+ (schéma public verrouillé), séparation des rôles (Lampson) et RLS

-- 1. Durcissement du schéma `public` (bonne pratique PostgreSQL 15-17+)
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- 2. Schéma applicatif dédié
CREATE SCHEMA IF NOT EXISTS secu_app;

-- 3. Rôle applicatif non-privilégié (zéro SUPERUSER, zéro CREATEDB, zéro DDL en prod)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_api') THEN
        CREATE ROLE app_api WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

ALTER ROLE app_api WITH PASSWORD :'app_pwd';

-- 4. Tables métier
CREATE TABLE IF NOT EXISTS secu_app.users (
    id              SERIAL PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS secu_app.notes (
    id              SERIAL PRIMARY KEY,
    owner_id        INTEGER NOT NULL REFERENCES secu_app.users(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    content         TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS secu_app.audit_logs (
    id              BIGSERIAL PRIMARY KEY,
    event_time      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor           TEXT NOT NULL,
    action          TEXT NOT NULL,
    outcome         TEXT NOT NULL,
    detail          TEXT
);

-- 5. Attribution des droits minimaux au rôle `app_api` (LMD uniquement, pas de DDL)
GRANT USAGE ON SCHEMA secu_app TO app_api;
GRANT SELECT, INSERT ON secu_app.users TO app_api;
GRANT USAGE, SELECT ON SEQUENCE secu_app.users_id_seq TO app_api;

GRANT SELECT, INSERT, UPDATE, DELETE ON secu_app.notes TO app_api;
GRANT USAGE, SELECT ON SEQUENCE secu_app.notes_id_seq TO app_api;

GRANT INSERT, SELECT ON secu_app.audit_logs TO app_api;
GRANT USAGE, SELECT ON SEQUENCE secu_app.audit_logs_id_seq TO app_api;

-- 6. Row-Level Security (RLS) sur `secu_app.notes`
-- Chaque utilisateur authentifié ne peut lire/modifier que ses propres notes
ALTER TABLE secu_app.notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE secu_app.notes FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS notes_owner_isolation ON secu_app.notes;
CREATE POLICY notes_owner_isolation ON secu_app.notes
    USING (owner_id = NULLIF(current_setting('app.current_user_id', true), '')::INTEGER)
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_user_id', true), '')::INTEGER);
