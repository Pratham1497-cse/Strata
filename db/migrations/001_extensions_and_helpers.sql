-- 001_extensions_and_helpers.sql
-- Core extensions, app schema, least-privilege roles, enums, and helper functions.

CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS app;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'tenant_role' AND typnamespace = 'public'::regnamespace) THEN
        CREATE TYPE public.tenant_role AS ENUM ('admin', 'reviewer', 'read_only');
    END IF;
END
$$;

-- Least-privilege non-superuser roles (NOBYPASSRLS is mandatory so RLS is enforced).
-- Passwords are set separately outside migration files.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'billing_worker') THEN
        CREATE ROLE billing_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION app.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, app
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.prevent_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, app
AS $$
BEGIN
    RAISE EXCEPTION 'Table %.% is append-only; % is not permitted', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
        USING ERRCODE = '55000';
END;
$$;

-- Request-scoped session context helpers (transaction-local via set_config(..., true)).
CREATE OR REPLACE FUNCTION app.set_request_context(
    p_tenant_id uuid,
    p_user_id uuid,
    p_request_id text DEFAULT NULL,
    p_ip inet DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, public, app
AS $$
BEGIN
    PERFORM set_config('app.tenant_id', COALESCE(p_tenant_id::text, ''), true);
    PERFORM set_config('app.user_id', COALESCE(p_user_id::text, ''), true);
    PERFORM set_config('app.request_id', COALESCE(p_request_id, ''), true);
    PERFORM set_config('app.ip_address', COALESCE(host(p_ip), ''), true);
END;
$$;

CREATE OR REPLACE FUNCTION app.current_tenant_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, app
AS $$
    SELECT CASE
        WHEN NULLIF(current_setting('app.tenant_id', true), '') IS NULL THEN NULL
        ELSE NULLIF(current_setting('app.tenant_id', true), '')::uuid
    END;
$$;

CREATE OR REPLACE FUNCTION app.current_user_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, app
AS $$
    SELECT CASE
        WHEN NULLIF(current_setting('app.user_id', true), '') IS NULL THEN NULL
        ELSE NULLIF(current_setting('app.user_id', true), '')::uuid
    END;
$$;

CREATE OR REPLACE FUNCTION app.current_request_id()
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, app
AS $$
    SELECT NULLIF(current_setting('app.request_id', true), '');
$$;

CREATE OR REPLACE FUNCTION app.current_ip_address()
RETURNS inet
LANGUAGE sql
STABLE
SET search_path = pg_catalog, public, app
AS $$
    SELECT CASE
        WHEN NULLIF(current_setting('app.ip_address', true), '') IS NULL THEN NULL
        ELSE NULLIF(current_setting('app.ip_address', true), '')::inet
    END;
$$;
