-- 002_tenants_rbac_and_records.sql
-- Multi-tenant workspace isolation, global users, RBAC memberships, projects, and compliance records.

CREATE TABLE public.tenants (
    id                 uuid PRIMARY KEY DEFAULT uuidv7(),
    slug               text NOT NULL UNIQUE,
    name               text NOT NULL,
    status             text NOT NULL DEFAULT 'active',
    stripe_customer_id text UNIQUE,
    settings           jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    deleted_at         timestamptz,
    CONSTRAINT tenants_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
    CONSTRAINT tenants_status_check CHECK (
        status IN ('trialing', 'active', 'past_due', 'grace_period', 'suspended', 'canceled')
    ),
    CONSTRAINT tenants_settings_object CHECK (jsonb_typeof(settings) = 'object')
);

CREATE TRIGGER trg_tenants_updated_at
    BEFORE UPDATE ON public.tenants
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

CREATE TABLE public.users (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    email      citext NOT NULL UNIQUE,
    full_name  text NOT NULL,
    is_active  boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT users_full_name_nonempty CHECK (btrim(full_name) <> '')
);

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON public.users
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

CREATE TABLE public.tenant_memberships (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id   uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    role        public.tenant_role NOT NULL,
    seat_status text NOT NULL DEFAULT 'active',
    invited_by  uuid REFERENCES public.users(id) ON DELETE SET NULL,
    accepted_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT tenant_memberships_unique_member UNIQUE (tenant_id, user_id),
    CONSTRAINT tenant_memberships_tenant_id_id_uq UNIQUE (tenant_id, id),
    CONSTRAINT tenant_memberships_seat_status_check CHECK (
        seat_status IN ('invited', 'active', 'suspended', 'removed')
    )
);

CREATE INDEX idx_tenant_memberships_user_active
    ON public.tenant_memberships (user_id, tenant_id)
    WHERE seat_status = 'active';

CREATE INDEX idx_tenant_memberships_tenant_active_role
    ON public.tenant_memberships (tenant_id, role)
    WHERE seat_status = 'active';

CREATE TRIGGER trg_tenant_memberships_updated_at
    BEFORE UPDATE ON public.tenant_memberships
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

-- Prevent removing, suspending, or demoting the last active admin of a tenant.
CREATE OR REPLACE FUNCTION app.prevent_last_admin_loss()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_remaining_admins integer;
    v_was_active_admin boolean;
    v_is_active_admin  boolean;
BEGIN
    v_was_active_admin := (OLD.role = 'admin' AND OLD.seat_status = 'active');
    IF NOT v_was_active_admin THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    IF TG_OP = 'UPDATE' THEN
        v_is_active_admin := (NEW.role = 'admin' AND NEW.seat_status = 'active' AND NEW.tenant_id = OLD.tenant_id);
        IF v_is_active_admin THEN
            RETURN NEW;
        END IF;
    END IF;

    -- Allow cascading deletion when the parent tenant itself is being deleted.
    IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT 1 FROM public.tenants WHERE id = OLD.tenant_id) THEN
        RETURN OLD;
    END IF;

    SELECT count(*)
      INTO v_remaining_admins
      FROM public.tenant_memberships
     WHERE tenant_id = OLD.tenant_id
       AND role = 'admin'
       AND seat_status = 'active'
       AND id <> OLD.id;

    IF v_remaining_admins = 0 THEN
        RAISE EXCEPTION 'Cannot remove or demote the last active admin of tenant %', OLD.tenant_id
            USING ERRCODE = '23514';
    END IF;

    RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE TRIGGER trg_tenant_memberships_protect_last_admin
    BEFORE UPDATE OR DELETE ON public.tenant_memberships
    FOR EACH ROW EXECUTE FUNCTION app.prevent_last_admin_loss();

-- SECURITY DEFINER role lookup validates live active membership in DB and avoids RLS recursion.
CREATE OR REPLACE FUNCTION app.current_tenant_role()
RETURNS public.tenant_role
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
    SELECT tm.role
      FROM public.tenant_memberships tm
      JOIN public.users u ON u.id = tm.user_id
     WHERE tm.tenant_id = app.current_tenant_id()
       AND tm.user_id = app.current_user_id()
       AND tm.seat_status = 'active'
       AND u.is_active = true
     LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION app.has_tenant_role(p_roles public.tenant_role[])
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
    SELECT COALESCE(app.current_tenant_role() = ANY(p_roles), false);
$$;

CREATE OR REPLACE FUNCTION app.is_tenant_member(p_tenant_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
    SELECT EXISTS (
        SELECT 1
          FROM public.tenant_memberships tm
          JOIN public.users u ON u.id = tm.user_id
         WHERE tm.tenant_id = p_tenant_id
           AND tm.user_id = app.current_user_id()
           AND tm.seat_status = 'active'
           AND u.is_active = true
    );
$$;

-- Helper for users table RLS: true if target user shares the active request tenant.
CREATE OR REPLACE FUNCTION app.shares_current_tenant(p_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
    SELECT app.current_tenant_role() IS NOT NULL
       AND EXISTS (
           SELECT 1
             FROM public.tenant_memberships tm
            WHERE tm.tenant_id = app.current_tenant_id()
              AND tm.user_id = p_user_id
       );
$$;

-- Sub-workspace containers inside each tenant.
CREATE TABLE public.projects (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id   uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    name        text NOT NULL,
    description text,
    status      text NOT NULL DEFAULT 'active',
    created_by  uuid REFERENCES public.users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT projects_tenant_id_id_uq UNIQUE (tenant_id, id),
    CONSTRAINT projects_tenant_name_uq UNIQUE (tenant_id, name),
    CONSTRAINT projects_status_check CHECK (status IN ('active', 'archived'))
);

CREATE INDEX idx_projects_tenant_status ON public.projects (tenant_id, status);

CREATE TRIGGER trg_projects_updated_at
    BEFORE UPDATE ON public.projects
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

-- Tenant-isolated workflow / analytics / compliance records.
-- Composite FK (tenant_id, project_id) makes cross-tenant references impossible at the DB level.
CREATE TABLE public.compliance_records (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id   uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    project_id  uuid NOT NULL,
    record_type text NOT NULL,
    title       text NOT NULL,
    status      text NOT NULL DEFAULT 'draft',
    severity    text NOT NULL DEFAULT 'low',
    payload     jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by  uuid REFERENCES public.users(id) ON DELETE SET NULL,
    reviewed_by uuid REFERENCES public.users(id) ON DELETE SET NULL,
    reviewed_at timestamptz,
    review_note text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT compliance_records_project_fk
        FOREIGN KEY (tenant_id, project_id)
        REFERENCES public.projects(tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT compliance_records_tenant_id_id_uq UNIQUE (tenant_id, id),
    CONSTRAINT compliance_records_status_check CHECK (
        status IN ('draft', 'in_review', 'approved', 'rejected', 'archived')
    ),
    CONSTRAINT compliance_records_severity_check CHECK (
        severity IN ('low', 'medium', 'high', 'critical')
    ),
    CONSTRAINT compliance_records_payload_object CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT compliance_records_review_consistency CHECK (
        (status NOT IN ('approved', 'rejected'))
        OR (reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL)
    )
);

CREATE INDEX idx_compliance_records_tenant_status
    ON public.compliance_records (tenant_id, status, created_at DESC);

CREATE INDEX idx_compliance_records_tenant_project
    ON public.compliance_records (tenant_id, project_id);

CREATE TRIGGER trg_compliance_records_updated_at
    BEFORE UPDATE ON public.compliance_records
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();
