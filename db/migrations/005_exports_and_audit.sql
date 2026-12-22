-- 005_exports_and_audit.sql
-- Auditable compliance export jobs, download logs, append-only audit log, and auto-audit triggers.

CREATE TABLE public.export_jobs (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    requested_by    uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    export_type     text NOT NULL,
    format          text NOT NULL,
    filters         jsonb NOT NULL DEFAULT '{}'::jsonb,
    status          text NOT NULL DEFAULT 'queued',
    row_count       integer CHECK (row_count IS NULL OR row_count >= 0),
    file_size_bytes bigint CHECK (file_size_bytes IS NULL OR file_size_bytes >= 0),
    file_sha256     text,
    storage_key     text,
    download_count  integer NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    expires_at      timestamptz,
    error_message   text,
    idempotency_key text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    completed_at    timestamptz,
    CONSTRAINT export_jobs_tenant_id_id_uq UNIQUE (tenant_id, id),
    CONSTRAINT export_jobs_idempotency_uq UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT export_jobs_type_check CHECK (
        export_type IN ('compliance_records', 'audit_logs', 'billing_summary', 'usage_report')
    ),
    CONSTRAINT export_jobs_format_check CHECK (format IN ('csv', 'json', 'pdf')),
    CONSTRAINT export_jobs_status_check CHECK (
        status IN ('queued', 'running', 'completed', 'failed', 'expired', 'canceled')
    ),
    CONSTRAINT export_jobs_sha256_format CHECK (file_sha256 IS NULL OR file_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT export_jobs_filters_object CHECK (jsonb_typeof(filters) = 'object')
);

CREATE INDEX idx_export_jobs_tenant_created
    ON public.export_jobs (tenant_id, created_at DESC);

CREATE INDEX idx_export_jobs_status_queue
    ON public.export_jobs (status, created_at)
    WHERE status IN ('queued', 'running');

-- Immutable download audit trail for every export artifact retrieval.
CREATE TABLE public.export_job_downloads (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id     uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    export_job_id uuid NOT NULL,
    downloaded_by uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    ip_address    inet,
    user_agent    text,
    downloaded_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT export_job_downloads_job_fk
        FOREIGN KEY (tenant_id, export_job_id)
        REFERENCES public.export_jobs(tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX idx_export_job_downloads_job
    ON public.export_job_downloads (tenant_id, export_job_id, downloaded_at DESC);

CREATE TRIGGER trg_export_job_downloads_immutable
    BEFORE UPDATE OR DELETE ON public.export_job_downloads
    FOR EACH ROW EXECUTE FUNCTION app.prevent_mutation();

CREATE OR REPLACE FUNCTION app.increment_export_download_count()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
BEGIN
    UPDATE public.export_jobs
       SET download_count = download_count + 1
     WHERE id = NEW.export_job_id
       AND tenant_id = NEW.tenant_id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_export_job_downloads_count
    AFTER INSERT ON public.export_job_downloads
    FOR EACH ROW EXECUTE FUNCTION app.increment_export_download_count();

-- Append-only compliance audit log.
CREATE TABLE public.audit_logs (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id     uuid REFERENCES public.tenants(id) ON DELETE SET NULL,
    actor_user_id uuid REFERENCES public.users(id) ON DELETE SET NULL,
    actor_role    text,
    actor_type    text NOT NULL DEFAULT 'user',
    action        text NOT NULL,
    resource_type text NOT NULL,
    resource_id   text NOT NULL,
    before_state  jsonb,
    after_state   jsonb,
    metadata      jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip_address    inet,
    request_id    text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_logs_actor_type_check CHECK (
        actor_type IN ('user', 'api_key', 'webhook', 'system')
    ),
    CONSTRAINT audit_logs_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE INDEX idx_audit_logs_tenant_created
    ON public.audit_logs (tenant_id, created_at DESC);

CREATE INDEX idx_audit_logs_tenant_resource
    ON public.audit_logs (tenant_id, resource_type, resource_id, created_at DESC);

CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON public.audit_logs
    FOR EACH ROW EXECUTE FUNCTION app.prevent_mutation();

-- Automatic audit logging trigger (SECURITY DEFINER so audit rows are recorded reliably
-- without granting direct INSERT on audit_logs to end-user roles).
CREATE OR REPLACE FUNCTION app.trg_audit_log()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_tenant_id   uuid;
    v_resource_id text;
    v_action      text;
    v_before      jsonb;
    v_after       jsonb;
    v_actor_id    uuid;
    v_actor_role  text;
    v_actor_type  text;
    v_rec         jsonb;
BEGIN
    IF TG_OP = 'INSERT' THEN
        v_before := NULL;
        v_after  := to_jsonb(NEW);
        v_rec    := v_after;
        v_action := TG_TABLE_NAME || '.created';
    ELSIF TG_OP = 'UPDATE' THEN
        v_before := to_jsonb(OLD);
        v_after  := to_jsonb(NEW);
        v_rec    := v_after;
        v_action := TG_TABLE_NAME || '.updated';
    ELSE
        v_before := to_jsonb(OLD);
        v_after  := NULL;
        v_rec    := v_before;
        v_action := TG_TABLE_NAME || '.deleted';
    END IF;

    -- Specialize high-signal compliance action names.
    IF TG_TABLE_NAME = 'export_job_downloads' AND TG_OP = 'INSERT' THEN
        v_action := 'export_job.downloaded';
    ELSIF TG_TABLE_NAME = 'export_jobs' AND TG_OP = 'INSERT' THEN
        v_action := 'export_job.requested';
    ELSIF TG_TABLE_NAME = 'compliance_records' AND TG_OP = 'UPDATE' AND (v_before->>'status') IS DISTINCT FROM (v_after->>'status') THEN
        v_action := 'compliance_record.' || (v_after->>'status');
    ELSIF TG_TABLE_NAME = 'tenant_memberships' AND TG_OP = 'UPDATE' AND (v_before->>'role') IS DISTINCT FROM (v_after->>'role') THEN
        v_action := 'tenant_membership.role_changed';
    END IF;

    v_tenant_id   := NULLIF(v_rec->>'tenant_id', '')::uuid;
    v_resource_id := COALESCE(v_rec->>'id', '');
    v_actor_id    := app.current_user_id();
    v_actor_role  := app.current_tenant_role()::text;
    v_actor_type  := CASE WHEN v_actor_id IS NOT NULL THEN 'user' ELSE 'system' END;

    INSERT INTO public.audit_logs (
        tenant_id, actor_user_id, actor_role, actor_type,
        action, resource_type, resource_id,
        before_state, after_state, metadata, ip_address, request_id
    )
    VALUES (
        v_tenant_id, v_actor_id, v_actor_role, v_actor_type,
        v_action, TG_TABLE_NAME, v_resource_id,
        v_before, v_after,
        jsonb_build_object('op', TG_OP, 'schema', TG_TABLE_SCHEMA),
        app.current_ip_address(), app.current_request_id()
    );

    RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE TRIGGER trg_audit_tenant_memberships
    AFTER INSERT OR UPDATE OR DELETE ON public.tenant_memberships
    FOR EACH ROW EXECUTE FUNCTION app.trg_audit_log();

CREATE TRIGGER trg_audit_compliance_records
    AFTER INSERT OR UPDATE OR DELETE ON public.compliance_records
    FOR EACH ROW EXECUTE FUNCTION app.trg_audit_log();

CREATE TRIGGER trg_audit_subscriptions
    AFTER INSERT OR UPDATE OR DELETE ON public.subscriptions
    FOR EACH ROW EXECUTE FUNCTION app.trg_audit_log();

CREATE TRIGGER trg_audit_export_jobs
    AFTER INSERT OR UPDATE ON public.export_jobs
    FOR EACH ROW EXECUTE FUNCTION app.trg_audit_log();

CREATE TRIGGER trg_audit_export_job_downloads
    AFTER INSERT ON public.export_job_downloads
    FOR EACH ROW EXECUTE FUNCTION app.trg_audit_log();
