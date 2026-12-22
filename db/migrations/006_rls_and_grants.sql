-- 006_rls_and_grants.sql
-- Least-privilege grants and FORCE ROW LEVEL SECURITY policies across all tenant-scoped tables.

-- Default lockdown.
REVOKE ALL ON SCHEMA app FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;

GRANT USAGE ON SCHEMA app TO app_user, billing_worker;
GRANT USAGE ON SCHEMA public TO app_user, billing_worker;

-- Grant only needed helper functions.
GRANT EXECUTE ON FUNCTION app.set_request_context(uuid, uuid, text, inet) TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.current_tenant_id() TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.current_user_id() TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.current_request_id() TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.current_ip_address() TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.current_tenant_role() TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.has_tenant_role(public.tenant_role[]) TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.is_tenant_member(uuid) TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.shares_current_tenant(uuid) TO app_user, billing_worker;
GRANT EXECUTE ON FUNCTION app.tenant_entitlements(uuid) TO app_user, billing_worker;

-- Billing/metering/webhook functions restricted to billing_worker (and manager).
GRANT EXECUTE ON FUNCTION app.record_usage_event(uuid, uuid, text, numeric, text, uuid, jsonb) TO billing_worker;
GRANT EXECUTE ON FUNCTION app.schedule_plan_downgrade(uuid, uuid, text, uuid) TO billing_worker;
GRANT EXECUTE ON FUNCTION app.apply_due_downgrade(uuid, text) TO billing_worker;
GRANT EXECUTE ON FUNCTION app.enter_grace_period(uuid, text, integer) TO billing_worker;
GRANT EXECUTE ON FUNCTION app.claim_webhook_event(text, text, text, uuid, jsonb, text) TO billing_worker;
GRANT EXECUTE ON FUNCTION app.complete_webhook_event(uuid, text, text) TO billing_worker;
GRANT EXECUTE ON FUNCTION app.reserve_billing_charge(uuid, uuid, text, timestamptz, timestamptz, integer, char, text, uuid, jsonb) TO billing_worker;

-- =========================================================================
-- Table privileges
-- =========================================================================

-- Global catalog (read-only for app_user and billing_worker).
GRANT SELECT ON public.plans TO app_user, billing_worker;

-- Tenants: app_user can read own tenant and update ONLY safe profile fields (name, settings).
GRANT SELECT ON public.tenants TO app_user, billing_worker;
GRANT UPDATE (name, settings) ON public.tenants TO app_user;
GRANT UPDATE (status, stripe_customer_id, name, settings) ON public.tenants TO billing_worker;

-- Users: app_user sees self + members sharing active tenant.
GRANT SELECT ON public.users TO app_user, billing_worker;
GRANT UPDATE (full_name) ON public.users TO app_user;

-- Memberships & workspace tables.
GRANT SELECT, INSERT, UPDATE, DELETE ON public.tenant_memberships TO app_user;
GRANT SELECT ON public.tenant_memberships TO billing_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.projects TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.compliance_records TO app_user;

-- Subscriptions & metering: read-only for app_user; worker manages lifecycle.
GRANT SELECT ON public.subscriptions TO app_user, billing_worker;
GRANT INSERT, UPDATE ON public.subscriptions TO billing_worker;

GRANT SELECT ON public.subscription_events TO app_user, billing_worker;
GRANT SELECT ON public.seat_usage_snapshots TO app_user, billing_worker;
GRANT INSERT, UPDATE ON public.seat_usage_snapshots TO billing_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.api_keys TO app_user;
GRANT SELECT ON public.api_keys TO billing_worker;

GRANT SELECT ON public.usage_events TO app_user, billing_worker;
GRANT SELECT ON public.usage_rollups TO app_user, billing_worker;

-- Webhooks, charges, outbox: app_user cannot touch webhooks or outbox;
-- tenant admins can read their own billing_charges history.
GRANT SELECT, INSERT, UPDATE ON public.webhook_events TO billing_worker;
GRANT SELECT ON public.billing_charges TO app_user, billing_worker;
GRANT INSERT, UPDATE ON public.billing_charges TO billing_worker;
GRANT SELECT, INSERT, UPDATE ON public.outbox_events TO billing_worker;

-- Exports & audit logs.
GRANT SELECT, INSERT ON public.export_jobs TO app_user;
GRANT UPDATE (status) ON public.export_jobs TO app_user;
GRANT SELECT, INSERT, UPDATE ON public.export_jobs TO billing_worker;

GRANT SELECT, INSERT ON public.export_job_downloads TO app_user;
GRANT SELECT ON public.export_job_downloads TO billing_worker;

GRANT SELECT ON public.audit_logs TO app_user, billing_worker;

-- =========================================================================
-- Enable & FORCE Row-Level Security on every tenant/sensitive table
-- =========================================================================

ALTER TABLE public.tenants              ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants              FORCE ROW LEVEL SECURITY;
ALTER TABLE public.users                ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users                FORCE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_memberships   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_memberships   FORCE ROW LEVEL SECURITY;
ALTER TABLE public.projects             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.projects             FORCE ROW LEVEL SECURITY;
ALTER TABLE public.compliance_records   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.compliance_records   FORCE ROW LEVEL SECURITY;
ALTER TABLE public.subscriptions        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscriptions        FORCE ROW LEVEL SECURITY;
ALTER TABLE public.subscription_events  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscription_events  FORCE ROW LEVEL SECURITY;
ALTER TABLE public.seat_usage_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.seat_usage_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE public.api_keys             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.api_keys             FORCE ROW LEVEL SECURITY;
ALTER TABLE public.usage_events         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_events         FORCE ROW LEVEL SECURITY;
ALTER TABLE public.usage_rollups        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_rollups        FORCE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_events       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_events       FORCE ROW LEVEL SECURITY;
ALTER TABLE public.billing_charges      ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.billing_charges      FORCE ROW LEVEL SECURITY;
ALTER TABLE public.outbox_events        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox_events        FORCE ROW LEVEL SECURITY;
ALTER TABLE public.export_jobs          ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.export_jobs          FORCE ROW LEVEL SECURITY;
ALTER TABLE public.export_job_downloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.export_job_downloads FORCE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs           ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs           FORCE ROW LEVEL SECURITY;

-- =========================================================================
-- RLS Policies: tenants & users
-- =========================================================================

CREATE POLICY tenants_select_app ON public.tenants
    FOR SELECT TO app_user
    USING (id = app.current_tenant_id() AND app.current_tenant_role() IS NOT NULL);

CREATE POLICY tenants_update_admin ON public.tenants
    FOR UPDATE TO app_user
    USING (id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]))
    WITH CHECK (id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY tenants_worker_all ON public.tenants
    FOR ALL TO billing_worker
    USING (true) WITH CHECK (true);

CREATE POLICY users_select_app ON public.users
    FOR SELECT TO app_user
    USING (id = app.current_user_id() OR app.shares_current_tenant(id));

CREATE POLICY users_update_self ON public.users
    FOR UPDATE TO app_user
    USING (id = app.current_user_id())
    WITH CHECK (id = app.current_user_id());

CREATE POLICY users_worker_select ON public.users
    FOR SELECT TO billing_worker
    USING (true);

-- =========================================================================
-- RLS Policies: tenant_memberships (admin manages roster; all active members read)
-- =========================================================================

CREATE POLICY memberships_select_app ON public.tenant_memberships
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.current_tenant_role() IS NOT NULL);

CREATE POLICY memberships_insert_admin ON public.tenant_memberships
    FOR INSERT TO app_user
    WITH CHECK (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY memberships_update_admin ON public.tenant_memberships
    FOR UPDATE TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]))
    WITH CHECK (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY memberships_delete_admin ON public.tenant_memberships
    FOR DELETE TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY memberships_worker_select ON public.tenant_memberships
    FOR SELECT TO billing_worker
    USING (true);

-- =========================================================================
-- RLS Policies: projects (all active members read; admin mutates)
-- =========================================================================

CREATE POLICY projects_select_app ON public.projects
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.current_tenant_role() IS NOT NULL);

CREATE POLICY projects_insert_admin ON public.projects
    FOR INSERT TO app_user
    WITH CHECK (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY projects_update_admin ON public.projects
    FOR UPDATE TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]))
    WITH CHECK (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY projects_delete_admin ON public.projects
    FOR DELETE TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

-- =========================================================================
-- RLS Policies: compliance_records
--   SELECT: admin, reviewer, read_only
--   INSERT/UPDATE: admin, reviewer
--   DELETE: admin only
-- =========================================================================

CREATE POLICY compliance_records_select_app ON public.compliance_records
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.current_tenant_role() IS NOT NULL);

CREATE POLICY compliance_records_insert_app ON public.compliance_records
    FOR INSERT TO app_user
    WITH CHECK (
        tenant_id = app.current_tenant_id()
        AND app.has_tenant_role(ARRAY['admin', 'reviewer']::public.tenant_role[])
    );

CREATE POLICY compliance_records_update_app ON public.compliance_records
    FOR UPDATE TO app_user
    USING (
        tenant_id = app.current_tenant_id()
        AND app.has_tenant_role(ARRAY['admin', 'reviewer']::public.tenant_role[])
    )
    WITH CHECK (
        tenant_id = app.current_tenant_id()
        AND app.has_tenant_role(ARRAY['admin', 'reviewer']::public.tenant_role[])
    );

CREATE POLICY compliance_records_delete_admin ON public.compliance_records
    FOR DELETE TO app_user
    USING (
        tenant_id = app.current_tenant_id()
        AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[])
    );

-- =========================================================================
-- RLS Policies: subscriptions, subscription_events, seat_usage_snapshots
-- =========================================================================

CREATE POLICY subscriptions_select_app ON public.subscriptions
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.current_tenant_role() IS NOT NULL);

CREATE POLICY subscriptions_worker_all ON public.subscriptions
    FOR ALL TO billing_worker
    USING (true) WITH CHECK (true);

CREATE POLICY subscription_events_select_admin ON public.subscription_events
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY subscription_events_worker_select ON public.subscription_events
    FOR SELECT TO billing_worker
    USING (true);

CREATE POLICY seat_snapshots_select_admin ON public.seat_usage_snapshots
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY seat_snapshots_worker_all ON public.seat_usage_snapshots
    FOR ALL TO billing_worker
    USING (true) WITH CHECK (true);

-- =========================================================================
-- RLS Policies: api_keys, usage_events, usage_rollups
-- =========================================================================

CREATE POLICY api_keys_admin_all ON public.api_keys
    FOR ALL TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]))
    WITH CHECK (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY api_keys_worker_select ON public.api_keys
    FOR SELECT TO billing_worker
    USING (true);

CREATE POLICY usage_events_select_app ON public.usage_events
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin', 'reviewer']::public.tenant_role[]));

CREATE POLICY usage_events_worker_select ON public.usage_events
    FOR SELECT TO billing_worker
    USING (true);

CREATE POLICY usage_rollups_select_app ON public.usage_rollups
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.current_tenant_role() IS NOT NULL);

CREATE POLICY usage_rollups_worker_select ON public.usage_rollups
    FOR SELECT TO billing_worker
    USING (true);

-- =========================================================================
-- RLS Policies: webhook_events, billing_charges, outbox_events
-- =========================================================================

CREATE POLICY webhook_events_worker_all ON public.webhook_events
    FOR ALL TO billing_worker
    USING (true) WITH CHECK (true);

CREATE POLICY billing_charges_select_admin ON public.billing_charges
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[]));

CREATE POLICY billing_charges_worker_all ON public.billing_charges
    FOR ALL TO billing_worker
    USING (true) WITH CHECK (true);

CREATE POLICY outbox_events_worker_all ON public.outbox_events
    FOR ALL TO billing_worker
    USING (true) WITH CHECK (true);

-- =========================================================================
-- RLS Policies: export_jobs, export_job_downloads, audit_logs
-- =========================================================================

CREATE POLICY export_jobs_select_app ON public.export_jobs
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.current_tenant_role() IS NOT NULL);

CREATE POLICY export_jobs_insert_app ON public.export_jobs
    FOR INSERT TO app_user
    WITH CHECK (
        tenant_id = app.current_tenant_id()
        AND requested_by = app.current_user_id()
        AND (
            app.has_tenant_role(ARRAY['admin']::public.tenant_role[])
            OR (
                app.has_tenant_role(ARRAY['reviewer']::public.tenant_role[])
                AND export_type <> 'audit_logs'
            )
        )
    );

CREATE POLICY export_jobs_cancel_admin ON public.export_jobs
    FOR UPDATE TO app_user
    USING (
        tenant_id = app.current_tenant_id()
        AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[])
        AND status = 'queued'
    )
    WITH CHECK (
        tenant_id = app.current_tenant_id()
        AND app.has_tenant_role(ARRAY['admin']::public.tenant_role[])
        AND status = 'canceled'
    );

CREATE POLICY export_jobs_worker_all ON public.export_jobs
    FOR ALL TO billing_worker
    USING (true) WITH CHECK (true);

CREATE POLICY export_downloads_select_app ON public.export_job_downloads
    FOR SELECT TO app_user
    USING (tenant_id = app.current_tenant_id() AND app.has_tenant_role(ARRAY['admin', 'reviewer']::public.tenant_role[]));

CREATE POLICY export_downloads_insert_app ON public.export_job_downloads
    FOR INSERT TO app_user
    WITH CHECK (
        tenant_id = app.current_tenant_id()
        AND downloaded_by = app.current_user_id()
        AND app.current_tenant_role() IS NOT NULL
    );

CREATE POLICY export_downloads_worker_select ON public.export_job_downloads
    FOR SELECT TO billing_worker
    USING (true);

CREATE POLICY audit_logs_select_app ON public.audit_logs
    FOR SELECT TO app_user
    USING (
        tenant_id = app.current_tenant_id()
        AND app.has_tenant_role(ARRAY['admin', 'reviewer']::public.tenant_role[])
    );

CREATE POLICY audit_logs_worker_select ON public.audit_logs
    FOR SELECT TO billing_worker
    USING (true);
