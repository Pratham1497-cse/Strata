-- verify_database.sql
-- End-to-end verification of RLS isolation, RBAC, billing/metering, webhook idempotency,
-- duplicate-charge prevention, auditable exports, and append-only immutability.
-- Wrapped in BEGIN ... ROLLBACK so zero test data persists.

\set ON_ERROR_STOP on
BEGIN;

-- =========================================================================
-- 1. Fixture setup (as manager)
-- =========================================================================
INSERT INTO public.tenants (id, slug, name, stripe_customer_id) VALUES
    ('11111111-1111-7111-8111-111111111111', 'acme-corp', 'Acme Corp', 'cus_acme_test'),
    ('22222222-2222-7222-8222-222222222222', 'globex-inc', 'Globex Inc', 'cus_globex_test');

INSERT INTO public.users (id, email, full_name) VALUES
    ('aaaa0001-0000-7000-8000-000000000001', 'admin@acme.test', 'Acme Admin'),
    ('aaaa0002-0000-7000-8000-000000000002', 'reviewer@acme.test', 'Acme Reviewer'),
    ('aaaa0003-0000-7000-8000-000000000003', 'viewer@acme.test', 'Acme Viewer'),
    ('bbbb0001-0000-7000-8000-000000000001', 'admin@globex.test', 'Globex Admin');

INSERT INTO public.tenant_memberships (tenant_id, user_id, role, seat_status, accepted_at) VALUES
    ('11111111-1111-7111-8111-111111111111', 'aaaa0001-0000-7000-8000-000000000001', 'admin', 'active', now()),
    ('11111111-1111-7111-8111-111111111111', 'aaaa0002-0000-7000-8000-000000000002', 'reviewer', 'active', now()),
    ('11111111-1111-7111-8111-111111111111', 'aaaa0003-0000-7000-8000-000000000003', 'read_only', 'active', now()),
    ('22222222-2222-7222-8222-222222222222', 'bbbb0001-0000-7000-8000-000000000001', 'admin', 'active', now());

INSERT INTO public.projects (id, tenant_id, name, created_by) VALUES
    ('cccc0001-0000-7000-8000-000000000001', '11111111-1111-7111-8111-111111111111', 'SOC2 2026', 'aaaa0001-0000-7000-8000-000000000001'),
    ('dddd0001-0000-7000-8000-000000000001', '22222222-2222-7222-8222-222222222222', 'ISO27001', 'bbbb0001-0000-7000-8000-000000000001');

INSERT INTO public.compliance_records (id, tenant_id, project_id, record_type, title, status, created_by) VALUES
    ('eeee0001-0000-7000-8000-000000000001', '11111111-1111-7111-8111-111111111111', 'cccc0001-0000-7000-8000-000000000001', 'evidence', 'Access Control Policy', 'in_review', 'aaaa0001-0000-7000-8000-000000000001'),
    ('ffff0001-0000-7000-8000-000000000001', '22222222-2222-7222-8222-222222222222', 'dddd0001-0000-7000-8000-000000000001', 'evidence', 'Globex Secret Audit', 'in_review', 'bbbb0001-0000-7000-8000-000000000001');

INSERT INTO public.subscriptions (id, tenant_id, plan_id, status, stripe_subscription_id, current_period_start, current_period_end)
SELECT '55550001-0000-7000-8000-000000000001', '11111111-1111-7111-8111-111111111111', id, 'active', 'sub_acme_test',
       now() - interval '10 days', now() + interval '20 days'
  FROM public.plans WHERE code = 'pro';

INSERT INTO public.subscriptions (id, tenant_id, plan_id, status, stripe_subscription_id, current_period_start, current_period_end)
SELECT '55550002-0000-7000-8000-000000000002', '22222222-2222-7222-8222-222222222222', id, 'active', 'sub_globex_test',
       now() - interval '10 days', now() + interval '20 days'
  FROM public.plans WHERE code = 'starter';

-- =========================================================================
-- 2. Composite FK cross-tenant protection
-- =========================================================================
DO $$
BEGIN
    INSERT INTO public.compliance_records (tenant_id, project_id, record_type, title)
    VALUES ('11111111-1111-7111-8111-111111111111', 'dddd0001-0000-7000-8000-000000000001', 'evidence', 'Illegal cross-tenant FK');
    RAISE EXCEPTION 'FAIL: Cross-tenant FK should have failed';
EXCEPTION WHEN foreign_key_violation THEN
    RAISE NOTICE 'PASS: Composite FK blocks cross-tenant project reference';
END $$;

-- =========================================================================
-- 3. Last-admin protection
-- =========================================================================
DO $$
BEGIN
    UPDATE public.tenant_memberships
       SET role = 'reviewer'
     WHERE tenant_id = '11111111-1111-7111-8111-111111111111'
       AND user_id = 'aaaa0001-0000-7000-8000-000000000001';
    RAISE EXCEPTION 'FAIL: Demoting last admin should have failed';
EXCEPTION WHEN check_violation THEN
    RAISE NOTICE 'PASS: Last active admin cannot be demoted';
END $$;

-- =========================================================================
-- 4. Webhook idempotency, conflict detection & duplicate-charge guard (as billing_worker)
-- =========================================================================
SET LOCAL ROLE billing_worker;

DO $$
DECLARE
    v_id1 uuid; v_st1 text;
    v_id2 uuid; v_st2 text;
    v_id3 uuid; v_st3 text;
    v_c1 uuid; v_cr1 boolean; v_cs1 text;
    v_c2 uuid; v_cr2 boolean; v_cs2 text;
    v_sub public.subscriptions%ROWTYPE;
    v_starter_id uuid;
    v_u1 record; v_u2 record;
    v_sha1 text := encode(digest('{"id":"evt_1","amount":19900}', 'sha256'), 'hex');
    v_sha2 text := encode(digest('{"id":"evt_1","amount":99999}', 'sha256'), 'hex');
BEGIN
    -- Webhook claim -> complete -> duplicate -> payload conflict
    SELECT webhook_event_id, claim_status INTO v_id1, v_st1
      FROM app.claim_webhook_event('stripe', 'evt_test_001', 'invoice.paid', '11111111-1111-7111-8111-111111111111', '{"id":"evt_1","amount":19900}'::jsonb, v_sha1);
    ASSERT v_st1 = 'claimed', 'Expected claimed, got ' || v_st1;

    PERFORM app.complete_webhook_event(v_id1, 'processed', NULL);

    SELECT webhook_event_id, claim_status INTO v_id2, v_st2
      FROM app.claim_webhook_event('stripe', 'evt_test_001', 'invoice.paid', '11111111-1111-7111-8111-111111111111', '{"id":"evt_1","amount":19900}'::jsonb, v_sha1);
    ASSERT v_st2 = 'duplicate_processed' AND v_id2 = v_id1, 'Expected duplicate_processed';

    SELECT webhook_event_id, claim_status INTO v_id3, v_st3
      FROM app.claim_webhook_event('stripe', 'evt_test_001', 'invoice.paid', '11111111-1111-7111-8111-111111111111', '{"id":"evt_1","amount":99999}'::jsonb, v_sha2);
    ASSERT v_st3 = 'conflict', 'Expected conflict on mismatched payload hash';
    RAISE NOTICE 'PASS: Webhook idempotency and payload conflict detection';

    -- Duplicate Stripe charge guard (same idempotency key)
    SELECT * INTO v_sub FROM public.subscriptions WHERE id = '55550001-0000-7000-8000-000000000001';
    SELECT charge_id, created, status INTO v_c1, v_cr1, v_cs1
      FROM app.reserve_billing_charge(v_sub.tenant_id, v_sub.id, 'usage_overage', v_sub.current_period_start, v_sub.current_period_end, 4500, 'usd', 'chg_acme_ovg_1', v_id1);
    ASSERT v_cr1 = true, 'Expected first charge reservation created=true';

    SELECT charge_id, created, status INTO v_c2, v_cr2, v_cs2
      FROM app.reserve_billing_charge(v_sub.tenant_id, v_sub.id, 'usage_overage', v_sub.current_period_start, v_sub.current_period_end, 4500, 'usd', 'chg_acme_ovg_1', v_id1);
    ASSERT v_cr2 = false AND v_c2 = v_c1, 'Expected retry charge reservation created=false with same charge_id';

    -- Duplicate period charge guard (DIFFERENT idempotency key!)
    BEGIN
        PERFORM app.reserve_billing_charge(v_sub.tenant_id, v_sub.id, 'usage_overage', v_sub.current_period_start, v_sub.current_period_end, 4500, 'usd', 'chg_acme_ovg_DIFFERENT_KEY', v_id1);
        RAISE EXCEPTION 'FAIL: Second overage charge for same period should be blocked';
    EXCEPTION WHEN unique_violation THEN
        RAISE NOTICE 'PASS: Partial unique index prevents duplicate period charge even with different key';
    END;

    -- Idempotent usage metering & overage calculation (Pro includes 1,000,000 api_calls)
    SELECT * INTO v_u1 FROM app.record_usage_event(v_sub.tenant_id, v_sub.id, 'api_calls', 1200000, 'req_meter_001');
    ASSERT v_u1.inserted = true AND v_u1.total_units = 1200000 AND v_u1.overage_units = 200000, 'Expected 200000 overage units';

    SELECT * INTO v_u2 FROM app.record_usage_event(v_sub.tenant_id, v_sub.id, 'api_calls', 1200000, 'req_meter_001');
    ASSERT v_u2.inserted = false AND v_u2.total_units = 1200000 AND v_u2.overage_units = 200000, 'Retry must not double-count usage';
    RAISE NOTICE 'PASS: Usage metering retry safety and overage calculation';

    -- Grace period transition & scheduled plan downgrade
    SELECT * INTO v_sub FROM app.enter_grace_period(v_sub.id, 'grace_evt_001', 7);
    ASSERT v_sub.status = 'grace_period' AND v_sub.grace_period_ends_at IS NOT NULL, 'Expected grace_period with end timestamp';

    SELECT id INTO v_starter_id FROM public.plans WHERE code = 'starter';
    SELECT * INTO v_sub FROM app.schedule_plan_downgrade(v_sub.tenant_id, v_starter_id, 'dwn_evt_001', 'aaaa0001-0000-7000-8000-000000000001');
    ASSERT v_sub.pending_plan_id = v_starter_id AND v_sub.pending_plan_effective_at = v_sub.current_period_end, 'Expected scheduled downgrade';
    RAISE NOTICE 'PASS: Grace period transition and scheduled plan downgrade';
END $$;

RESET ROLE;

-- Verify grace period can be applied once effective date arrives (manager adjusts period date for test)
UPDATE public.subscriptions
   SET pending_plan_effective_at = now() - interval '1 minute'
 WHERE id = '55550001-0000-7000-8000-000000000001';

SET LOCAL ROLE billing_worker;
DO $$
DECLARE
    v_sub public.subscriptions%ROWTYPE;
    v_starter_id uuid;
BEGIN
    SELECT id INTO v_starter_id FROM public.plans WHERE code = 'starter';
    SELECT * INTO v_sub FROM app.apply_due_downgrade('55550001-0000-7000-8000-000000000001', 'dwn_apply_001');
    ASSERT v_sub.plan_id = v_starter_id AND v_sub.pending_plan_id IS NULL, 'Expected applied downgrade';
    RAISE NOTICE 'PASS: Due plan downgrade applied cleanly';
END $$;
RESET ROLE;

-- =========================================================================
-- 5. RLS Tenant Isolation, Spoof Protection & RBAC Matrix (as app_user)
-- =========================================================================
SET LOCAL ROLE app_user;

-- 5a. Acme Admin sees only Acme rows, never Globex rows, cannot touch webhook_events/outbox
SELECT app.set_request_context('11111111-1111-7111-8111-111111111111', 'aaaa0001-0000-7000-8000-000000000001', 'req-admin-1', '127.0.0.1');

DO $$
DECLARE
    v_cnt integer;
    v_ent record;
    v_exp_id uuid;
BEGIN
    SELECT count(*) INTO v_cnt FROM public.compliance_records;
    ASSERT v_cnt = 1, 'Acme admin should see exactly 1 compliance record, saw ' || v_cnt;

    SELECT count(*) INTO v_cnt FROM public.projects;
    ASSERT v_cnt = 1, 'Acme admin should see exactly 1 project, saw ' || v_cnt;

    SELECT count(*) INTO v_cnt FROM public.users;
    ASSERT v_cnt = 3, 'Acme admin should see only 3 Acme users, saw ' || v_cnt;

    SELECT count(*) INTO v_cnt FROM public.tenants;
    ASSERT v_cnt = 1, 'Acme admin should see only 1 tenant, saw ' || v_cnt;

    SELECT * INTO v_ent FROM app.tenant_entitlements('11111111-1111-7111-8111-111111111111');
    ASSERT v_ent.active_seats = 3 AND v_ent.plan_code = 'starter' AND v_ent.in_grace_period = true, 'Entitlement snapshot mismatch';

    -- Admin cannot see Globex entitlements via SECURITY INVOKER
    SELECT count(*) INTO v_cnt FROM app.tenant_entitlements('22222222-2222-7222-8222-222222222222');
    ASSERT v_cnt = 0, 'Acme admin must not see Globex entitlements';

    -- Admin can create audit_logs export and download it; download count & audit log update
    INSERT INTO public.export_jobs (tenant_id, requested_by, export_type, format, idempotency_key)
    VALUES ('11111111-1111-7111-8111-111111111111', 'aaaa0001-0000-7000-8000-000000000001', 'audit_logs', 'json', 'exp_admin_1')
    RETURNING id INTO v_exp_id;

    INSERT INTO public.export_job_downloads (tenant_id, export_job_id, downloaded_by, ip_address, user_agent)
    VALUES ('11111111-1111-7111-8111-111111111111', v_exp_id, 'aaaa0001-0000-7000-8000-000000000001', '127.0.0.1', 'verify-script');

    SELECT download_count INTO v_cnt FROM public.export_jobs WHERE id = v_exp_id;
    ASSERT v_cnt = 1, 'Export download_count should be 1';

    -- Admin cannot update tenants.status (column-level privilege block)
    BEGIN
        UPDATE public.tenants SET status = 'active' WHERE id = '11111111-1111-7111-8111-111111111111';
        RAISE EXCEPTION 'FAIL: app_user should not update tenants.status';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    -- Admin cannot access webhook_events
    BEGIN
        PERFORM count(*) FROM public.webhook_events;
        RAISE EXCEPTION 'FAIL: app_user should not read webhook_events';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    RAISE NOTICE 'PASS: Admin isolation, entitlements, export audit, and privilege restrictions';
END $$;

-- 5b. Spoofed tenant_id check (Acme user spoofing Globex tenant_id)
SELECT app.set_request_context('22222222-2222-7222-8222-222222222222', 'aaaa0001-0000-7000-8000-000000000001', 'req-spoof-1', '127.0.0.1');

DO $$
DECLARE v_cnt integer;
BEGIN
    SELECT count(*) INTO v_cnt FROM public.compliance_records;
    ASSERT v_cnt = 0, 'Spoofed tenant context must return 0 records, saw ' || v_cnt;
    SELECT count(*) INTO v_cnt FROM public.projects;
    ASSERT v_cnt = 0, 'Spoofed tenant context must return 0 projects, saw ' || v_cnt;
    RAISE NOTICE 'PASS: Spoofed app.tenant_id blocked by DB membership check';
END $$;

-- 5c. Reviewer RBAC check
SELECT app.set_request_context('11111111-1111-7111-8111-111111111111', 'aaaa0002-0000-7000-8000-000000000002', 'req-rev-1', '127.0.0.1');

DO $$
DECLARE v_cnt integer;
BEGIN
    UPDATE public.compliance_records
       SET status = 'approved', reviewed_by = 'aaaa0002-0000-7000-8000-000000000002', reviewed_at = now(), review_note = 'Looks compliant'
     WHERE id = 'eeee0001-0000-7000-8000-000000000001';
    GET DIAGNOSTICS v_cnt = ROW_COUNT;
    ASSERT v_cnt = 1, 'Reviewer should be able to approve record';

    -- Reviewer can export compliance_records
    INSERT INTO public.export_jobs (tenant_id, requested_by, export_type, format, idempotency_key)
    VALUES ('11111111-1111-7111-8111-111111111111', 'aaaa0002-0000-7000-8000-000000000002', 'compliance_records', 'csv', 'exp_rev_1');

    -- Reviewer CANNOT export audit_logs
    BEGIN
        INSERT INTO public.export_jobs (tenant_id, requested_by, export_type, format, idempotency_key)
        VALUES ('11111111-1111-7111-8111-111111111111', 'aaaa0002-0000-7000-8000-000000000002', 'audit_logs', 'json', 'exp_rev_blocked');
        RAISE EXCEPTION 'FAIL: Reviewer must not export audit_logs';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    -- Reviewer CANNOT delete compliance_records (RLS silently affects 0 rows)
    DELETE FROM public.compliance_records WHERE id = 'eeee0001-0000-7000-8000-000000000001';
    GET DIAGNOSTICS v_cnt = ROW_COUNT;
    ASSERT v_cnt = 0, 'Reviewer must not delete compliance_records';

    RAISE NOTICE 'PASS: Reviewer RBAC matrix enforced';
END $$;

-- 5d. Read-only RBAC check
SELECT app.set_request_context('11111111-1111-7111-8111-111111111111', 'aaaa0003-0000-7000-8000-000000000003', 'req-ro-1', '127.0.0.1');

DO $$
DECLARE v_cnt integer;
BEGIN
    SELECT count(*) INTO v_cnt FROM public.compliance_records;
    ASSERT v_cnt = 1, 'Read-only should read 1 compliance record';

    SELECT count(*) INTO v_cnt FROM public.audit_logs;
    ASSERT v_cnt = 0, 'Read-only must see 0 audit logs, saw ' || v_cnt;

    UPDATE public.compliance_records SET title = 'Tampered' WHERE id = 'eeee0001-0000-7000-8000-000000000001';
    GET DIAGNOSTICS v_cnt = ROW_COUNT;
    ASSERT v_cnt = 0, 'Read-only must not update compliance_records';

    BEGIN
        INSERT INTO public.export_jobs (tenant_id, requested_by, export_type, format, idempotency_key)
        VALUES ('11111111-1111-7111-8111-111111111111', 'aaaa0003-0000-7000-8000-000000000003', 'compliance_records', 'csv', 'exp_ro_blocked');
        RAISE EXCEPTION 'FAIL: Read-only must not create export_jobs';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    RAISE NOTICE 'PASS: Read-only RBAC matrix enforced';
END $$;

RESET ROLE;

-- =========================================================================
-- 6. Audit log & immutable ledger enforcement (even as manager!)
-- =========================================================================
DO $$
DECLARE v_cnt integer;
BEGIN
    SELECT count(*) INTO v_cnt FROM public.audit_logs WHERE action = 'compliance_record.approved';
    ASSERT v_cnt = 1, 'Expected compliance_record.approved audit log entry';

    SELECT count(*) INTO v_cnt FROM public.audit_logs WHERE action = 'export_job.downloaded';
    ASSERT v_cnt = 1, 'Expected export_job.downloaded audit log entry';

    BEGIN
        UPDATE public.audit_logs SET action = 'tampered';
        RAISE EXCEPTION 'FAIL: audit_logs UPDATE should be blocked';
    EXCEPTION WHEN object_not_in_prerequisite_state THEN
        NULL;
    END;

    BEGIN
        DELETE FROM public.usage_events;
        RAISE EXCEPTION 'FAIL: usage_events DELETE should be blocked';
    EXCEPTION WHEN object_not_in_prerequisite_state THEN
        NULL;
    END;

    BEGIN
        DELETE FROM public.subscription_events;
        RAISE EXCEPTION 'FAIL: subscription_events DELETE should be blocked';
    EXCEPTION WHEN object_not_in_prerequisite_state THEN
        NULL;
    END;

    RAISE NOTICE 'PASS: Append-only immutability enforced on audit_logs, usage_events, and subscription_events';
END $$;

ROLLBACK;
