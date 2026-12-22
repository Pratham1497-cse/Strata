# Strata Multi-Tenant SaaS Database (PostgreSQL 18)

Production-ready PostgreSQL 18 schema for **Multi-Tenant SaaS with Billing, RLS & Webhook Idempotency**, deployed to local database `"strata main"`.

## Structure

- `db/migrations/001_extensions_and_helpers.sql` — `citext`, `btree_gist`, `pgcrypto`, `app` schema, `tenant_role` enum (`admin`, `reviewer`, `read_only`), least-privilege roles (`app_user`, `billing_worker`), request-context & immutability helpers.
- `db/migrations/002_tenants_rbac_and_records.sql` — `tenants`, `users`, `tenant_memberships` (with last-admin protection), `projects`, `compliance_records` (with composite tenant FKs).
- `db/migrations/003_billing_and_metering.sql` — `plans`, `subscriptions` (single active sub per tenant, grace periods, scheduled downgrades), `subscription_events`, `seat_usage_snapshots`, `api_keys`, `usage_events`, `usage_rollups`, and entitlement/metering/downgrade functions.
- `db/migrations/004_webhooks_charges_and_outbox.sql` — `webhook_events` (unique event ID + SHA-256 payload conflict detection), `billing_charges` (idempotency key + partial unique index preventing duplicate period charges), `outbox_events`, and atomic claim/reserve functions.
- `db/migrations/005_exports_and_audit.sql` — `export_jobs`, `export_job_downloads` (auto-incrementing counter), immutable `audit_logs`, and auto-audit triggers.
- `db/migrations/006_rls_and_grants.sql` — Least-privilege grants and `ENABLE` + `FORCE ROW LEVEL SECURITY` on all 17 tenant/sensitive tables.
- `db/seed/001_plans.sql` — Idempotent seed for `starter`, `pro`, and `enterprise` plans.
- `db/tests/verify_database.sql` — Self-contained verification suite (runs inside `BEGIN ... ROLLBACK`).

## Roles (Least Privilege)

| Role | Purpose | Privileges |
| --- | --- | --- |
| `manager` | Migrations & admin only | `SUPERUSER`, database owner (**bypasses RLS** — do not use for app traffic) |
| `app_user` | API / web requests | `NOSUPERUSER`, `NOBYPASSRLS` — strictly isolated by RLS & RBAC |
| `billing_worker` | Stripe webhooks, metering, billing & export workers | `NOSUPERUSER`, `NOBYPASSRLS` — scoped grants + `SECURITY DEFINER` worker functions |

## Request Context (Required for `app_user`)

At the start of each tenant-scoped transaction, call:

```sql
BEGIN;
SELECT app.set_request_context(
    p_tenant_id  => '<tenant-uuid>'::uuid,
    p_user_id    => '<user-uuid>'::uuid,
    p_request_id => '<trace-id>',
    p_ip         => '<client-ip>'::inet
);
-- run tenant queries here...
COMMIT;
```

`app.current_tenant_role()` validates active membership in `tenant_memberships`, so spoofing `app.tenant_id` for a workspace the user doesn't belong to returns zero rows.

## RBAC Summary

- **`admin`**: Full tenant-scoped control (`projects`, `compliance_records`, `tenant_memberships`, `api_keys`, `tenants.name`/`settings`, all `export_jobs` including `audit_logs`, read `audit_logs`, `billing_charges`, `subscription_events`, `seat_usage_snapshots`). Cannot remove/demote the last active admin or mutate `tenants.status` / `stripe_customer_id`.
- **`reviewer`**: Read workspace records, create/update/review `compliance_records`, read `audit_logs` & `usage_events`, create non-`audit_logs` export jobs. Cannot delete records or manage members/API keys.
- **`read_only`**: Read-only access to `projects`, `compliance_records`, `subscriptions`, `usage_rollups`, and `export_jobs` metadata. Cannot read `audit_logs`, mutate records, or request exports.

## Re-running Verification

```powershell
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h 127.0.0.1 -p 5432 -U manager -d "strata main" -v ON_ERROR_STOP=1 -f "D:\Strata_MultiSaas\db\tests\verify_database.sql"
```
