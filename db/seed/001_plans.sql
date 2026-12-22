-- 001_plans.sql
-- Idempotent seed catalog for SaaS billing plans (starter, pro, enterprise).

INSERT INTO public.plans (
    code, name, billing_interval, base_price_cents, currency,
    included_seats, max_seats, seat_overage_price_cents,
    included_api_units, api_overage_price_microcents, grace_period_days,
    metadata
)
VALUES
    (
        'starter', 'Starter', 'month', 4900, 'usd',
        5, 10, 1200,
        100000, 5000, 7,
        '{"tier": 1, "audit_export": true}'::jsonb
    ),
    (
        'pro', 'Pro', 'month', 19900, 'usd',
        20, 100, 1000,
        1000000, 3000, 10,
        '{"tier": 2, "audit_export": true, "sso": true}'::jsonb
    ),
    (
        'enterprise', 'Enterprise', 'month', 79900, 'usd',
        100, NULL, 800,
        10000000, 1500, 14,
        '{"tier": 3, "audit_export": true, "sso": true, "dedicated_support": true}'::jsonb
    )
ON CONFLICT (code) DO NOTHING;
