-- 003_billing_and_metering.sql
-- Plans, subscriptions, grace periods, plan downgrades, seat snapshots, API keys, and usage metering.

CREATE TABLE public.plans (
    id                           uuid PRIMARY KEY DEFAULT uuidv7(),
    code                         text NOT NULL UNIQUE,
    name                         text NOT NULL,
    billing_interval             text NOT NULL,
    base_price_cents             integer NOT NULL CHECK (base_price_cents >= 0),
    currency                     char(3) NOT NULL DEFAULT 'usd',
    included_seats               integer NOT NULL CHECK (included_seats >= 1),
    max_seats                    integer,
    seat_overage_price_cents     integer NOT NULL DEFAULT 0 CHECK (seat_overage_price_cents >= 0),
    included_api_units           bigint NOT NULL DEFAULT 0 CHECK (included_api_units >= 0),
    api_overage_price_microcents bigint NOT NULL DEFAULT 0 CHECK (api_overage_price_microcents >= 0),
    grace_period_days            integer NOT NULL DEFAULT 7 CHECK (grace_period_days >= 0),
    stripe_price_id              text UNIQUE,
    is_active                    boolean NOT NULL DEFAULT true,
    metadata                     jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at                   timestamptz NOT NULL DEFAULT now(),
    updated_at                   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT plans_interval_check CHECK (billing_interval IN ('month', 'year')),
    CONSTRAINT plans_max_seats_check CHECK (max_seats IS NULL OR max_seats >= included_seats),
    CONSTRAINT plans_currency_lower CHECK (currency = lower(currency)),
    CONSTRAINT plans_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TRIGGER trg_plans_updated_at
    BEFORE UPDATE ON public.plans
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

CREATE TABLE public.subscriptions (
    id                        uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id                 uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    plan_id                   uuid NOT NULL REFERENCES public.plans(id),
    status                    text NOT NULL,
    stripe_subscription_id    text UNIQUE,
    current_period_start      timestamptz NOT NULL,
    current_period_end        timestamptz NOT NULL,
    cancel_at_period_end      boolean NOT NULL DEFAULT false,
    grace_period_ends_at      timestamptz,
    pending_plan_id           uuid REFERENCES public.plans(id),
    pending_plan_effective_at timestamptz,
    seat_limit_override       integer,
    version                   integer NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT subscriptions_tenant_id_id_uq UNIQUE (tenant_id, id),
    CONSTRAINT subscriptions_status_check CHECK (
        status IN ('trialing', 'active', 'past_due', 'grace_period', 'paused', 'canceled')
    ),
    CONSTRAINT subscriptions_period_order CHECK (current_period_end > current_period_start),
    CONSTRAINT subscriptions_grace_period_req CHECK (
        status <> 'grace_period' OR grace_period_ends_at IS NOT NULL
    ),
    CONSTRAINT subscriptions_pending_plan_pair CHECK (
        (pending_plan_id IS NULL) = (pending_plan_effective_at IS NULL)
    ),
    CONSTRAINT subscriptions_seat_override_check CHECK (
        seat_limit_override IS NULL OR seat_limit_override >= 1
    )
);

-- Enforce at most one non-canceled subscription per tenant.
CREATE UNIQUE INDEX idx_subscriptions_one_current_per_tenant
    ON public.subscriptions (tenant_id)
    WHERE status IN ('trialing', 'active', 'past_due', 'grace_period', 'paused');

CREATE INDEX idx_subscriptions_due_downgrades
    ON public.subscriptions (pending_plan_effective_at)
    WHERE pending_plan_id IS NOT NULL;

CREATE INDEX idx_subscriptions_expiring_grace
    ON public.subscriptions (grace_period_ends_at)
    WHERE status = 'grace_period';

CREATE TRIGGER trg_subscriptions_updated_at
    BEFORE UPDATE ON public.subscriptions
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

-- Immutable lifecycle ledger for plan changes, downgrades, grace transitions, and cancellations.
CREATE TABLE public.subscription_events (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    subscription_id uuid NOT NULL,
    event_type      text NOT NULL,
    from_plan_id    uuid REFERENCES public.plans(id),
    to_plan_id      uuid REFERENCES public.plans(id),
    actor_user_id   uuid REFERENCES public.users(id) ON DELETE SET NULL,
    idempotency_key text NOT NULL,
    metadata        jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT subscription_events_sub_fk
        FOREIGN KEY (tenant_id, subscription_id)
        REFERENCES public.subscriptions(tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT subscription_events_idempotency_uq UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT subscription_events_type_check CHECK (
        event_type IN (
            'created',
            'upgraded',
            'downgrade_scheduled',
            'downgrade_applied',
            'downgrade_canceled',
            'entered_grace_period',
            'grace_expired',
            'recovered',
            'canceled',
            'seat_limit_changed'
        )
    ),
    CONSTRAINT subscription_events_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE INDEX idx_subscription_events_tenant_created
    ON public.subscription_events (tenant_id, created_at DESC);

CREATE TRIGGER trg_subscription_events_immutable
    BEFORE UPDATE OR DELETE ON public.subscription_events
    FOR EACH ROW EXECUTE FUNCTION app.prevent_mutation();

-- Historical seat snapshots per billing period with computed seat overages.
CREATE TABLE public.seat_usage_snapshots (
    id                uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id         uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    subscription_id   uuid NOT NULL,
    period_start      timestamptz NOT NULL,
    period_end        timestamptz NOT NULL,
    active_seats      integer NOT NULL CHECK (active_seats >= 0),
    included_seats    integer NOT NULL CHECK (included_seats >= 0),
    overage_seats     integer GENERATED ALWAYS AS (GREATEST(active_seats - included_seats, 0)) STORED,
    peak_active_seats integer NOT NULL,
    captured_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT seat_usage_snapshots_sub_fk
        FOREIGN KEY (tenant_id, subscription_id)
        REFERENCES public.subscriptions(tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT seat_usage_snapshots_uq UNIQUE (tenant_id, subscription_id, period_start),
    CONSTRAINT seat_usage_snapshots_period_order CHECK (period_end > period_start),
    CONSTRAINT seat_usage_snapshots_peak_check CHECK (peak_active_seats >= active_seats)
);

-- Hashed API keys per tenant (never store plaintext keys).
CREATE TABLE public.api_keys (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id    uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    name         text NOT NULL,
    key_prefix   text NOT NULL,
    key_hash     text NOT NULL UNIQUE,
    created_by   uuid REFERENCES public.users(id) ON DELETE SET NULL,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT api_keys_tenant_id_id_uq UNIQUE (tenant_id, id),
    CONSTRAINT api_keys_name_nonempty CHECK (btrim(name) <> '')
);

CREATE INDEX idx_api_keys_tenant_active
    ON public.api_keys (tenant_id)
    WHERE revoked_at IS NULL;

-- Append-only, retry-safe raw usage metering events.
CREATE TABLE public.usage_events (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id            uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    subscription_id      uuid NOT NULL,
    api_key_id           uuid,
    metric_code          text NOT NULL,
    quantity             numeric(20, 4) NOT NULL CHECK (quantity >= 0),
    idempotency_key      text NOT NULL,
    recorded_at          timestamptz NOT NULL DEFAULT now(),
    billing_period_start timestamptz NOT NULL,
    billing_period_end   timestamptz NOT NULL,
    metadata             jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT usage_events_sub_fk
        FOREIGN KEY (tenant_id, subscription_id)
        REFERENCES public.subscriptions(tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT usage_events_api_key_fk
        FOREIGN KEY (tenant_id, api_key_id)
        REFERENCES public.api_keys(tenant_id, id)
        ON DELETE SET NULL (api_key_id),
    CONSTRAINT usage_events_idempotency_uq UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT usage_events_period_order CHECK (billing_period_end > billing_period_start),
    CONSTRAINT usage_events_metric_nonempty CHECK (btrim(metric_code) <> ''),
    CONSTRAINT usage_events_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE INDEX idx_usage_events_tenant_period_metric
    ON public.usage_events (tenant_id, billing_period_start, metric_code);

CREATE TRIGGER trg_usage_events_immutable
    BEFORE UPDATE OR DELETE ON public.usage_events
    FOR EACH ROW EXECUTE FUNCTION app.prevent_mutation();

-- Period-level usage rollups with stored generated overage calculation.
CREATE TABLE public.usage_rollups (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    subscription_id uuid NOT NULL,
    metric_code     text NOT NULL,
    period_start    timestamptz NOT NULL,
    period_end      timestamptz NOT NULL,
    total_units     numeric(20, 4) NOT NULL DEFAULT 0 CHECK (total_units >= 0),
    included_units  numeric(20, 4) NOT NULL DEFAULT 0 CHECK (included_units >= 0),
    overage_units   numeric(20, 4) GENERATED ALWAYS AS (GREATEST(total_units - included_units, 0)) STORED,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT usage_rollups_sub_fk
        FOREIGN KEY (tenant_id, subscription_id)
        REFERENCES public.subscriptions(tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT usage_rollups_uq UNIQUE (tenant_id, subscription_id, metric_code, period_start),
    CONSTRAINT usage_rollups_period_order CHECK (period_end > period_start)
);

CREATE TRIGGER trg_usage_rollups_updated_at
    BEFORE UPDATE ON public.usage_rollups
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

-- Live entitlement snapshot for seat counts, overages, grace periods, and pending downgrades.
CREATE OR REPLACE FUNCTION app.tenant_entitlements(p_tenant_id uuid)
RETURNS TABLE (
    tenant_id                 uuid,
    subscription_id           uuid,
    subscription_status       text,
    plan_code                 text,
    active_seats              bigint,
    included_seats            integer,
    effective_max_seats       integer,
    overage_seats             bigint,
    in_grace_period           boolean,
    grace_period_ends_at      timestamptz,
    pending_plan_code         text,
    pending_plan_effective_at timestamptz,
    included_api_units        bigint,
    current_api_units         numeric(20, 4),
    api_overage_units         numeric(20, 4)
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public, app
AS $$
    SELECT
        s.tenant_id,
        s.id AS subscription_id,
        s.status AS subscription_status,
        p.code AS plan_code,
        (SELECT count(*) FROM public.tenant_memberships tm WHERE tm.tenant_id = s.tenant_id AND tm.seat_status = 'active') AS active_seats,
        p.included_seats,
        COALESCE(s.seat_limit_override, p.max_seats) AS effective_max_seats,
        GREATEST(
            (SELECT count(*) FROM public.tenant_memberships tm WHERE tm.tenant_id = s.tenant_id AND tm.seat_status = 'active') - p.included_seats,
            0
        ) AS overage_seats,
        (s.status = 'grace_period' AND s.grace_period_ends_at > now()) AS in_grace_period,
        s.grace_period_ends_at,
        pp.code AS pending_plan_code,
        s.pending_plan_effective_at,
        p.included_api_units,
        COALESCE(ur.total_units, 0::numeric(20, 4)) AS current_api_units,
        COALESCE(ur.overage_units, 0::numeric(20, 4)) AS api_overage_units
      FROM public.subscriptions s
      JOIN public.plans p ON p.id = s.plan_id
      LEFT JOIN public.plans pp ON pp.id = s.pending_plan_id
      LEFT JOIN public.usage_rollups ur
        ON ur.tenant_id = s.tenant_id
       AND ur.subscription_id = s.id
       AND ur.metric_code = 'api_calls'
       AND ur.period_start = s.current_period_start
     WHERE s.tenant_id = p_tenant_id
       AND s.status IN ('trialing', 'active', 'past_due', 'grace_period', 'paused')
     LIMIT 1;
$$;

-- Idempotent usage metering + atomic rollup update.
CREATE OR REPLACE FUNCTION app.record_usage_event(
    p_tenant_id       uuid,
    p_subscription_id uuid,
    p_metric_code     text,
    p_quantity        numeric(20, 4),
    p_idempotency_key text,
    p_api_key_id      uuid DEFAULT NULL,
    p_metadata        jsonb DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    usage_event_id uuid,
    inserted       boolean,
    total_units    numeric(20, 4),
    overage_units  numeric(20, 4)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_sub           public.subscriptions%ROWTYPE;
    v_included      numeric(20, 4);
    v_event_id      uuid;
    v_inserted      boolean := false;
    v_total         numeric(20, 4);
    v_overage       numeric(20, 4);
BEGIN
    SELECT * INTO v_sub
      FROM public.subscriptions
     WHERE id = p_subscription_id
       AND tenant_id = p_tenant_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Subscription % not found for tenant %', p_subscription_id, p_tenant_id
            USING ERRCODE = '23503';
    END IF;

    SELECT CASE WHEN p_metric_code = 'api_calls' THEN p.included_api_units::numeric(20, 4) ELSE 0::numeric(20, 4) END
      INTO v_included
      FROM public.plans p
     WHERE p.id = v_sub.plan_id;

    INSERT INTO public.usage_events (
        tenant_id, subscription_id, api_key_id, metric_code, quantity,
        idempotency_key, billing_period_start, billing_period_end, metadata
    )
    VALUES (
        p_tenant_id, p_subscription_id, p_api_key_id, p_metric_code, p_quantity,
        p_idempotency_key, v_sub.current_period_start, v_sub.current_period_end, COALESCE(p_metadata, '{}'::jsonb)
    )
    ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
    RETURNING id INTO v_event_id;

    IF v_event_id IS NOT NULL THEN
        v_inserted := true;
        INSERT INTO public.usage_rollups (
            tenant_id, subscription_id, metric_code, period_start, period_end, total_units, included_units
        )
        VALUES (
            p_tenant_id, p_subscription_id, p_metric_code, v_sub.current_period_start, v_sub.current_period_end, p_quantity, v_included
        )
        ON CONFLICT (tenant_id, subscription_id, metric_code, period_start)
        DO UPDATE SET
            total_units = public.usage_rollups.total_units + EXCLUDED.total_units,
            included_units = GREATEST(public.usage_rollups.included_units, EXCLUDED.included_units),
            updated_at = now()
        RETURNING public.usage_rollups.total_units, public.usage_rollups.overage_units
          INTO v_total, v_overage;
    ELSE
        SELECT ue.id INTO v_event_id
          FROM public.usage_events ue
         WHERE ue.tenant_id = p_tenant_id
           AND ue.idempotency_key = p_idempotency_key;

        SELECT ur.total_units, ur.overage_units
          INTO v_total, v_overage
          FROM public.usage_rollups ur
         WHERE ur.tenant_id = p_tenant_id
           AND ur.subscription_id = p_subscription_id
           AND ur.metric_code = p_metric_code
           AND ur.period_start = v_sub.current_period_start;
    END IF;

    RETURN QUERY SELECT v_event_id, v_inserted, COALESCE(v_total, 0::numeric(20, 4)), COALESCE(v_overage, 0::numeric(20, 4));
END;
$$;

-- Schedule a plan downgrade for the end of the current billing period (idempotent).
CREATE OR REPLACE FUNCTION app.schedule_plan_downgrade(
    p_tenant_id       uuid,
    p_target_plan_id  uuid,
    p_idempotency_key text,
    p_actor_user_id   uuid DEFAULT NULL
)
RETURNS public.subscriptions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_sub           public.subscriptions%ROWTYPE;
    v_current_plan  public.plans%ROWTYPE;
    v_target_plan   public.plans%ROWTYPE;
    v_active_seats  integer;
BEGIN
    -- Idempotent short-circuit if already scheduled with this key.
    SELECT s.* INTO v_sub
      FROM public.subscriptions s
      JOIN public.subscription_events se ON se.subscription_id = s.id AND se.tenant_id = s.tenant_id
     WHERE se.tenant_id = p_tenant_id
       AND se.idempotency_key = p_idempotency_key;

    IF FOUND THEN
        RETURN v_sub;
    END IF;

    SELECT * INTO v_sub
      FROM public.subscriptions
     WHERE tenant_id = p_tenant_id
       AND status IN ('trialing', 'active', 'past_due', 'grace_period')
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'No active subscription found for tenant %', p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    SELECT * INTO v_current_plan FROM public.plans WHERE id = v_sub.plan_id;
    SELECT * INTO v_target_plan FROM public.plans WHERE id = p_target_plan_id AND is_active = true;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Target plan % not found or inactive', p_target_plan_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_target_plan.id = v_current_plan.id THEN
        RAISE EXCEPTION 'Tenant % is already on plan %', p_tenant_id, v_target_plan.code
            USING ERRCODE = '22023';
    END IF;

    SELECT count(*) INTO v_active_seats
      FROM public.tenant_memberships
     WHERE tenant_id = p_tenant_id
       AND seat_status = 'active';

    IF v_target_plan.max_seats IS NOT NULL AND v_active_seats > v_target_plan.max_seats THEN
        RAISE EXCEPTION 'Cannot schedule downgrade to %: % active seats exceed max_seats (%)',
            v_target_plan.code, v_active_seats, v_target_plan.max_seats
            USING ERRCODE = '23514';
    END IF;

    UPDATE public.subscriptions
       SET pending_plan_id = v_target_plan.id,
           pending_plan_effective_at = current_period_end,
           version = version + 1
     WHERE id = v_sub.id
     RETURNING * INTO v_sub;

    INSERT INTO public.subscription_events (
        tenant_id, subscription_id, event_type, from_plan_id, to_plan_id,
        actor_user_id, idempotency_key, metadata
    )
    VALUES (
        p_tenant_id, v_sub.id, 'downgrade_scheduled', v_current_plan.id, v_target_plan.id,
        p_actor_user_id, p_idempotency_key,
        jsonb_build_object(
            'effective_at', v_sub.pending_plan_effective_at,
            'active_seats_at_request', v_active_seats
        )
    );

    RETURN v_sub;
END;
$$;

-- Apply a scheduled plan downgrade once effective (idempotent).
CREATE OR REPLACE FUNCTION app.apply_due_downgrade(
    p_subscription_id uuid,
    p_idempotency_key text
)
RETURNS public.subscriptions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_sub          public.subscriptions%ROWTYPE;
    v_from_plan_id uuid;
    v_target_plan  public.plans%ROWTYPE;
    v_active_seats integer;
BEGIN
    SELECT * INTO v_sub
      FROM public.subscriptions
     WHERE id = p_subscription_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Subscription % not found', p_subscription_id
            USING ERRCODE = 'P0002';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.subscription_events
         WHERE tenant_id = v_sub.tenant_id
           AND idempotency_key = p_idempotency_key
    ) THEN
        RETURN v_sub;
    END IF;

    IF v_sub.pending_plan_id IS NULL THEN
        RAISE EXCEPTION 'Subscription % has no pending downgrade', p_subscription_id
            USING ERRCODE = '22023';
    END IF;

    IF v_sub.pending_plan_effective_at > now() THEN
        RAISE EXCEPTION 'Pending downgrade for subscription % is not effective until %',
            p_subscription_id, v_sub.pending_plan_effective_at
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_target_plan FROM public.plans WHERE id = v_sub.pending_plan_id;
    SELECT count(*) INTO v_active_seats
      FROM public.tenant_memberships
     WHERE tenant_id = v_sub.tenant_id
       AND seat_status = 'active';

    IF v_target_plan.max_seats IS NOT NULL AND v_active_seats > v_target_plan.max_seats THEN
        RAISE EXCEPTION 'Cannot apply downgrade to %: % active seats exceed max_seats (%)',
            v_target_plan.code, v_active_seats, v_target_plan.max_seats
            USING ERRCODE = '23514';
    END IF;

    v_from_plan_id := v_sub.plan_id;

    UPDATE public.subscriptions
       SET plan_id = v_target_plan.id,
           pending_plan_id = NULL,
           pending_plan_effective_at = NULL,
           version = version + 1
     WHERE id = v_sub.id
     RETURNING * INTO v_sub;

    INSERT INTO public.subscription_events (
        tenant_id, subscription_id, event_type, from_plan_id, to_plan_id,
        idempotency_key, metadata
    )
    VALUES (
        v_sub.tenant_id, v_sub.id, 'downgrade_applied', v_from_plan_id, v_target_plan.id,
        p_idempotency_key, jsonb_build_object('active_seats_at_apply', v_active_seats)
    );

    RETURN v_sub;
END;
$$;

-- Move a subscription & tenant into grace period after failed payment (idempotent).
CREATE OR REPLACE FUNCTION app.enter_grace_period(
    p_subscription_id uuid,
    p_idempotency_key text,
    p_grace_days      integer DEFAULT NULL
)
RETURNS public.subscriptions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_sub        public.subscriptions%ROWTYPE;
    v_days       integer;
    v_ends_at    timestamptz;
BEGIN
    SELECT * INTO v_sub
      FROM public.subscriptions
     WHERE id = p_subscription_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Subscription % not found', p_subscription_id
            USING ERRCODE = 'P0002';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.subscription_events
         WHERE tenant_id = v_sub.tenant_id
           AND idempotency_key = p_idempotency_key
    ) THEN
        RETURN v_sub;
    END IF;

    IF p_grace_days IS NOT NULL THEN
        IF p_grace_days < 0 THEN
            RAISE EXCEPTION 'grace_days cannot be negative' USING ERRCODE = '22023';
        END IF;
        v_days := p_grace_days;
    ELSE
        SELECT grace_period_days INTO v_days FROM public.plans WHERE id = v_sub.plan_id;
    END IF;

    v_ends_at := now() + make_interval(days => v_days);

    UPDATE public.subscriptions
       SET status = 'grace_period',
           grace_period_ends_at = v_ends_at,
           version = version + 1
     WHERE id = v_sub.id
     RETURNING * INTO v_sub;

    UPDATE public.tenants
       SET status = 'grace_period'
     WHERE id = v_sub.tenant_id;

    INSERT INTO public.subscription_events (
        tenant_id, subscription_id, event_type, from_plan_id, to_plan_id,
        idempotency_key, metadata
    )
    VALUES (
        v_sub.tenant_id, v_sub.id, 'entered_grace_period', v_sub.plan_id, v_sub.plan_id,
        p_idempotency_key, jsonb_build_object('grace_period_ends_at', v_ends_at, 'grace_days', v_days)
    );

    RETURN v_sub;
END;
$$;
