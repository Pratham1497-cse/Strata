-- 004_webhooks_charges_and_outbox.sql
-- Stripe webhook idempotency, duplicate-charge prevention, and transactional outbox.

CREATE TABLE public.webhook_events (
    id                uuid PRIMARY KEY DEFAULT uuidv7(),
    provider          text NOT NULL DEFAULT 'stripe',
    provider_event_id text NOT NULL,
    event_type        text NOT NULL,
    tenant_id         uuid REFERENCES public.tenants(id) ON DELETE SET NULL,
    payload           jsonb NOT NULL,
    payload_sha256    text NOT NULL,
    status            text NOT NULL DEFAULT 'received',
    attempt_count     integer NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
    locked_at         timestamptz,
    processed_at      timestamptz,
    last_error        text,
    received_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT webhook_events_provider_event_uq UNIQUE (provider, provider_event_id),
    CONSTRAINT webhook_events_status_check CHECK (
        status IN ('received', 'processing', 'processed', 'failed', 'ignored')
    ),
    CONSTRAINT webhook_events_sha256_format CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT webhook_events_payload_object CHECK (jsonb_typeof(payload) = 'object')
);

CREATE INDEX idx_webhook_events_status_received
    ON public.webhook_events (status, received_at)
    WHERE status IN ('received', 'processing', 'failed');

CREATE INDEX idx_webhook_events_tenant_received
    ON public.webhook_events (tenant_id, received_at DESC)
    WHERE tenant_id IS NOT NULL;

CREATE TABLE public.billing_charges (
    id                       uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id                uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    subscription_id          uuid NOT NULL,
    charge_type              text NOT NULL,
    period_start             timestamptz NOT NULL,
    period_end               timestamptz NOT NULL,
    amount_cents             integer NOT NULL CHECK (amount_cents >= 0),
    currency                 char(3) NOT NULL DEFAULT 'usd',
    idempotency_key          text NOT NULL UNIQUE,
    stripe_invoice_id        text UNIQUE,
    stripe_payment_intent_id text UNIQUE,
    status                   text NOT NULL DEFAULT 'pending',
    webhook_event_id         uuid REFERENCES public.webhook_events(id) ON DELETE SET NULL,
    metadata                 jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT billing_charges_sub_fk
        FOREIGN KEY (tenant_id, subscription_id)
        REFERENCES public.subscriptions(tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT billing_charges_type_check CHECK (
        charge_type IN ('subscription_base', 'seat_overage', 'usage_overage', 'manual_adjustment', 'refund')
    ),
    CONSTRAINT billing_charges_status_check CHECK (
        status IN ('pending', 'submitted', 'succeeded', 'failed', 'voided', 'refunded')
    ),
    CONSTRAINT billing_charges_period_order CHECK (period_end > period_start),
    CONSTRAINT billing_charges_currency_lower CHECK (currency = lower(currency)),
    CONSTRAINT billing_charges_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

-- Hard DB guard: even if two retry workers generate DIFFERENT idempotency keys,
-- prevent double-charging base, seat overage, or usage overage for the same billing period.
CREATE UNIQUE INDEX idx_billing_charges_no_dup_period_charge
    ON public.billing_charges (tenant_id, subscription_id, charge_type, period_start, period_end)
    WHERE charge_type IN ('subscription_base', 'seat_overage', 'usage_overage')
      AND status NOT IN ('failed', 'voided');

CREATE INDEX idx_billing_charges_tenant_created
    ON public.billing_charges (tenant_id, created_at DESC);

CREATE TRIGGER trg_billing_charges_updated_at
    BEFORE UPDATE ON public.billing_charges
    FOR EACH ROW EXECUTE FUNCTION app.set_updated_at();

-- Transactional outbox for reliable async outbound work (Stripe API calls, emails, export workers).
CREATE TABLE public.outbox_events (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id       uuid REFERENCES public.tenants(id) ON DELETE CASCADE,
    topic           text NOT NULL,
    idempotency_key text NOT NULL UNIQUE,
    payload         jsonb NOT NULL,
    status          text NOT NULL DEFAULT 'pending',
    attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at    timestamptz NOT NULL DEFAULT now(),
    locked_at       timestamptz,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    processed_at    timestamptz,
    CONSTRAINT outbox_events_status_check CHECK (
        status IN ('pending', 'processing', 'completed', 'dead_letter')
    ),
    CONSTRAINT outbox_events_payload_object CHECK (jsonb_typeof(payload) = 'object')
);

CREATE INDEX idx_outbox_events_poll
    ON public.outbox_events (status, available_at)
    WHERE status = 'pending';

-- Atomically claim an incoming webhook event for processing.
-- Returns claim_status in:
--   'claimed'               - brand new event claimed by this worker
--   'retry_claimed'         - previously failed event reclaimed for retry
--   'duplicate_processed'   - already processed/ignored; caller MUST no-op
--   'duplicate_in_progress' - another worker currently holds it; caller MUST retry later or no-op
--   'conflict'              - same provider_event_id arrived with a different payload SHA-256!
CREATE OR REPLACE FUNCTION app.claim_webhook_event(
    p_provider       text,
    p_event_id       text,
    p_event_type     text,
    p_tenant_id      uuid,
    p_payload        jsonb,
    p_payload_sha256 text
)
RETURNS TABLE (
    webhook_event_id uuid,
    claim_status     text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_row public.webhook_events%ROWTYPE;
BEGIN
    INSERT INTO public.webhook_events (
        provider, provider_event_id, event_type, tenant_id, payload, payload_sha256,
        status, attempt_count, locked_at
    )
    VALUES (
        p_provider, p_event_id, p_event_type, p_tenant_id, p_payload, lower(p_payload_sha256),
        'processing', 1, now()
    )
    ON CONFLICT (provider, provider_event_id) DO NOTHING
    RETURNING * INTO v_row;

    IF v_row.id IS NOT NULL THEN
        RETURN QUERY SELECT v_row.id, 'claimed'::text;
        RETURN;
    END IF;

    SELECT * INTO v_row
      FROM public.webhook_events
     WHERE provider = p_provider
       AND provider_event_id = p_event_id
     FOR UPDATE;

    IF v_row.payload_sha256 <> lower(p_payload_sha256) THEN
        RETURN QUERY SELECT v_row.id, 'conflict'::text;
        RETURN;
    END IF;

    IF v_row.status IN ('processed', 'ignored') THEN
        RETURN QUERY SELECT v_row.id, 'duplicate_processed'::text;
        RETURN;
    END IF;

    IF v_row.status = 'failed' THEN
        UPDATE public.webhook_events
           SET status = 'processing',
               attempt_count = attempt_count + 1,
               locked_at = now(),
               last_error = NULL
         WHERE id = v_row.id;
        RETURN QUERY SELECT v_row.id, 'retry_claimed'::text;
        RETURN;
    END IF;

    RETURN QUERY SELECT v_row.id, 'duplicate_in_progress'::text;
END;
$$;

CREATE OR REPLACE FUNCTION app.complete_webhook_event(
    p_webhook_event_id uuid,
    p_status           text,
    p_error            text DEFAULT NULL
)
RETURNS public.webhook_events
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_row public.webhook_events%ROWTYPE;
BEGIN
    IF p_status NOT IN ('processed', 'failed', 'ignored') THEN
        RAISE EXCEPTION 'Invalid webhook completion status: %', p_status
            USING ERRCODE = '22023';
    END IF;

    UPDATE public.webhook_events
       SET status = p_status,
           processed_at = CASE WHEN p_status IN ('processed', 'ignored') THEN now() ELSE processed_at END,
           locked_at = NULL,
           last_error = p_error
     WHERE id = p_webhook_event_id
     RETURNING * INTO v_row;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Webhook event % not found', p_webhook_event_id
            USING ERRCODE = 'P0002';
    END IF;

    RETURN v_row;
END;
$$;

-- Atomically reserve a billing charge before calling Stripe.
-- Duplicate idempotency_key returns existing row with created = false.
-- Duplicate period charge with a DIFFERENT idempotency_key raises unique_violation (23505).
CREATE OR REPLACE FUNCTION app.reserve_billing_charge(
    p_tenant_id        uuid,
    p_subscription_id  uuid,
    p_charge_type      text,
    p_period_start     timestamptz,
    p_period_end       timestamptz,
    p_amount_cents     integer,
    p_currency         char(3),
    p_idempotency_key  text,
    p_webhook_event_id uuid DEFAULT NULL,
    p_metadata         jsonb DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    charge_id uuid,
    created   boolean,
    status    text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, app
AS $$
DECLARE
    v_row public.billing_charges%ROWTYPE;
BEGIN
    INSERT INTO public.billing_charges (
        tenant_id, subscription_id, charge_type, period_start, period_end,
        amount_cents, currency, idempotency_key, status, webhook_event_id, metadata
    )
    VALUES (
        p_tenant_id, p_subscription_id, p_charge_type, p_period_start, p_period_end,
        p_amount_cents, lower(p_currency), p_idempotency_key, 'pending', p_webhook_event_id, COALESCE(p_metadata, '{}'::jsonb)
    )
    ON CONFLICT (idempotency_key) DO NOTHING
    RETURNING * INTO v_row;

    IF v_row.id IS NOT NULL THEN
        RETURN QUERY SELECT v_row.id, true, v_row.status;
        RETURN;
    END IF;

    SELECT * INTO v_row
      FROM public.billing_charges
     WHERE idempotency_key = p_idempotency_key;

    RETURN QUERY SELECT v_row.id, false, v_row.status;
END;
$$;
