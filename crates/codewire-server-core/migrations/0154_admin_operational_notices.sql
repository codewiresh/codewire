-- Outbox for mandatory super-admin operational notices sent by codewire-idp
-- over hello@codewire.sh (security, billing, breaking-change, and
-- service-disruption notices; never newsletters or marketing).

CREATE TABLE public.admin_operational_notices (
    id uuid NOT NULL,
    created_by text REFERENCES public.users(id) ON DELETE SET NULL,
    created_by_email text NOT NULL,
    category text NOT NULL,
    audience_kind text NOT NULL,
    audience_filter jsonb NOT NULL DEFAULT '{}'::jsonb,
    subject text NOT NULL,
    body text NOT NULL,
    recipient_count integer NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'queued',
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    completed_at timestamp with time zone,
    CONSTRAINT admin_operational_notices_pkey PRIMARY KEY (id),
    CONSTRAINT admin_operational_notices_created_by_email_check
        CHECK (btrim(created_by_email) <> ''),
    CONSTRAINT admin_operational_notices_category_check
        CHECK (category IN ('security', 'billing', 'breaking_change', 'service_disruption')),
    CONSTRAINT admin_operational_notices_audience_kind_check
        CHECK (audience_kind IN ('all_active_verified', 'billing_plan', 'organizations')),
    CONSTRAINT admin_operational_notices_subject_check
        CHECK (btrim(subject) <> '' AND char_length(subject) <= 200),
    CONSTRAINT admin_operational_notices_body_check
        CHECK (btrim(body) <> '' AND char_length(body) <= 20000),
    CONSTRAINT admin_operational_notices_recipient_count_check
        CHECK (recipient_count >= 0),
    CONSTRAINT admin_operational_notices_status_check
        CHECK (status IN ('queued', 'sending', 'completed', 'completed_with_failures'))
);

CREATE INDEX idx_admin_operational_notices_created_at
    ON public.admin_operational_notices (created_at DESC);

CREATE TABLE public.admin_operational_notice_deliveries (
    id uuid NOT NULL,
    notice_id uuid NOT NULL REFERENCES public.admin_operational_notices(id) ON DELETE CASCADE,
    user_id text REFERENCES public.users(id) ON DELETE SET NULL,
    recipient_email text NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    suppression_reason text,
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamp with time zone NOT NULL DEFAULT now(),
    claimed_until timestamp with time zone,
    last_error text,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    sent_at timestamp with time zone,
    CONSTRAINT admin_operational_notice_deliveries_pkey PRIMARY KEY (id),
    CONSTRAINT admin_operational_notice_deliveries_notice_email_unique
        UNIQUE (notice_id, recipient_email),
    CONSTRAINT admin_operational_notice_deliveries_recipient_check
        CHECK (btrim(recipient_email) <> ''),
    CONSTRAINT admin_operational_notice_deliveries_status_check
        CHECK (status IN ('pending', 'sending', 'sent', 'skipped_suppressed', 'failed')),
    CONSTRAINT admin_operational_notice_deliveries_suppression_reason_check
        CHECK (suppression_reason IS NULL OR suppression_reason IN ('bounce', 'complaint')),
    CONSTRAINT admin_operational_notice_deliveries_attempts_check
        CHECK (attempts >= 0)
);

CREATE INDEX idx_admin_operational_notice_deliveries_due
    ON public.admin_operational_notice_deliveries (next_attempt_at ASC)
    WHERE status IN ('pending', 'sending');

CREATE INDEX idx_admin_operational_notice_deliveries_notice_status
    ON public.admin_operational_notice_deliveries (notice_id, status);
