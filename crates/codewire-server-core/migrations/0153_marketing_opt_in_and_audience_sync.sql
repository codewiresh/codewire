-- Product-updates newsletter marketing opt-in and Liminal CMS audience sync outbox.
--
-- Every verified, active user is enrolled by default (`marketing_opt_in = true`) with
-- easy opt-out in Account Settings or RFC 8058 one-click unsubscribe in Liminal.
-- `marketing_unsubscribed_at` records opt-out/unsubscribe timestamps so sync never
-- re-enrolls an unsubscribed or suppressed address.
--
-- Rollback is forward-only; removing these objects drops the trigger, function,
-- `audience_sync_state`, `audience_sync_outbox`, and the four `marketing_*` columns
-- on `public.users`.

ALTER TABLE public.users
    ADD COLUMN marketing_opt_in boolean NOT NULL DEFAULT true,
    ADD COLUMN marketing_opt_in_at timestamp with time zone NOT NULL DEFAULT now(),
    ADD COLUMN marketing_consent_version text NOT NULL DEFAULT 'v1',
    ADD COLUMN marketing_unsubscribed_at timestamp with time zone,
    ADD CONSTRAINT users_marketing_consent_version_check
        CHECK (btrim(marketing_consent_version) <> '');

CREATE TABLE public.audience_sync_outbox (
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id text NOT NULL,
    email text NOT NULL,
    action text NOT NULL,
    confirmed_at timestamp with time zone,
    consent_version text,
    tags text[] NOT NULL DEFAULT '{}'::text[],
    status text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamp with time zone NOT NULL DEFAULT now(),
    claimed_until timestamp with time zone,
    last_error text,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    completed_at timestamp with time zone,
    CONSTRAINT audience_sync_outbox_pkey PRIMARY KEY (id),
    CONSTRAINT audience_sync_outbox_user_id_check CHECK (btrim(user_id) <> ''),
    CONSTRAINT audience_sync_outbox_email_check CHECK (btrim(email) <> ''),
    CONSTRAINT audience_sync_outbox_action_check CHECK (action IN ('upsert', 'remove')),
    CONSTRAINT audience_sync_outbox_status_check CHECK (status IN ('pending', 'processing', 'done', 'failed')),
    CONSTRAINT audience_sync_outbox_attempts_check CHECK (attempts >= 0)
);

CREATE INDEX idx_audience_sync_outbox_due
    ON public.audience_sync_outbox (next_attempt_at, created_at)
    WHERE status IN ('pending', 'processing');

CREATE INDEX idx_audience_sync_outbox_user_id
    ON public.audience_sync_outbox (user_id, created_at DESC);

CREATE TABLE public.audience_sync_state (
    id text NOT NULL,
    last_unsubscribe_sync_at timestamp with time zone,
    last_reconcile_at timestamp with time zone,
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT audience_sync_state_pkey PRIMARY KEY (id),
    CONSTRAINT audience_sync_state_id_check CHECK (btrim(id) <> '')
);

CREATE OR REPLACE FUNCTION public.codewire_enqueue_audience_sync()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    was_eligible boolean := false;
    is_eligible boolean := false;
    old_email text;
    new_email text;
BEGIN
    IF COALESCE(current_setting('codewire.skip_audience_sync_outbox', true), '') = 'on' THEN
        RETURN NEW;
    END IF;

    new_email := lower(btrim(COALESCE(NEW.email, '')));
    is_eligible := NEW.id <> 'deleted-user'
        AND COALESCE(NEW.email_verified, false)
        AND NEW.enabled
        AND NEW.suspended_at IS NULL
        AND NEW.marketing_opt_in
        AND new_email <> '';

    IF TG_OP = 'INSERT' THEN
        IF is_eligible THEN
            INSERT INTO public.audience_sync_outbox
                (user_id, email, action, confirmed_at, consent_version)
            VALUES (
                NEW.id,
                new_email,
                'upsert',
                COALESCE(NEW.marketing_opt_in_at, now()),
                NEW.marketing_consent_version
            );
        END IF;
        RETURN NEW;
    END IF;

    old_email := lower(btrim(COALESCE(OLD.email, '')));
    was_eligible := OLD.id <> 'deleted-user'
        AND COALESCE(OLD.email_verified, false)
        AND OLD.enabled
        AND OLD.suspended_at IS NULL
        AND OLD.marketing_opt_in
        AND old_email <> '';

    IF old_email IS DISTINCT FROM new_email THEN
        IF was_eligible AND old_email <> '' THEN
            INSERT INTO public.audience_sync_outbox (user_id, email, action)
            VALUES (OLD.id, old_email, 'remove');
        END IF;
        IF is_eligible THEN
            INSERT INTO public.audience_sync_outbox
                (user_id, email, action, confirmed_at, consent_version)
            VALUES (
                NEW.id,
                new_email,
                'upsert',
                COALESCE(NEW.marketing_opt_in_at, now()),
                NEW.marketing_consent_version
            );
        END IF;
        RETURN NEW;
    END IF;

    IF NOT was_eligible AND is_eligible THEN
        INSERT INTO public.audience_sync_outbox
            (user_id, email, action, confirmed_at, consent_version)
        VALUES (
            NEW.id,
            new_email,
            'upsert',
            COALESCE(NEW.marketing_opt_in_at, now()),
            NEW.marketing_consent_version
        );
    ELSIF was_eligible AND NOT is_eligible THEN
        INSERT INTO public.audience_sync_outbox (user_id, email, action)
        VALUES (OLD.id, old_email, 'remove');
    ELSIF was_eligible AND is_eligible
          AND (NEW.marketing_consent_version IS DISTINCT FROM OLD.marketing_consent_version) THEN
        INSERT INTO public.audience_sync_outbox
            (user_id, email, action, confirmed_at, consent_version)
        VALUES (
            NEW.id,
            new_email,
            'upsert',
            COALESCE(NEW.marketing_opt_in_at, now()),
            NEW.marketing_consent_version
        );
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_users_audience_sync_outbox
    AFTER INSERT
       OR UPDATE OF email, email_verified, enabled, suspended_at, marketing_opt_in, marketing_consent_version
    ON public.users
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_enqueue_audience_sync();
