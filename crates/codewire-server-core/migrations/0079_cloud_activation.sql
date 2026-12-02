-- Open sign-up with capacity-gated cloud activation (docs/journeys/onboarding.md,
-- docs/dev/AUTH-POLICY.md "Open sign-up with capacity-gated cloud activation"):
--
-- users.cloud_activated_at: NULL while a capacity-gated account is waiting for
-- cloud activation; backfilled for every existing enabled user so existing
-- accounts never see waiting screens.
--
-- organizations.cloud_activated_at: authoritative backend gate for cloud
-- compute admission (CreateEnvironment / StartEnvironment); NULL while waiting
-- for capacity activation, backfilled for every existing organization.
--
-- organizations.pending_plan: optional reserved plan ('payg', 'pro', 'max')
-- saved during waiting onboarding ($0 charged until admin activation).
--
-- organizations_cloud_activation_changes: notifies `credit_changes` when
-- cloud_activated_at or pending_plan changes so open waiting dashboards refresh
-- live over the existing SSE stream.
--
-- Compatible: all three columns are nullable with no table rewrite, and older
-- binaries ignore them. Rollback drops the trigger, function, partial indexes,
-- check constraint, and three added columns.

ALTER TABLE ONLY public.users
    ADD COLUMN cloud_activated_at timestamp with time zone;

UPDATE public.users
SET cloud_activated_at = COALESCE(created_at AT TIME ZONE 'UTC', now())
WHERE enabled AND cloud_activated_at IS NULL;

ALTER TABLE ONLY public.users
    ALTER COLUMN cloud_activated_at SET DEFAULT now();

ALTER TABLE ONLY public.organizations
    ADD COLUMN cloud_activated_at timestamp with time zone,
    ADD COLUMN pending_plan text,
    ADD CONSTRAINT organizations_pending_plan_check
        CHECK (pending_plan IS NULL OR pending_plan IN ('payg', 'pro', 'max'));

UPDATE public.organizations
SET cloud_activated_at = COALESCE(created_at AT TIME ZONE 'UTC', now())
WHERE cloud_activated_at IS NULL;

ALTER TABLE ONLY public.organizations
    ALTER COLUMN cloud_activated_at SET DEFAULT now();

CREATE INDEX users_waiting_activation_idx
    ON public.users USING btree (created_at DESC)
    WHERE (enabled AND cloud_activated_at IS NULL);

CREATE INDEX organizations_waiting_activation_idx
    ON public.organizations USING btree (created_at DESC)
    WHERE (cloud_activated_at IS NULL);

CREATE FUNCTION public.codewire_notify_org_activation_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    PERFORM pg_catalog.pg_notify('credit_changes', NEW.id);
    RETURN NULL;
END;
$$;

CREATE TRIGGER organizations_cloud_activation_changes
    AFTER UPDATE OF cloud_activated_at, pending_plan
    ON public.organizations
    FOR EACH ROW
    WHEN (
        OLD.cloud_activated_at IS DISTINCT FROM NEW.cloud_activated_at
        OR OLD.pending_plan IS DISTINCT FROM NEW.pending_plan
    )
    EXECUTE FUNCTION public.codewire_notify_org_activation_change();

REVOKE ALL ON FUNCTION public.codewire_notify_org_activation_change() FROM PUBLIC;
