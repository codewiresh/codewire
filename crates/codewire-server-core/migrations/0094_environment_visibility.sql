-- Sandbox visibility (`private` vs `organization`, docs/journeys/sandbox-settings.md
-- `sandbox-visibility`): every Sandbox defaults to `private` (including existing
-- rows backfilled by the column default). Switching a Sandbox from
-- `organization` to `private` logs an `environment_visibility` row in
-- `credential_revocations` so active non-creator streams end immediately on
-- every service instance's revocation fence.
--
-- Compatible: additive column with default `'private'`, wider revocation kind
-- check, and new trigger/functions; older binaries ignore the new column and
-- unknown revocation kind.
-- Rollback: drop the visibility triggers and both functions, delete
-- `environment_visibility` revocation rows, restore 0058's kind check and
-- 0054's kind-columns check, and drop the `visibility` column from
-- `environments`.

ALTER TABLE public.environments
    ADD COLUMN visibility text NOT NULL DEFAULT 'private',
    ADD CONSTRAINT environments_visibility_check
        CHECK (visibility IN ('private', 'organization'));

ALTER TABLE public.credential_revocations
    DROP CONSTRAINT credential_revocations_kind_check,
    ADD CONSTRAINT credential_revocations_kind_check
        CHECK (kind IN (
            'user', 'session', 'oauth_token', 'oauth_grant', 'api_key',
            'membership', 'organization', 'user_token', 'environment_visibility'
        ));

ALTER TABLE public.credential_revocations
    DROP CONSTRAINT credential_revocations_kind_columns_check,
    ADD CONSTRAINT credential_revocations_kind_columns_check CHECK (
        CASE kind
            WHEN 'membership' THEN
                org_id IS NOT NULL AND credential_id = org_id AND user_id <> ''
            WHEN 'organization' THEN
                org_id IS NOT NULL AND credential_id = org_id AND user_id = ''
            WHEN 'environment_visibility' THEN
                org_id IS NOT NULL AND credential_id <> '' AND user_id <> ''
            ELSE org_id IS NULL
        END
    );

CREATE FUNCTION public.codewire_record_environment_visibility_revocation(
    revoked_environment_id text, revoked_org_id text, creator_user_id text
) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    DELETE FROM public.credential_revocations
     WHERE revoked_at < pg_catalog.now() - interval '1 hour';
    INSERT INTO public.credential_revocations (kind, credential_id, user_id, org_id)
    VALUES ('environment_visibility', revoked_environment_id, creator_user_id, revoked_org_id);
    PERFORM pg_catalog.pg_notify('credential_revocations', '');
END;
$$;

CREATE FUNCTION public.codewire_revoke_environment_visibility_streams() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    PERFORM public.codewire_record_environment_visibility_revocation(
        NEW.id, NEW.org_id, NEW.created_by
    );
    RETURN NULL;
END;
$$;

CREATE TRIGGER environments_revoke_streams_on_private
    AFTER UPDATE OF visibility ON public.environments
    FOR EACH ROW
    WHEN (NEW.visibility = 'private' AND OLD.visibility IS DISTINCT FROM 'private')
    EXECUTE FUNCTION public.codewire_revoke_environment_visibility_streams();

CREATE TRIGGER environments_live_changes_visibility
    AFTER UPDATE OF visibility ON public.environments
    FOR EACH ROW
    WHEN (OLD.visibility IS DISTINCT FROM NEW.visibility)
    EXECUTE FUNCTION public.codewire_notify_environment_change();

REVOKE ALL ON FUNCTION public.codewire_record_environment_visibility_revocation(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.codewire_revoke_environment_visibility_streams() FROM PUBLIC;
