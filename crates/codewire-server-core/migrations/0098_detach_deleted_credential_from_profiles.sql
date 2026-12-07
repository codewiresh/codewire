-- Detach a deleted credential from any profiles whose current revision still
-- selects it, atomically inside the delete transaction (#7263).
--
-- `codewire-credential-service` runs as the restricted `codewire_credential_broker`
-- role, which holds DELETE on `platform_credentials`, SELECT only on
-- `platform_access_profiles*`, and EXECUTE on `codewire_platform_lock_owner`.
-- Using a SECURITY DEFINER BEFORE DELETE trigger and extending
-- `codewire_platform_lock_owner` in place (preserving its exact SQL signature
-- so existing EXECUTE grants stay intact) preserves that least-privilege
-- boundary with no new role grants required:
-- - `codewire_platform_lock_owner('user:delete_profiles' | 'organization:delete_profiles', id)`
--   locks the owner `FOR SHARE`, takes an owner-scoped `pg_advisory_xact_lock`
--   (shared with `'user:create_profile' | 'organization:create_profile'` so no
--   new profile can be inserted for that owner mid-delete), and locks all
--   same-owner `platform_access_profiles` rows in `id` order `FOR UPDATE`
--   before credential deletion locks `platform_credentials`, matching the
--   global `owner -> advisory(owner) -> profile(id) -> credential` lock order
--   across profile writes and grant evaluation (preventing 40P01 deadlocks).
-- - Owner cascade deletion (`DELETE FROM users` / `organizations`) skips
--   detaching because the owner's profiles and bindings are cascading away.
-- - Any credential still selected by a Sandbox binding
--   (`platform_environment_access_bindings`, current or historical revision) is
--   refused so runtime admission and #5043/#7251 host-bound interception stay
--   intact for live Sandboxes.
-- - Otherwise, every same-owner profile whose `current_revision` selects the
--   credential is locked in `id` order and advanced to `current_revision + 1`
--   without that entry; historical unbound revisions stay immutable. The outer
--   `FOR UPDATE OF p` query omits `e.revision = p.current_revision` so
--   PostgreSQL Read Committed EPQ re-evaluation after a concurrent profile
--   revision bump still returns `p`, and the inner statement checks
--   `profile_row.current_revision` under a fresh snapshot.
--
-- Compatible: older binaries call `codewire_platform_lock_owner('user'|'organization', ...)`
-- and check for profile references before issuing DELETE, so this migration is
-- transparent to them. Rollback is forward-only (docs/dev/DATABASE-MIGRATIONS.md);
-- the migration test proves the trigger and detach function can be dropped and
-- `codewire_platform_lock_owner` restored to its 0001 definition.

CREATE OR REPLACE FUNCTION public.codewire_platform_lock_owner(owner_kind text, owner_id text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    IF $1 = 'user' THEN
        PERFORM u.id FROM public.users AS u WHERE u.id = $2 FOR SHARE;
        RETURN FOUND;
    ELSIF $1 = 'organization' THEN
        -- KEY SHARE would not fence a non-key deletion-state update.
        PERFORM o.id FROM public.organizations AS o
        WHERE o.id = $2 AND o.deletion_state = 'active' FOR SHARE;
        RETURN FOUND;
    ELSIF $1 = 'user:create_profile' THEN
        PERFORM u.id FROM public.users AS u WHERE u.id = $2 FOR SHARE;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended('codewire.platform_access_profiles:user:' || $2, 0)
        );
        RETURN true;
    ELSIF $1 = 'organization:create_profile' THEN
        PERFORM o.id FROM public.organizations AS o
        WHERE o.id = $2 AND o.deletion_state = 'active' FOR SHARE;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended('codewire.platform_access_profiles:organization:' || $2, 0)
        );
        RETURN true;
    ELSIF $1 = 'user:delete_profiles' THEN
        PERFORM u.id FROM public.users AS u WHERE u.id = $2 FOR SHARE;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended('codewire.platform_access_profiles:user:' || $2, 0)
        );
        PERFORM p.id FROM public.platform_access_profiles AS p
        WHERE p.user_id = $2 AND p.organization_id IS NULL
        ORDER BY p.id
        FOR UPDATE OF p;
        RETURN true;
    ELSIF $1 = 'organization:delete_profiles' THEN
        PERFORM o.id FROM public.organizations AS o
        WHERE o.id = $2 AND o.deletion_state = 'active' FOR SHARE;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended('codewire.platform_access_profiles:organization:' || $2, 0)
        );
        PERFORM p.id FROM public.platform_access_profiles AS p
        WHERE p.organization_id = $2 AND p.user_id IS NULL
        ORDER BY p.id
        FOR UPDATE OF p;
        RETURN true;
    END IF;
    RETURN false;
END;
$_$;

CREATE FUNCTION public.codewire_detach_deleted_credential_from_profiles() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    profile_row record;
    next_revision bigint;
BEGIN
    IF (OLD.user_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM public.users AS u WHERE u.id = OLD.user_id
        ))
       OR (OLD.organization_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM public.organizations AS o WHERE o.id = OLD.organization_id
        ))
    THEN
        RETURN OLD;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.platform_access_profile_entries AS e
        JOIN public.platform_environment_access_bindings AS b
          ON b.profile_id = e.profile_id AND b.profile_revision = e.revision
        WHERE e.credential_id = OLD.id
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23503',
            MESSAGE = 'credential is still referenced by a bound environment';
    END IF;

    -- Omit `e.revision = p.current_revision` from this FOR UPDATE predicate:
    -- under Read Committed, EPQ re-evaluates the predicate against the updated
    -- `p` tuple using this statement's older snapshot for `e`, which would miss
    -- a newly committed revision bumped by a concurrent delete on the same
    -- profile. The fresh-snapshot check inside the loop verifies whether
    -- `profile_row.current_revision` still selects OLD.id.
    FOR profile_row IN
        SELECT p.id, p.current_revision
        FROM public.platform_access_profiles AS p
        WHERE (
            (OLD.user_id IS NOT NULL AND p.user_id = OLD.user_id AND p.organization_id IS NULL)
            OR (OLD.organization_id IS NOT NULL AND p.organization_id = OLD.organization_id AND p.user_id IS NULL)
        )
          AND EXISTS (
            SELECT 1
            FROM public.platform_access_profile_entries AS e
            WHERE e.profile_id = p.id
              AND e.credential_id = OLD.id
          )
        ORDER BY p.id
        FOR UPDATE OF p
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM public.platform_access_profile_entries AS e
            WHERE e.profile_id = profile_row.id
              AND e.revision = profile_row.current_revision
              AND e.credential_id = OLD.id
        ) THEN
            CONTINUE;
        END IF;

        next_revision := profile_row.current_revision + 1;

        INSERT INTO public.platform_access_profile_revisions (profile_id, revision)
        VALUES (profile_row.id, next_revision);

        INSERT INTO public.platform_access_profile_entries
            (profile_id, revision, capability_slot, credential_id)
        SELECT e.profile_id, next_revision, e.capability_slot, e.credential_id
        FROM public.platform_access_profile_entries AS e
        WHERE e.profile_id = profile_row.id
          AND e.revision = profile_row.current_revision
          AND e.credential_id <> OLD.id;

        UPDATE public.platform_access_profiles
        SET current_revision = next_revision,
            updated_at = pg_catalog.now()
        WHERE id = profile_row.id
          AND current_revision = profile_row.current_revision;
    END LOOP;

    RETURN OLD;
END;
$_$;

REVOKE ALL ON FUNCTION public.codewire_detach_deleted_credential_from_profiles() FROM PUBLIC;

CREATE TRIGGER codewire_detach_deleted_credential_from_profiles
    BEFORE DELETE ON public.platform_credentials
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_detach_deleted_credential_from_profiles();
