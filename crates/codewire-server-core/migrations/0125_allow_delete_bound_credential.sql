-- Allow deleting a credential even when one or more Sandboxes are bound to a
-- profile revision selecting it (#7819).
--
-- Replaces `codewire_detach_deleted_credential_from_profiles()` (introduced in
-- 0098) in place while keeping its exact SECURITY DEFINER signature and trigger
-- on `platform_credentials`:
-- - Owner cascade deletion (`DELETE FROM users` / `organizations`) still skips
--   detaching because the owner's profiles and bindings cascade away.
-- - Every same-owner profile whose `current_revision` selects the deleted
--   credential is still locked in `id` order and advanced to
--   `current_revision + 1` without that entry.
-- - Bound environments (`platform_environment_access_bindings`) no longer block
--   deletion; historical revisions stay immutable and runtime grant evaluation
--   omits deleted credentials cleanly without failing other credentials on the
--   same Sandbox.
--
-- Compatible: older binaries that still check for bound references before
-- issuing DELETE see the same behavior, and binaries after #7819 can delete
-- bound credentials immediately. Rollback is forward-only
-- (docs/dev/DATABASE-MIGRATIONS.md): restoring the 0098 function body re-enables
-- the 23503 refusal.

CREATE OR REPLACE FUNCTION public.codewire_detach_deleted_credential_from_profiles() RETURNS trigger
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
