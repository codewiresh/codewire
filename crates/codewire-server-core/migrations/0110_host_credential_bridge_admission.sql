-- Host-placed environment admission for `codewire-credential-service` (#3609,
-- slice 3b).
--
-- `codewire-credential-service` runs as the restricted
-- `codewire_credential_broker` role, which holds EXECUTE on
-- `public.codewire_platform_lock_owner(text, text)` and SELECT on the
-- environment, user, organization, membership and profile tables, without
-- table-level SELECT on `public.hosts` or `environments.runtime_backend` /
-- `environments.host_id`.
--
-- Extending `codewire_platform_lock_owner` in place (preserving its exact SQL
-- signature so existing EXECUTE grants stay intact) lets the credential
-- service verify a host-placed environment's backend, live host binding,
-- non-revoked providing host state, host owner membership, capability version
-- (>= 4), operation generation, and repository selection without widening
-- database role grants:
-- - `'host_environment:admit'` (`<environment_id>|<host_id>|<generation>`):
--   returns true iff the environment is a running, started, non-deleting host
--   sandbox at that exact generation on that non-revoked, providing,
--   capability >= 4 host whose owner is still an organization member.
-- - `'host_environment:managed_github'` (`<environment_id>`):
--   returns true iff the host-placed environment's `project_spec` selects at
--   least one repository, so a profile-free environment with `--repo`
--   authorizes the creator's active GitHub connection just as a hosted
--   Sandbox does.
--
-- Compatible: older binaries never call the new `owner_kind` branches.
-- Rollback is forward-only (docs/dev/DATABASE-MIGRATIONS.md); restoring
-- `codewire_platform_lock_owner` to its 0104 definition reverts this change.

CREATE OR REPLACE FUNCTION public.codewire_platform_lock_owner(owner_kind text, owner_id text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    sep_pos integer;
    sep_pos2 integer;
    v_user_id text;
    v_phone text;
    v_pairing_id text;
    v_env_id text;
    v_rest text;
    v_host_id text;
    v_gen_text text;
    v_generation bigint;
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
    ELSIF $1 = 'user:sendblue_verified' THEN
        sep_pos := pg_catalog.strpos($2, '|');
        IF sep_pos <= 1 THEN
            RETURN false;
        END IF;
        v_user_id := pg_catalog.substr($2, 1, sep_pos - 1);
        v_phone := pg_catalog.substr($2, sep_pos + 1);
        IF v_phone = '' OR pg_catalog.strpos(v_phone, '|') > 0 THEN
            RETURN false;
        END IF;
        RETURN EXISTS (
            SELECT 1
            FROM public.verified_messaging_phones AS vp
            JOIN public.organizations AS o
              ON o.id = vp.organization_id
            JOIN public.org_members AS m
              ON m.org_id = vp.organization_id
             AND m.user_id = vp.user_id
            WHERE vp.user_id = v_user_id
              AND vp.phone_number = v_phone
              AND o.deletion_state = 'active'
              AND o.assistant_channels_enabled = TRUE
        );
    ELSIF $1 = 'user:sendblue_pending' THEN
        sep_pos := pg_catalog.strpos($2, '|');
        IF sep_pos <= 1 THEN
            RETURN false;
        END IF;
        v_user_id := pg_catalog.substr($2, 1, sep_pos - 1);
        v_phone := pg_catalog.substr($2, sep_pos + 1);
        IF v_phone = '' OR pg_catalog.strpos(v_phone, '|') > 0 THEN
            RETURN false;
        END IF;
        RETURN EXISTS (
            SELECT 1
            FROM public.sendblue_phone_pairings AS p
            JOIN public.organizations AS o
              ON o.id = p.organization_id
            JOIN public.org_members AS m
              ON m.org_id = p.organization_id
             AND m.user_id = p.user_id
            WHERE p.user_id = v_user_id
              AND p.phone_number = v_phone
              AND p.status = 'pending'
              AND p.expires_at > NOW()
              AND o.deletion_state = 'active'
              AND o.assistant_channels_enabled = TRUE
        );
    ELSIF $1 = 'sendblue:claim_confirmation' THEN
        sep_pos := pg_catalog.strpos($2, '|');
        IF sep_pos <= 1 THEN
            RETURN false;
        END IF;
        v_pairing_id := pg_catalog.substr($2, 1, sep_pos - 1);
        v_phone := pg_catalog.substr($2, sep_pos + 1);
        IF v_phone = '' OR pg_catalog.strpos(v_phone, '|') > 0 THEN
            RETURN false;
        END IF;
        UPDATE public.sendblue_phone_pairings AS p
        SET confirmation_sent_at = NOW()
        FROM public.organizations AS o, public.org_members AS m
        WHERE p.id = v_pairing_id
          AND p.phone_number = v_phone
          AND p.status = 'verified'
          AND p.confirmation_sent_at IS NULL
          AND p.expires_at > NOW()
          AND o.id = p.organization_id
          AND o.deletion_state = 'active'
          AND o.assistant_channels_enabled = TRUE
          AND m.org_id = p.organization_id
          AND m.user_id = p.user_id;
        RETURN FOUND;
    ELSIF $1 = 'host_environment:admit' THEN
        sep_pos := pg_catalog.strpos($2, '|');
        IF sep_pos <= 1 THEN
            RETURN false;
        END IF;
        v_env_id := pg_catalog.substr($2, 1, sep_pos - 1);
        v_rest := pg_catalog.substr($2, sep_pos + 1);
        sep_pos2 := pg_catalog.strpos(v_rest, '|');
        IF sep_pos2 <= 1 THEN
            RETURN false;
        END IF;
        v_host_id := pg_catalog.substr(v_rest, 1, sep_pos2 - 1);
        v_gen_text := pg_catalog.substr(v_rest, sep_pos2 + 1);
        IF v_gen_text = '' OR pg_catalog.strpos(v_gen_text, '|') > 0
           OR pg_catalog.octet_length(v_gen_text) > 18
           OR v_gen_text !~ '^[1-9][0-9]*$' THEN
            RETURN false;
        END IF;
        v_generation := v_gen_text::bigint;
        RETURN EXISTS (
            SELECT 1
            FROM public.environments AS e
            JOIN public.hosts AS h
              ON h.id = e.host_id
             AND h.org_id = e.org_id
            JOIN public.org_members AS hm
              ON hm.org_id = h.org_id
             AND hm.user_id = h.owner_user_id
            WHERE e.id = v_env_id
              AND e.runtime_backend = 'host'
              AND e.host_id = v_host_id
              AND e.environment_operation_generation = v_generation
              AND e.type = 'sandbox'
              AND e.state = 'running'
              AND e.desired_state = 'started'
              AND e.deletion_requested_at IS NULL
              AND h.revoked_at IS NULL
              AND h.provide = TRUE
              AND h.capability_version >= 4
        );
    ELSIF $1 = 'host_environment:managed_github' THEN
        RETURN EXISTS (
            SELECT 1
            FROM public.environments AS e
            WHERE e.id = $2
              AND e.runtime_backend = 'host'
              AND jsonb_typeof(e.project_spec->'repositories') = 'array'
              AND jsonb_array_length(e.project_spec->'repositories') > 0
        );
    END IF;
    RETURN false;
END;
$_$;
