-- Early-boot and projection-lock admission for host-placed environments
-- (#3609, slice 3b).
--
-- 1. `public.codewire_platform_lock_owner('host_environment:admit', ...)`:
--    Local VMs placed on an enrolled host boot with
--    `seed.environment_projection_sha256` set so the OCI image command requests
--    its startup projection (`BootstrapPhase::Image`) during `StartVm`, before
--    `environments.state` transitions from `'creating'` or `'starting'` to
--    `'running'`. Admitting `'creating'`, `'starting'`, and `'running'` while
--    `desired_state = 'started'` and `deletion_requested_at IS NULL` lets the
--    host credential bridge serve early boot while still cutting off on stop,
--    source-restart fencing (`'stopping'`), error, host revocation, or delete.
-- 2. `public.codewire_platform_lock_projection_authority(...)`:
--    Host-placed Sandboxes (`runtime_backend = 'host'`) have no
--    `sandbox_environment_backend` row and capture projections during
--    `'creating'`/`'starting'`/`'running'`. Hosted Kubernetes Sandboxes retain
--    their strict `state = 'running'` and `sandbox_environment_backend` locks.
--
-- Compatible: preserves exact SQL function signatures and existing EXECUTE
-- grants; older and newer binaries both pass the same argument shapes.
-- Rollback is forward-only (docs/dev/DATABASE-MIGRATIONS.md); restoring
-- `codewire_platform_lock_owner` to its 0110 definition and
-- `codewire_platform_lock_projection_authority` to its 0074 definition reverts
-- the schema fingerprint to 0118.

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
              AND e.state IN ('creating', 'starting', 'running')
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

CREATE OR REPLACE FUNCTION public.codewire_platform_lock_projection_authority(
    environment_id text,
    creator_id text,
    organization_id text,
    project_id text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    selected record;
    parts text[];
    v_runtime_backend text;
    v_host_id text;
BEGIN
    -- Lock order is shared by capture and final release: user, organization,
    -- membership, environment, selected project, selected project environment,
    -- then per-tenant scope locks.
    -- SHARE (not KEY SHARE) fences non-key revocation/state changes.
    PERFORM u.id FROM public.users AS u WHERE u.id = $2 FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM o.id FROM public.organizations AS o
        WHERE o.id = $3 AND o.deletion_state = 'active' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM m.id FROM public.org_members AS m
        WHERE m.org_id = $3 AND m.user_id = $2 AND m.role <> '' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT e.runtime_backend, e.host_id
        INTO v_runtime_backend, v_host_id
        FROM public.environments AS e
        WHERE e.id = $1 AND e.created_by = $2 AND e.org_id = $3
          AND e.type = 'sandbox'
          AND (
              e.state = 'running'
              OR (e.runtime_backend = 'host' AND e.state IN ('creating', 'starting'))
          )
          AND e.desired_state = 'started'
          AND e.deletion_requested_at IS NULL AND e.environment_operation_generation > 0
        FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT * INTO selected FROM public.codewire_platform_projection_metadata($1);
    IF NOT FOUND OR NOT selected.selection_valid THEN RETURN false; END IF;
    IF v_runtime_backend = 'host' THEN
        IF v_host_id IS NULL THEN RETURN false; END IF;
    ELSE
        PERFORM s.environment_id FROM public.sandbox_environment_backend AS s
            WHERE s.environment_id = $1 FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    PERFORM b.environment_id FROM public.platform_environment_access_bindings AS b
        WHERE b.environment_id = $1 FOR SHARE;
    PERFORM p.id FROM public.platform_access_profiles AS p
        JOIN public.platform_environment_access_bindings AS b ON b.profile_id = p.id
        WHERE b.environment_id = $1 FOR SHARE OF p;
    IF $4 IS NULL THEN
        IF selected.project_reference IS NOT NULL THEN RETURN false; END IF;
    ELSIF strpos($4, '/') > 0 THEN
        parts := string_to_array($4, '/');
        IF array_length(parts, 1) IS DISTINCT FROM 2 OR parts[1] = '' OR parts[2] = '' THEN
            RETURN false;
        END IF;
        IF selected.project_reference IS DISTINCT FROM
            ('platform:id:' || parts[1] || '/platform:id:' || parts[2])
        THEN
            RETURN false;
        END IF;
        PERFORM p.id FROM public.secret_projects AS p
            WHERE p.id = parts[1] AND p.org_id = $3 FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
        PERFORM pe.id FROM public.secret_project_environments AS pe
            WHERE pe.id = parts[2] AND pe.secret_project_id = parts[1] AND pe.org_id = $3
            FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
    ELSE
        IF selected.project_reference IS DISTINCT FROM 'platform:id:' || $4 THEN RETURN false; END IF;
        PERFORM p.id FROM public.secret_projects AS p WHERE p.id = $4 AND p.org_id = $3 FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    RETURN true;
END;
$_$;
