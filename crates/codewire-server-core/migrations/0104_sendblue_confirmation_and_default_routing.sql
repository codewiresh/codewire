-- Immediate Sendblue pairing confirmation tracking and default-Sandbox
-- selection for multi-box Sendblue inbound routing (#6875).
--
-- Security invariants:
-- - `sendblue_phone_pairings.confirmation_sent_at` ensures at-most-once
--   confirmation text delivery across multiple `codewire-credential-service`
--   replicas via `public.codewire_platform_lock_owner('sendblue:claim_confirmation', ...)`.
-- - `environment_inbound_channels.messaging_default` marks the user's chosen
--   default Sandbox for plain inbound texts; other enabled Sandboxes are
--   addressed explicitly with `@<sandbox-name>`.

ALTER TABLE sendblue_phone_pairings
    ADD COLUMN confirmation_sent_at TIMESTAMPTZ;

ALTER TABLE environment_inbound_channels
    ADD COLUMN messaging_default BOOLEAN NOT NULL DEFAULT FALSE;

CREATE OR REPLACE FUNCTION public.codewire_platform_lock_owner(owner_kind text, owner_id text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    sep_pos integer;
    v_user_id text;
    v_phone text;
    v_pairing_id text;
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
    END IF;
    RETURN false;
END;
$_$;
