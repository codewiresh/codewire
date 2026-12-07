-- Text-first Sendblue iMessage phone pairing and verified phone ownership
-- binding for Assistant channels (#6875).
--
-- Security invariants:
-- - Pairing codes are stored only as SHA-256 hex hashes (`code_hash`),
--   single-use, expire after 15 minutes, and bind strictly to
--   `(user_id, organization_id, phone_number)`.
-- - Sendblue's signed `receive` webhook (`POST /api/webhooks/channels/sendblue`)
--   verifies `from_number` + pairing code inside a single transaction before
--   recording ownership in `verified_messaging_phones`.
-- - `public.codewire_platform_lock_owner` (already granted EXECUTE to the
--   restricted `codewire_credential_broker` role) is extended in place with
--   `'user:sendblue_verified'` and `'user:sendblue_pending'` checks so
--   `codewire-credential-service` enforces server-side phone ownership and
--   pending pairing state without widening database role grants.
-- - Inbound Sendblue routing requires both an active personal `sendblue`
--   credential whose `account_hint` matches `from_number` AND a matching row
--   in `verified_messaging_phones`.

CREATE TABLE sendblue_phone_pairings (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    phone_number TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'verified', 'completed', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sendblue_phone_pairings_pending_lookup
    ON sendblue_phone_pairings (phone_number, code_hash)
    WHERE status = 'pending';

CREATE INDEX idx_sendblue_phone_pairings_owner
    ON sendblue_phone_pairings (user_id, organization_id, created_at DESC);

CREATE TABLE verified_messaging_phones (
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    phone_number TEXT NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, user_id, phone_number)
);

CREATE INDEX idx_verified_messaging_phones_lookup
    ON verified_messaging_phones (phone_number, organization_id);

CREATE OR REPLACE FUNCTION public.codewire_platform_lock_owner(owner_kind text, owner_id text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    sep_pos integer;
    v_user_id text;
    v_phone text;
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
              ON m.organization_id = vp.organization_id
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
              ON m.organization_id = p.organization_id
             AND m.user_id = p.user_id
            WHERE p.user_id = v_user_id
              AND p.phone_number = v_phone
              AND p.status = 'pending'
              AND p.expires_at > NOW()
              AND o.deletion_state = 'active'
              AND o.assistant_channels_enabled = TRUE
        );
    END IF;
    RETURN false;
END;
$_$;
