-- Preserve a `standard` Sandbox's interception CA across hibernate and restore
-- (#7009; docs/dev/SECRETS-AND-CREDENTIALS.md, "Hosted interception CA";
-- docs/dev/SANDBOX-SLEEP.md, "Restoring a hibernated Sandbox").
--
-- A hibernated VM's frozen memory retains long-running processes (such as
-- Node.js / Claude Code) that read `NODE_EXTRA_CA_CERTS` once at process
-- startup. Deleting the Pod's CA row when its hibernating binding releases
-- forced the restoring Pod to mint a brand-new CA, causing already-running
-- processes to fail TLS verification with UNABLE_TO_VERIFY_LEAF_SIGNATURE.
--
-- This migration adds two nullable columns to `platform_interception_cas`
-- (keeping `codewire_credential_broker`'s existing table-level SELECT, INSERT
-- grants intact with no new role grants required):
-- - `key_pod_uid`: the originating Pod UID whose OpenBao DEK context and AEAD
--   associated data sealed `wrapped_dek`/`ciphertext` (NULL means `pod_uid`).
--   Only the binding attach trigger may set it during a same-environment
--   hibernate handoff; `codewire_interception_ca_insert` refuses inserts that
--   supply it, preserving the copy-to-another-Pod decryption barrier.
-- - `hibernated_at`: set when a `standard` Sandbox's binding releases for a
--   hibernate stop. While set, `open_interception_ca` refuses to open the key
--   and `forget_interception_ca` leaves the row intact; a unique partial index
--   allows at most one parked CA per environment. On restore, the restoring
--   Pod's binding insert atomically hands the parked row to the new Pod UID
--   (clearing `hibernated_at` and preserving `key_pod_uid`). Plain stops,
--   failed hibernates, expired fallbacks, resizes, and environment deletions
--   discard the parked row so only a same-environment restore reuses it.
--
-- Compatible: the new columns are nullable and existing rows need no rewrite.
-- Rollback is forward only (docs/dev/DATABASE-MIGRATIONS.md); the migration
-- test proves the new columns, index, trigger and functions can be dropped
-- and 0032's exact trigger bodies restored.

ALTER TABLE ONLY public.platform_interception_cas
    ADD COLUMN key_pod_uid text,
    ADD COLUMN hibernated_at timestamp with time zone,
    ADD CONSTRAINT platform_interception_cas_key_pod_uid_check
        CHECK (((key_pod_uid IS NULL) OR (key_pod_uid ~ '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$'::text))),
    ADD CONSTRAINT platform_interception_cas_hibernated_attached_check
        CHECK (((hibernated_at IS NULL) OR (environment_id IS NOT NULL)));

CREATE UNIQUE INDEX platform_interception_cas_hibernated_env_uidx
    ON public.platform_interception_cas (environment_id)
    WHERE (hibernated_at IS NOT NULL);

-- Insert: refuse forged environment/hibernation/key-scope columns; derive
-- environment only from a live binding for NEW.pod_uid.
CREATE OR REPLACE FUNCTION public.codewire_interception_ca_insert() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    IF NEW.environment_id IS NOT NULL
       OR NEW.attached_at IS NOT NULL
       OR NEW.key_pod_uid IS NOT NULL
       OR NEW.hibernated_at IS NOT NULL
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'an interception CA''s environment comes only from its Pod''s binding';
    END IF;
    PERFORM public.codewire_interception_ca_lock(NEW.pod_uid);
    IF EXISTS (
        SELECT 1 FROM public.sandbox_workspace_bindings AS w
        WHERE w.pod_uid = NEW.pod_uid AND w.released_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'the Pod''s binding was released';
    END IF;
    SELECT w.environment_id, pg_catalog.now() INTO NEW.environment_id, NEW.attached_at
    FROM public.sandbox_workspace_bindings AS w
    WHERE w.pod_uid = NEW.pod_uid AND w.released_at IS NULL;
    RETURN NEW;
END;
$_$;

-- Immutability: cryptographic material and environment binding never change.
-- Only three controlled transitions are allowed:
--   1. Initial attach of an unbound Pod's CA to its environment.
--   2. Parking an attached CA on hibernate release (trigger-only).
--   3. Handing a parked CA to the same environment's restoring Pod (trigger-only).
CREATE OR REPLACE FUNCTION public.codewire_interception_ca_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    IF ROW(NEW.certificate_der, NEW.not_before, NEW.not_after,
           NEW.kek_provider, NEW.key_name, NEW.key_version, NEW.wrapped_dek,
           NEW.wrapped_format, NEW.ciphertext, NEW.nonce, NEW.format, NEW.created_at)
       IS DISTINCT FROM
       ROW(OLD.certificate_der, OLD.not_before, OLD.not_after,
           OLD.kek_provider, OLD.key_name, OLD.key_version, OLD.wrapped_dek,
           OLD.wrapped_format, OLD.ciphertext, OLD.nonce, OLD.format, OLD.created_at)
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'an interception CA is attached to its environment once and otherwise never changes';
    END IF;

    -- 1. First attach of an unbound Pod's CA.
    IF OLD.environment_id IS NULL
       AND NEW.environment_id IS NOT NULL
       AND OLD.hibernated_at IS NULL
       AND NEW.hibernated_at IS NULL
       AND NEW.pod_uid = OLD.pod_uid
       AND NEW.pod_namespace = OLD.pod_namespace
       AND NEW.pod_name = OLD.pod_name
       AND NEW.key_pod_uid IS NOT DISTINCT FROM OLD.key_pod_uid
    THEN
        RETURN NEW;
    END IF;

    -- 2. Park an attached CA when its standard Pod hibernates.
    IF pg_catalog.pg_trigger_depth() > 1
       AND OLD.environment_id IS NOT NULL
       AND NEW.environment_id = OLD.environment_id
       AND OLD.hibernated_at IS NULL
       AND NEW.hibernated_at IS NOT NULL
       AND NEW.pod_uid = OLD.pod_uid
       AND NEW.pod_namespace = OLD.pod_namespace
       AND NEW.pod_name = OLD.pod_name
       AND NEW.attached_at IS NOT DISTINCT FROM OLD.attached_at
       AND NEW.key_pod_uid IS NOT DISTINCT FROM OLD.key_pod_uid
    THEN
        RETURN NEW;
    END IF;

    -- 3. Hand a parked CA to the same environment's restoring Pod.
    IF pg_catalog.pg_trigger_depth() > 1
       AND OLD.environment_id IS NOT NULL
       AND NEW.environment_id = OLD.environment_id
       AND OLD.hibernated_at IS NOT NULL
       AND NEW.hibernated_at IS NULL
       AND NEW.pod_uid <> OLD.pod_uid
       AND NEW.key_pod_uid = COALESCE(OLD.key_pod_uid, OLD.pod_uid)
    THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'an interception CA is attached to its environment once and otherwise never changes';
END;
$_$;

-- Bind: attach the Pod's own CA if already minted, or hand off the
-- environment's parked hibernate CA when restoring a hibernated Sandbox.
CREATE OR REPLACE FUNCTION public.codewire_interception_ca_attach() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    PERFORM public.codewire_interception_ca_lock(NEW.pod_uid);
    IF EXISTS (
        SELECT 1 FROM public.platform_interception_cas AS c
        WHERE c.pod_uid = NEW.pod_uid AND c.environment_id IS NOT NULL
          AND c.environment_id <> NEW.environment_id
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'the Pod''s interception CA is attached to another environment';
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.platform_interception_cas AS c
        WHERE c.pod_uid = NEW.pod_uid
    ) THEN
        DELETE FROM public.platform_interception_cas
        WHERE environment_id = NEW.environment_id
          AND hibernated_at IS NOT NULL
          AND pod_uid <> NEW.pod_uid;
        UPDATE public.platform_interception_cas
        SET environment_id = NEW.environment_id, attached_at = pg_catalog.now()
        WHERE pod_uid = NEW.pod_uid AND environment_id IS NULL;
    ELSIF EXISTS (
        SELECT 1 FROM public.environments AS e
        WHERE e.id = NEW.environment_id
          AND e.hibernated_at IS NOT NULL
          AND e.hibernate_record IS NOT NULL
          AND e.deletion_requested_at IS NULL
    ) THEN
        UPDATE public.platform_interception_cas
        SET pod_uid = NEW.pod_uid,
            pod_namespace = NEW.namespace,
            pod_name = NEW.pod_name,
            key_pod_uid = COALESCE(key_pod_uid, pod_uid),
            attached_at = pg_catalog.now(),
            hibernated_at = NULL
        WHERE environment_id = NEW.environment_id
          AND hibernated_at IS NOT NULL;
    ELSE
        DELETE FROM public.platform_interception_cas
        WHERE environment_id = NEW.environment_id
          AND hibernated_at IS NOT NULL;
    END IF;
    RETURN NULL;
END;
$_$;

-- Release: park the Pod's CA when its standard Sandbox is hibernating;
-- delete it immediately on every ordinary stop, restart, or destroy.
CREATE OR REPLACE FUNCTION public.codewire_interception_ca_release() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    PERFORM public.codewire_interception_ca_lock(NEW.pod_uid);
    IF EXISTS (
        SELECT 1 FROM public.environments AS e
        WHERE e.id = NEW.environment_id
          AND e.runtime_profile = 'standard'
          AND e.deletion_requested_at IS NULL
          AND (
              e.hibernated_at IS NOT NULL
              OR (
                  e.state = 'stopping'
                  AND e.stop_reason IN ('hibernate_user', 'hibernate_idle', 'hibernate_maintenance')
              )
          )
    ) THEN
        DELETE FROM public.platform_interception_cas
        WHERE environment_id = NEW.environment_id
          AND hibernated_at IS NOT NULL
          AND pod_uid <> NEW.pod_uid;
        UPDATE public.platform_interception_cas
        SET hibernated_at = pg_catalog.now()
        WHERE pod_uid = NEW.pod_uid
          AND environment_id = NEW.environment_id
          AND hibernated_at IS NULL;
    ELSE
        DELETE FROM public.platform_interception_cas WHERE pod_uid = NEW.pod_uid;
    END IF;
    RETURN NULL;
END;
$_$;

-- Sweep: never forget a parked hibernate CA.
CREATE OR REPLACE FUNCTION public.forget_interception_ca(pod_uid text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    PERFORM public.codewire_interception_ca_lock($1);
    DELETE FROM public.platform_interception_cas AS c
    WHERE c.pod_uid = $1
      AND c.hibernated_at IS NULL
      AND NOT EXISTS (
          SELECT 1 FROM public.sandbox_workspace_bindings AS w
          WHERE w.pod_uid = $1 AND w.released_at IS NULL
      );
    RETURN FOUND;
END;
$_$;

-- Discard any parked hibernate CA when an environment leaves hibernated state
-- (plain stop, resize, fallback) or deletion is requested. A successful
-- restore has already cleared `hibernated_at` on the CA row, so this is a
-- safe no-op after restore.
CREATE FUNCTION public.codewire_interception_ca_clear_hibernated() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    DELETE FROM public.platform_interception_cas
    WHERE environment_id = NEW.id
      AND hibernated_at IS NOT NULL;
    RETURN NULL;
END;
$_$;

REVOKE ALL ON FUNCTION public.codewire_interception_ca_clear_hibernated() FROM PUBLIC;

CREATE TRIGGER codewire_interception_ca_clear_hibernated
    AFTER UPDATE OF hibernated_at, deletion_requested_at ON public.environments
    FOR EACH ROW
    WHEN (((OLD.hibernated_at IS NOT NULL) AND (NEW.hibernated_at IS NULL))
          OR ((OLD.deletion_requested_at IS NULL) AND (NEW.deletion_requested_at IS NOT NULL)))
    EXECUTE FUNCTION public.codewire_interception_ca_clear_hibernated();
