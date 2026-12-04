-- Allow value-blind KEK rewrap on `platform_interception_cas` (#7042).
--
-- Running and hibernated Sandboxes keep their interception CA for up to 400
-- days (`CA_VALIDITY`). When the credential OpenBao Transit KEK rotates, the
-- operator batch rewrap job (`codewire-credential-service rewrap-keks`) needs
-- to advance `key_version` and `wrapped_dek` in place so the old Transit key
-- version can be retired (`min_decryption_version = N + 1`) without breaking
-- active or hibernated Sandboxes.
--
-- This migration updates only `codewire_interception_ca_immutable()` to allow
-- a fourth controlled transition: strictly advancing `key_version` and
-- `wrapped_dek` while every identity, binding, hibernate, certificate,
-- provider/key-name, format, ciphertext, nonce, and timestamp column stays
-- identical. The runtime `codewire_credential_broker` role still holds no
-- `UPDATE` grant on `platform_interception_cas`.
--
-- Compatible: no table columns, constraints, or indexes change.
-- Rollback is forward only (docs/dev/DATABASE-MIGRATIONS.md); the migration
-- test proves 0086's exact trigger body can be restored.

CREATE OR REPLACE FUNCTION public.codewire_interception_ca_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    -- 4. Value-blind KEK rewrap: strictly advance key_version and wrapped_dek
    --    while every other column stays identical.
    IF NEW.key_version > OLD.key_version
       AND ROW(NEW.pod_uid, NEW.pod_namespace, NEW.pod_name, NEW.environment_id,
               NEW.attached_at, NEW.key_pod_uid, NEW.hibernated_at,
               NEW.certificate_der, NEW.not_before, NEW.not_after,
               NEW.kek_provider, NEW.key_name, NEW.wrapped_format,
               NEW.ciphertext, NEW.nonce, NEW.format, NEW.created_at)
           IS NOT DISTINCT FROM
           ROW(OLD.pod_uid, OLD.pod_namespace, OLD.pod_name, OLD.environment_id,
               OLD.attached_at, OLD.key_pod_uid, OLD.hibernated_at,
               OLD.certificate_der, OLD.not_before, OLD.not_after,
               OLD.kek_provider, OLD.key_name, OLD.wrapped_format,
               OLD.ciphertext, OLD.nonce, OLD.format, OLD.created_at)
    THEN
        RETURN NEW;
    END IF;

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
