-- Same-Sandbox interception CA handoff on in-place checkpoint restore (#6819,
-- extending #7009 / 0086_hibernate_interception_ca.sql).
--
-- Security invariant:
-- - Checkpoints NEVER store or archive interception CA private keys; they store
--   only the public certificate SHA-256 (`ca_cert_sha256`) in
--   `environment_checkpoints.live_checkpoint_record`.
-- - When a running `standard` Sandbox enters `state = 'restoring'` for an active
--   `environment_restore_operations` row and its old Pod's binding is released,
--   `codewire_interception_ca_release` parks the old Pod's active CA row ONLY
--   when `encode(sha256(certificate_der), 'hex')` equals the target checkpoint's
--   `live_checkpoint_record->>'ca_cert_sha256'` (true when the Sandbox was not
--   cold-restarted since the checkpoint). On any mismatch, the old CA row is
--   deleted immediately so a fresh per-Pod CA is minted.
-- - When the staged restoring Pod binds (`codewire_interception_ca_attach`), the
--   parked CA row is handed off atomically to the new Pod UID ONLY while the
--   same environment is still `restoring` for a matching checkpoint.
-- - When the restore operation settles (`succeeded` or `failed`), any unhanded
--   parked CA row for a non-hibernated environment is deleted immediately so a
--   failed or rolled-back restore never strands a parked CA.
--
-- Compatible: purely replaces the two trigger functions from 0086 and adds one
-- cleanup trigger on `environment_restore_operations`; older replicas ignore
-- checkpoint restore operations and keep exact hibernate behavior.
-- Rollback is forward only (docs/dev/DATABASE-MIGRATIONS.md); the migration
-- test proves dropping the new trigger and restoring 0086's two trigger
-- functions yields the exact pre-0101 schema fingerprint.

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
          AND pod_uid <> NEW.pod_uid
          AND NOT EXISTS (
              SELECT 1 FROM public.environments AS e
              WHERE e.id = NEW.environment_id
                AND e.state = 'restoring'
                AND e.hibernated_at IS NOT NULL
          );
        UPDATE public.platform_interception_cas
        SET environment_id = NEW.environment_id, attached_at = pg_catalog.now()
        WHERE pod_uid = NEW.pod_uid AND environment_id IS NULL;
    ELSIF EXISTS (
        SELECT 1 FROM public.environments AS e
        WHERE e.id = NEW.environment_id
          AND e.hibernated_at IS NOT NULL
          AND e.hibernate_record IS NOT NULL
          AND e.deletion_requested_at IS NULL
          AND e.state <> 'restoring'
    ) OR EXISTS (
        SELECT 1
          FROM public.environments AS e
          JOIN public.environment_restore_operations AS r
            ON r.environment_id = e.id
           AND r.state IN ('staging', 'restoring')
          JOIN public.environment_checkpoints AS ckpt
            ON ckpt.id = r.checkpoint_id
           AND ckpt.environment_id = e.id
           AND ckpt.state = 'ready'
          JOIN public.platform_interception_cas AS ca
            ON ca.environment_id = e.id
           AND ca.hibernated_at IS NOT NULL
         WHERE e.id = NEW.environment_id
           AND e.runtime_profile = 'standard'
           AND e.state = 'restoring'
           AND e.deletion_requested_at IS NULL
           AND ckpt.live_checkpoint_record->>'ca_cert_sha256'
               = pg_catalog.encode(pg_catalog.sha256(ca.certificate_der), 'hex')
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
          AND hibernated_at IS NOT NULL
          AND NOT EXISTS (
              SELECT 1 FROM public.environments AS e
              WHERE e.id = NEW.environment_id
                AND e.state = 'restoring'
                AND e.hibernated_at IS NOT NULL
          );
    END IF;
    RETURN NULL;
END;
$_$;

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
          AND e.state <> 'restoring'
          AND (
              e.hibernated_at IS NOT NULL
              OR (
                  e.state = 'stopping'
                  AND e.stop_reason IN ('hibernate_user', 'hibernate_idle', 'hibernate_maintenance')
              )
          )
    ) OR EXISTS (
        SELECT 1
          FROM public.environments AS e
          JOIN public.environment_restore_operations AS r
            ON r.environment_id = e.id
           AND r.state IN ('pending', 'stopping', 'staging', 'restoring')
          JOIN public.environment_checkpoints AS ckpt
            ON ckpt.id = r.checkpoint_id
           AND ckpt.environment_id = e.id
           AND ckpt.state = 'ready'
          JOIN public.platform_interception_cas AS ca
            ON ca.pod_uid = NEW.pod_uid
           AND ca.environment_id = e.id
           AND ca.hibernated_at IS NULL
         WHERE e.id = NEW.environment_id
           AND e.runtime_profile = 'standard'
           AND e.state = 'restoring'
           AND e.deletion_requested_at IS NULL
           AND ckpt.live_checkpoint_record->>'ca_cert_sha256'
               = pg_catalog.encode(pg_catalog.sha256(ca.certificate_der), 'hex')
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

CREATE FUNCTION public.codewire_interception_ca_clear_restore() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.environments AS e
        WHERE e.id = NEW.environment_id
          AND e.hibernated_at IS NOT NULL
    ) THEN
        DELETE FROM public.platform_interception_cas
        WHERE environment_id = NEW.environment_id
          AND hibernated_at IS NOT NULL;
    END IF;
    RETURN NULL;
END;
$_$;

REVOKE ALL ON FUNCTION public.codewire_interception_ca_clear_restore() FROM PUBLIC;

CREATE TRIGGER codewire_interception_ca_clear_restore
    AFTER UPDATE OF state ON public.environment_restore_operations
    FOR EACH ROW
    WHEN ((OLD.state = ANY (ARRAY['pending'::text, 'stopping'::text, 'staging'::text, 'restoring'::text]))
          AND (NEW.state = ANY (ARRAY['succeeded'::text, 'failed'::text])))
    EXECUTE FUNCTION public.codewire_interception_ca_clear_restore();
