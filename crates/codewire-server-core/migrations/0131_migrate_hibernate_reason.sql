-- Cross-node Phase 1 Sandbox migration hibernate reason (#8021).
--
-- Widens environments.hibernate_reason to allow 'migrate' and includes
-- 'hibernate_migrate' in codewire_interception_ca_release() so the parked
-- interception CA handoff (#7009) survives cross-node hibernate-move.
--
-- Compatible: purely additive CHECK relaxation and trigger update.
-- Rollback (once no row holds hibernate_reason = 'migrate' or
-- stop_reason = 'hibernate_migrate'):
--   ALTER TABLE ONLY public.environments
--     DROP CONSTRAINT environments_hibernate_reason_check,
--     ADD CONSTRAINT environments_hibernate_reason_check
--       CHECK (hibernate_reason IS NULL OR hibernate_reason IN ('idle', 'user', 'maintenance'));
--   and restore codewire_interception_ca_release() from 0101_checkpoint_restore_interception_ca.sql.
ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_hibernate_reason_check,
    ADD CONSTRAINT environments_hibernate_reason_check
        CHECK (hibernate_reason IS NULL OR hibernate_reason IN ('idle', 'user', 'maintenance', 'migrate'));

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
                  AND e.stop_reason IN ('hibernate_user', 'hibernate_idle', 'hibernate_maintenance', 'hibernate_migrate')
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
        DELETE FROM public.platform_interception_cas
        WHERE environment_id = NEW.environment_id
          AND hibernated_at IS NULL
          AND pod_uid = NEW.pod_uid;
    ELSE
        DELETE FROM public.platform_interception_cas
        WHERE pod_uid = NEW.pod_uid
          AND hibernated_at IS NULL;
    END IF;
    RETURN NULL;
END;
$_$;
