-- Per-sandbox / per-job spend ceiling (#9014).
--
-- Adds optional max_cost_nano_usd, budget_action ('stop' or 'hibernate'),
-- cumulative_cost_nano_usd, and budget_exceeded_at to environments.
-- Widens environments_hibernate_reason_check to allow 'budget' and includes
-- 'hibernate_budget' in codewire_interception_ca_release() so parked
-- interception CAs survive budget-triggered hibernation.
--
-- Compatible: purely additive columns, NOT VALID + VALIDATE CHECK constraints
-- on the hot environments table, and trigger function update.
-- Rollback (once no row holds hibernate_reason = 'budget' or
-- stop_reason = 'hibernate_budget'):
--   ALTER TABLE ONLY public.environments
--     DROP CONSTRAINT IF EXISTS environments_max_cost_nano_usd_check,
--     DROP CONSTRAINT IF EXISTS environments_budget_action_check,
--     DROP CONSTRAINT IF EXISTS environments_cumulative_cost_nano_usd_check,
--     DROP COLUMN IF EXISTS budget_exceeded_at,
--     DROP COLUMN IF EXISTS cumulative_cost_nano_usd,
--     DROP COLUMN IF EXISTS budget_action,
--     DROP COLUMN IF EXISTS max_cost_nano_usd,
--     DROP CONSTRAINT environments_hibernate_reason_check,
--     ADD CONSTRAINT environments_hibernate_reason_check
--       CHECK (hibernate_reason IS NULL OR hibernate_reason IN ('idle', 'user', 'maintenance', 'migrate')) NOT VALID;
--   ALTER TABLE ONLY public.environments VALIDATE CONSTRAINT environments_hibernate_reason_check;
--   and restore codewire_interception_ca_release() from 0131_migrate_hibernate_reason.sql.

ALTER TABLE ONLY public.environments
    ADD COLUMN IF NOT EXISTS max_cost_nano_usd bigint,
    ADD COLUMN IF NOT EXISTS budget_action text NOT NULL DEFAULT 'stop',
    ADD COLUMN IF NOT EXISTS cumulative_cost_nano_usd bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS budget_exceeded_at timestamp with time zone;

ALTER TABLE ONLY public.environments
    ADD CONSTRAINT environments_max_cost_nano_usd_check
        CHECK (max_cost_nano_usd IS NULL OR max_cost_nano_usd > 0) NOT VALID;

ALTER TABLE ONLY public.environments
    VALIDATE CONSTRAINT environments_max_cost_nano_usd_check;

ALTER TABLE ONLY public.environments
    ADD CONSTRAINT environments_budget_action_check
        CHECK (budget_action IN ('stop', 'hibernate')) NOT VALID;

ALTER TABLE ONLY public.environments
    VALIDATE CONSTRAINT environments_budget_action_check;

ALTER TABLE ONLY public.environments
    ADD CONSTRAINT environments_cumulative_cost_nano_usd_check
        CHECK (cumulative_cost_nano_usd >= 0) NOT VALID;

ALTER TABLE ONLY public.environments
    VALIDATE CONSTRAINT environments_cumulative_cost_nano_usd_check;

ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_hibernate_reason_check,
    ADD CONSTRAINT environments_hibernate_reason_check
        CHECK (hibernate_reason IS NULL OR hibernate_reason IN ('idle', 'user', 'maintenance', 'migrate', 'budget')) NOT VALID;

ALTER TABLE ONLY public.environments
    VALIDATE CONSTRAINT environments_hibernate_reason_check;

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
                  AND e.stop_reason IN ('hibernate_user', 'hibernate_idle', 'hibernate_maintenance', 'hibernate_migrate', 'hibernate_budget')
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
