-- Direct warm-Pod pool rollout family (#7979): allow routine image-digest
-- releases (daemon / workspace-disk / pod-runtime bumps) to fall back to
-- already-attested N-1 ready slots of the exact same pool family while the new
-- revision's image cache and warm slots warm up, eliminating rollout cold creates.
--
-- Compatible: purely additive column with DEFAULT '' (metadata-only in PG 11+)
-- and partial index. Older binaries ignore the new column; new binaries treat
-- rollout_family = '' as exact-pool_revision-only. Rollback is forward only
-- (docs/dev/DATABASE-MIGRATIONS.md); the schema objects added here can be
-- dropped cleanly once no binary references rollout_family:
--   DROP INDEX IF EXISTS public.idx_warm_pool_slots_ready_family;
--   ALTER TABLE public.warm_pool_slots DROP COLUMN IF EXISTS rollout_family;

ALTER TABLE public.warm_pool_slots
    ADD COLUMN IF NOT EXISTS rollout_family text NOT NULL DEFAULT ''
    CHECK (rollout_family = '' OR rollout_family ~ '^[0-9a-f]{64}$');

CREATE INDEX IF NOT EXISTS idx_warm_pool_slots_ready_family
    ON public.warm_pool_slots (shape, runtime_profile, rollout_family, daemon_parked_at DESC)
    WHERE state = 'ready' AND rollout_family <> '';

CREATE OR REPLACE FUNCTION public.codewire_warm_pool_slot_transition() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF ROW(
           NEW.pod_uid,
           NEW.namespace,
           NEW.pod_name,
           NEW.pool_name,
           NEW.pool_revision,
           NEW.rollout_family,
           NEW.shape,
           NEW.runtime_profile,
           NEW.workspace_pvc_name,
           NEW.workspace_pvc_uid,
           NEW.created_at
       ) IS DISTINCT FROM ROW(
           OLD.pod_uid,
           OLD.namespace,
           OLD.pod_name,
           OLD.pool_name,
           OLD.pool_revision,
           OLD.rollout_family,
           OLD.shape,
           OLD.runtime_profile,
           OLD.workspace_pvc_name,
           OLD.workspace_pvc_uid,
           OLD.created_at
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'warm pool slot identity columns are immutable';
    END IF;

    IF OLD.state IN ('leased', 'draining') AND NEW.state <> OLD.state THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'warm pool slot terminal state is immutable';
    END IF;

    IF NEW.state = 'leased' AND OLD.state <> 'leased' THEN
        IF OLD.state <> 'ready' THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'warm pool slot may only lease from ready state';
        END IF;
        IF NEW.leased_environment_id IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'warm pool slot lease requires leased_environment_id';
        END IF;
    END IF;

    IF OLD.state = 'ready' AND NEW.state = 'warming' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'warm pool slot cannot regress from ready to warming';
    END IF;

    IF OLD.state = 'leased'
       AND NEW.leased_environment_id IS DISTINCT FROM OLD.leased_environment_id
       AND NOT (
           OLD.leased_environment_id IS NOT NULL
           AND NEW.leased_environment_id IS NULL
           AND pg_trigger_depth() > 1
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'warm pool slot leased_environment_id is write-once';
    END IF;

    IF OLD.state IN ('leased', 'draining')
       AND NEW.daemon_parked_at IS DISTINCT FROM OLD.daemon_parked_at
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'warm pool slot daemon_parked_at cannot change after terminal state';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.codewire_warm_pool_slot_transition() FROM PUBLIC;
