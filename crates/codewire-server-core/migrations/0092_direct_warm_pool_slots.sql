-- Direct warm-Pod pool slots (#7060): multi-replica lease table for direct
-- warm-pool Pods and durable workspace_pvc_name storage on
-- sandbox_environment_backend.
--
-- Compatible: purely additive column (nullable) and new table/trigger/indexes.
-- Older binaries ignore the new column and table. Rollback is forward only
-- (docs/dev/DATABASE-MIGRATIONS.md); the schema objects added here can be
-- dropped cleanly if no direct-* environments remain:
--   DROP TRIGGER IF EXISTS warm_pool_slots_transition_guard ON public.warm_pool_slots;
--   DROP FUNCTION IF EXISTS public.codewire_warm_pool_slot_transition();
--   DROP TABLE IF EXISTS public.warm_pool_slots;
--   ALTER TABLE public.sandbox_environment_backend DROP COLUMN IF EXISTS workspace_pvc_name;

ALTER TABLE public.sandbox_environment_backend
    ADD COLUMN workspace_pvc_name text;

CREATE TABLE public.warm_pool_slots (
    pod_uid               text PRIMARY KEY
                          CHECK (pod_uid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    namespace             text NOT NULL CHECK (length(btrim(namespace)) > 0),
    pod_name              text NOT NULL CHECK (length(btrim(pod_name)) > 0),
    pod_ip                text NOT NULL DEFAULT '',
    pool_name             text NOT NULL CHECK (length(btrim(pool_name)) > 0),
    pool_revision         text NOT NULL CHECK (pool_revision ~ '^[0-9a-f]{64}$'),
    shape                 text NOT NULL
                          CHECK (shape ~ '^[1-9][0-9]{0,9}m-[1-9][0-9]{0,9}mi-[1-9][0-9]{0,9}gi$'),
    runtime_profile       text NOT NULL
                          CHECK (runtime_profile IN ('commodity', 'standard', 'gvisor', 'runc', 'none')),
    workspace_pvc_name    text NOT NULL CHECK (length(btrim(workspace_pvc_name)) > 0),
    workspace_pvc_uid     text NOT NULL UNIQUE
                          CHECK (workspace_pvc_uid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    state                 text NOT NULL CHECK (state IN ('warming', 'ready', 'leased', 'draining')),
    daemon_parked_at      timestamp with time zone,
    leased_environment_id text UNIQUE REFERENCES public.environments(id) ON DELETE SET NULL,
    created_at            timestamp with time zone NOT NULL DEFAULT now(),
    updated_at            timestamp with time zone NOT NULL DEFAULT now(),
    CHECK ((state = 'leased') OR (leased_environment_id IS NULL))
);

CREATE INDEX idx_warm_pool_slots_ready
    ON public.warm_pool_slots (shape, runtime_profile, pool_name, pool_revision, daemon_parked_at DESC)
    WHERE state = 'ready';

CREATE INDEX idx_warm_pool_slots_orphaned
    ON public.warm_pool_slots (updated_at)
    WHERE state = 'leased' AND leased_environment_id IS NULL;

CREATE FUNCTION public.codewire_warm_pool_slot_transition() RETURNS trigger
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

CREATE TRIGGER warm_pool_slots_transition_guard
    BEFORE UPDATE ON public.warm_pool_slots
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_warm_pool_slot_transition();
