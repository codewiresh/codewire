-- Pre-provisioned blank PVC pool slots (#7414): multi-replica lease table for
-- pre-bound empty workspace PVCs (`cw-bpool-<gib>gi-<8hex>-workspace`) so
-- direct cold creates (such as `oci-pull` custom images and non-pooled cold
-- shapes) skip on-demand CSI volume provisioning latency.
--
-- Compatible: purely additive table, trigger, and partial indexes. Older
-- binaries ignore the new table. Rollback is forward only
-- (docs/dev/DATABASE-MIGRATIONS.md); the schema objects added here can be
-- dropped cleanly once blank PVC pooling is disabled:
--   DROP TRIGGER IF EXISTS blank_pvc_slots_transition_guard ON public.blank_pvc_slots;
--   DROP FUNCTION IF EXISTS public.codewire_blank_pvc_slot_transition();
--   DROP TABLE IF EXISTS public.blank_pvc_slots;

CREATE TABLE public.blank_pvc_slots (
    pvc_uid                text PRIMARY KEY
                           CHECK (pvc_uid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    namespace              text NOT NULL CHECK (length(btrim(namespace)) > 0),
    pvc_name               text NOT NULL UNIQUE
                           CHECK (pvc_name ~ '^cw-bpool-[1-9][0-9]{0,9}gi-[0-9a-f]{8}-workspace$'),
    storage_class          text NOT NULL CHECK (length(btrim(storage_class)) > 0),
    size_gib               integer NOT NULL CHECK (size_gib > 0),
    node_name              text NOT NULL CHECK (length(btrim(node_name)) > 0),
    state                  text NOT NULL CHECK (state IN ('provisioning', 'ready', 'claimed', 'draining')),
    claimed_environment_id text UNIQUE REFERENCES public.environments(id) ON DELETE SET NULL,
    created_at             timestamp with time zone NOT NULL DEFAULT now(),
    updated_at             timestamp with time zone NOT NULL DEFAULT now(),
    CHECK ((state = 'claimed') OR (claimed_environment_id IS NULL))
);

CREATE INDEX idx_blank_pvc_slots_ready
    ON public.blank_pvc_slots (namespace, storage_class, size_gib, created_at ASC)
    WHERE state = 'ready';

CREATE INDEX idx_blank_pvc_slots_orphaned
    ON public.blank_pvc_slots (updated_at)
    WHERE state = 'claimed' AND claimed_environment_id IS NULL;

CREATE FUNCTION public.codewire_blank_pvc_slot_transition() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF ROW(
           NEW.pvc_uid,
           NEW.namespace,
           NEW.pvc_name,
           NEW.storage_class,
           NEW.size_gib,
           NEW.node_name,
           NEW.created_at
       ) IS DISTINCT FROM ROW(
           OLD.pvc_uid,
           OLD.namespace,
           OLD.pvc_name,
           OLD.storage_class,
           OLD.size_gib,
           OLD.node_name,
           OLD.created_at
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'blank pvc slot identity columns are immutable';
    END IF;

    IF OLD.state IN ('claimed', 'draining') AND NEW.state <> OLD.state THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'blank pvc slot terminal state is immutable';
    END IF;

    IF NEW.state = 'claimed' AND OLD.state <> 'claimed' THEN
        IF OLD.state <> 'ready' THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'blank pvc slot may only claim from ready state';
        END IF;
        IF NEW.claimed_environment_id IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'blank pvc slot claim requires claimed_environment_id';
        END IF;
    END IF;

    IF OLD.state = 'ready' AND NEW.state = 'provisioning' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'blank pvc slot cannot regress from ready to provisioning';
    END IF;

    IF OLD.state = 'claimed'
       AND NEW.claimed_environment_id IS DISTINCT FROM OLD.claimed_environment_id
       AND NOT (
           OLD.claimed_environment_id IS NOT NULL
           AND NEW.claimed_environment_id IS NULL
           AND pg_trigger_depth() > 1
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'blank pvc slot claimed_environment_id is write-once';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.codewire_blank_pvc_slot_transition() FROM PUBLIC;

CREATE TRIGGER blank_pvc_slots_transition_guard
    BEFORE UPDATE ON public.blank_pvc_slots
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_blank_pvc_slot_transition();
