-- Allow direct warm-pool slot refills (`cw-dpool-*`) to atomically claim
-- pre-provisioned `Bound` blank PVCs from `blank_pvc_slots` without requiring
-- an `environments` row yet. Direct cold creates continue claiming via
-- `claimed_environment_id`, while warm-pool refills claim via the mutually
-- exclusive, write-once `claimed_slot_name` column.

ALTER TABLE public.blank_pvc_slots
    ADD COLUMN IF NOT EXISTS claimed_slot_name text UNIQUE
        CHECK (
            claimed_slot_name IS NULL
            OR claimed_slot_name ~ '^cw-dpool-[1-9][0-9]{0,9}m-[1-9][0-9]{0,9}mi-[1-9][0-9]{0,9}gi-[0-9a-f]{8}-[0-9a-f]{8}$'
        );

ALTER TABLE public.blank_pvc_slots
    DROP CONSTRAINT IF EXISTS blank_pvc_slots_claimed_slot_state_check;
ALTER TABLE public.blank_pvc_slots
    ADD CONSTRAINT blank_pvc_slots_claimed_slot_state_check
        CHECK ((state = 'claimed') OR (claimed_slot_name IS NULL));

ALTER TABLE public.blank_pvc_slots
    DROP CONSTRAINT IF EXISTS blank_pvc_slots_single_claimant_check;
ALTER TABLE public.blank_pvc_slots
    ADD CONSTRAINT blank_pvc_slots_single_claimant_check
        CHECK (NOT (claimed_environment_id IS NOT NULL AND claimed_slot_name IS NOT NULL));

CREATE OR REPLACE FUNCTION public.codewire_blank_pvc_slot_transition() RETURNS trigger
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
        IF NEW.claimed_environment_id IS NULL AND NEW.claimed_slot_name IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'blank pvc slot claim requires claimed_environment_id or claimed_slot_name';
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

    IF OLD.state = 'claimed'
       AND NEW.claimed_slot_name IS DISTINCT FROM OLD.claimed_slot_name
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'blank pvc slot claimed_slot_name is write-once';
    END IF;

    RETURN NEW;
END;
$$;
