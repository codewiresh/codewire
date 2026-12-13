-- Layer 1 + Option A snapshot restore fast path (#7140):
-- 1. `hosted_snapshots.storage_node` records the Kubernetes storage node
--    holding a captured CSI `VolumeSnapshot` so restores can pipeline PVC
--    creation (`volume.kubernetes.io/selected-node`) and Pod creation
--    (`nodeAffinity`) concurrently without blocking serially on PVC bind.
-- 2. `public.snapshot_standby_pvcs` tracks short-TTL, zero-RAM copy-on-write
--    pre-cloned `cw-dpool-*-workspace` PVCs strictly scoped to
--    `(org_id, snapshot_id, pool_name, pool_revision)`. Restores atomically
--    lease a `'ready'` (Bound) or in-flight `'warming'` standby PVC via
--    `FOR UPDATE SKIP LOCKED` and attach it 1:1 to `<slot_name>` without
--    widening Pod or PVC admission policies.
--
-- Compatible: purely additive column, table, trigger, and partial indexes.
-- Older binaries ignore the new column and table. Rollback is forward only
-- (docs/dev/DATABASE-MIGRATIONS.md); the objects added here can be dropped
-- cleanly once standby PVC staging is disabled:
--   DROP TRIGGER IF EXISTS snapshot_standby_pvcs_guard ON public.snapshot_standby_pvcs;
--   DROP FUNCTION IF EXISTS public.codewire_snapshot_standby_pvc_guard();
--   DROP TABLE IF EXISTS public.snapshot_standby_pvcs;
--   ALTER TABLE public.hosted_snapshots DROP COLUMN IF EXISTS storage_node;

ALTER TABLE public.hosted_snapshots
    ADD COLUMN IF NOT EXISTS storage_node text;

CREATE TABLE public.snapshot_standby_pvcs (
    pvc_uid               text PRIMARY KEY CHECK (length(btrim(pvc_uid)) > 0),
    namespace             text NOT NULL CHECK (length(btrim(namespace)) > 0),
    org_id                text NOT NULL CHECK (length(btrim(org_id)) > 0),
    snapshot_id           text NOT NULL
                          REFERENCES public.hosted_snapshots(id) ON DELETE CASCADE,
    pvc_name              text NOT NULL UNIQUE
                          CHECK (pvc_name ~ '^cw-dpool-[1-9][0-9]{0,9}m-[1-9][0-9]{0,9}mi-[1-9][0-9]{0,9}gi-[0-9a-f]{8}-[0-9a-f]{8}-workspace$'),
    slot_name             text NOT NULL UNIQUE
                          CHECK (
                              slot_name ~ '^cw-dpool-[1-9][0-9]{0,9}m-[1-9][0-9]{0,9}mi-[1-9][0-9]{0,9}gi-[0-9a-f]{8}-[0-9a-f]{8}$'
                              AND pvc_name = slot_name || '-workspace'
                          ),
    pool_name             text NOT NULL
                          CHECK (pool_name ~ '^cw-pool-[1-9][0-9]{0,9}m-[1-9][0-9]{0,9}mi-[1-9][0-9]{0,9}gi-[0-9a-f]{8}$'),
    pool_revision         text NOT NULL CHECK (pool_revision ~ '^[0-9a-f]{64}$'),
    storage_node          text NOT NULL CHECK (length(btrim(storage_node)) > 0),
    size_gib              integer NOT NULL CHECK (size_gib > 0),
    state                 text NOT NULL
                          CHECK (state IN ('warming', 'ready', 'leased', 'draining')),
    leased_environment_id text,
    created_at            timestamp with time zone NOT NULL DEFAULT now(),
    updated_at            timestamp with time zone NOT NULL DEFAULT now(),
    expires_at            timestamp with time zone NOT NULL,
    CHECK ((state = 'leased') = (leased_environment_id IS NOT NULL))
);

CREATE INDEX idx_snapshot_standby_pvcs_lease
    ON public.snapshot_standby_pvcs (
        namespace, org_id, snapshot_id, pool_name, pool_revision, state, created_at ASC
    )
    WHERE state IN ('ready', 'warming');

CREATE INDEX idx_snapshot_standby_pvcs_reconcile
    ON public.snapshot_standby_pvcs (namespace, state, expires_at ASC);

CREATE FUNCTION public.codewire_snapshot_standby_pvc_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF ROW(
           NEW.pvc_uid,
           NEW.namespace,
           NEW.org_id,
           NEW.snapshot_id,
           NEW.pvc_name,
           NEW.slot_name,
           NEW.pool_name,
           NEW.pool_revision,
           NEW.storage_node,
           NEW.size_gib,
           NEW.created_at
       ) IS DISTINCT FROM ROW(
           OLD.pvc_uid,
           OLD.namespace,
           OLD.org_id,
           OLD.snapshot_id,
           OLD.pvc_name,
           OLD.slot_name,
           OLD.pool_name,
           OLD.pool_revision,
           OLD.storage_node,
           OLD.size_gib,
           OLD.created_at
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'snapshot standby pvc identity columns are immutable';
    END IF;

    IF OLD.state = 'leased' AND (
           NEW.state <> 'leased'
           OR NEW.leased_environment_id IS DISTINCT FROM OLD.leased_environment_id
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'leased snapshot standby pvc cannot transition or change owner';
    END IF;

    IF OLD.state = 'draining' AND NEW.state <> 'draining' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = format(
                'invalid snapshot_standby_pvcs state transition: %s -> %s',
                OLD.state,
                NEW.state
            );
    END IF;

    IF OLD.state = 'ready' AND NEW.state = 'warming' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid snapshot_standby_pvcs state transition: ready -> warming';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER snapshot_standby_pvcs_guard
    BEFORE UPDATE ON public.snapshot_standby_pvcs
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_snapshot_standby_pvc_guard();
