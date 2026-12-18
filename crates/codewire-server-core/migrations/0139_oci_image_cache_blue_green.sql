-- Blue-green OCI image cache refresh (For #7979):
-- Allows a ready `oci_image_cache_entries` row to build and snapshot a
-- replacement `VolumeSnapshot` (`cw-ocicache-<16hex>`) in the background while
-- the active `snapshot_name` remains `ready` for CoW clones and seeded OCI
-- warm-pool Pods, then atomically swap `snapshot_name` and record the previous
-- snapshot in `retiring_snapshot_name` for post-swap cleanup.
--
-- Compatible: purely additive nullable columns, relaxed `snapshot_name` check
-- (still pinned to `^cw-ocicache-[0-9a-f]{16}$`), and trigger update allowing
-- `snapshot_name` swap only on `ready -> ready` transitions. Older binaries
-- select explicit columns and never write the new nullable columns.
--
-- Rollback (once no rows have active refresh/retiring state and snapshot_name
-- matches `'cw-ocicache-' || cache_key`):
--   ALTER TABLE public.oci_image_cache_entries
--       DROP CONSTRAINT IF EXISTS oci_image_cache_entries_retiring_distinct_check,
--       DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_distinct_check,
--       DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_snapshot_check,
--       DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pvc_check,
--       DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pod_check,
--       DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_ready_check,
--       DROP COLUMN IF EXISTS retiring_snapshot_name,
--       DROP COLUMN IF EXISTS refresh_started_at,
--       DROP COLUMN IF EXISTS refresh_pvc_name,
--       DROP COLUMN IF EXISTS refresh_pod_name,
--       DROP COLUMN IF EXISTS refresh_snapshot_name,
--       DROP COLUMN IF EXISTS refresh_state;
--   ALTER TABLE public.oci_image_cache_entries
--       DROP CONSTRAINT IF EXISTS oci_image_cache_entries_snapshot_name_check,
--       ADD CONSTRAINT oci_image_cache_entries_check CHECK (
--           snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'
--           AND snapshot_name = 'cw-ocicache-' || cache_key
--       );
--   (plus restoring the 0114 `codewire_oci_image_cache_entry_guard()` body).

ALTER TABLE public.oci_image_cache_entries
    DROP CONSTRAINT oci_image_cache_entries_check,
    ADD CONSTRAINT oci_image_cache_entries_snapshot_name_check CHECK (
        snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'
    ),
    ADD COLUMN refresh_state text
        CHECK (refresh_state IS NULL OR refresh_state IN ('building', 'snapshotting')),
    ADD COLUMN refresh_snapshot_name text UNIQUE
        CHECK (refresh_snapshot_name IS NULL OR refresh_snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'),
    ADD COLUMN refresh_pod_name text
        CHECK (refresh_pod_name IS NULL OR refresh_pod_name ~ '^cw-ocicache-[0-9a-f]{16}-build-[0-9a-f]{8}$'),
    ADD COLUMN refresh_pvc_name text
        CHECK (refresh_pvc_name IS NULL OR refresh_pvc_name ~ '^cw-ocicache-[0-9a-f]{16}-build-[0-9a-f]{8}-workspace$'),
    ADD COLUMN refresh_started_at timestamp with time zone,
    ADD COLUMN retiring_snapshot_name text
        CHECK (retiring_snapshot_name IS NULL OR retiring_snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'),
    ADD CONSTRAINT oci_image_cache_entries_refresh_ready_check
        CHECK (refresh_state IS NULL OR state = 'ready'),
    ADD CONSTRAINT oci_image_cache_entries_refresh_pod_check
        CHECK ((refresh_state = 'building') OR (state = 'evicting') OR (refresh_pod_name IS NULL)),
    ADD CONSTRAINT oci_image_cache_entries_refresh_pvc_check
        CHECK ((refresh_state IN ('building', 'snapshotting')) OR (state = 'evicting') OR (refresh_pvc_name IS NULL)),
    ADD CONSTRAINT oci_image_cache_entries_refresh_snapshot_check
        CHECK ((refresh_state IN ('building', 'snapshotting')) OR (state = 'evicting') OR (refresh_snapshot_name IS NULL)),
    ADD CONSTRAINT oci_image_cache_entries_refresh_distinct_check
        CHECK (refresh_snapshot_name IS NULL OR refresh_snapshot_name <> snapshot_name),
    ADD CONSTRAINT oci_image_cache_entries_retiring_distinct_check
        CHECK (retiring_snapshot_name IS NULL OR retiring_snapshot_name <> snapshot_name);

CREATE OR REPLACE FUNCTION public.codewire_oci_image_cache_entry_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF ROW(
           NEW.cache_key,
           NEW.namespace,
           NEW.canonical_image,
           NEW.storage_class,
           NEW.size_gib,
           NEW.created_at
       ) IS DISTINCT FROM ROW(
           OLD.cache_key,
           OLD.namespace,
           OLD.canonical_image,
           OLD.storage_class,
           OLD.size_gib,
           OLD.created_at
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'oci image cache entry identity columns are immutable';
    END IF;

    IF NEW.snapshot_name IS DISTINCT FROM OLD.snapshot_name
       AND NOT (OLD.state = 'ready' AND NEW.state = 'ready') THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'oci image cache snapshot_name may only swap while ready';
    END IF;

    IF OLD.state = 'evicting' AND NEW.state <> 'evicting' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = format(
                'invalid oci_image_cache_entries state transition: %s -> %s',
                OLD.state,
                NEW.state
            );
    END IF;

    RETURN NEW;
END;
$$;
