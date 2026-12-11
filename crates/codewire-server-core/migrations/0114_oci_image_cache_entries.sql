-- Pre-populated custom OCI image.raw ThinSnapshot cache (#7140): cluster-scoped
-- cache of public OCI images unpacked by isolated `CODEWIRE_OCI_PULL_ONLY=true`
-- builder Pods into immutable CSI `VolumeSnapshot`s (`cw-ocicache-<16hex>`), so
-- direct cold `standard` `oci-pull` creates clone `image.raw` + `record.json`
-- via instant Linstor copy-on-write instead of re-pulling and unpacking layers
-- on every cold start.
--
-- Tenant isolation: stores public image references only (zero credentials, zero
-- org/user/environment foreign keys). Every consuming sandbox clones its own
-- writable PVC from the immutable `VolumeSnapshot`.
--
-- Compatible: purely additive table, trigger, and partial indexes. Older
-- binaries ignore the new table. Rollback is forward only
-- (docs/dev/DATABASE-MIGRATIONS.md); the schema objects added here can be
-- dropped cleanly once OCI image caching is disabled:
--   DROP TRIGGER IF EXISTS oci_image_cache_entries_guard ON public.oci_image_cache_entries;
--   DROP FUNCTION IF EXISTS public.codewire_oci_image_cache_entry_guard();
--   DROP TABLE IF EXISTS public.oci_image_cache_entries;

CREATE TABLE public.oci_image_cache_entries (
    cache_key         text PRIMARY KEY
                      CHECK (cache_key ~ '^[0-9a-f]{16}$'),
    namespace         text NOT NULL CHECK (length(btrim(namespace)) > 0),
    canonical_image   text NOT NULL
                      CHECK (
                          length(btrim(canonical_image)) > 0
                          AND length(canonical_image) <= 512
                          AND canonical_image ~ '^[A-Za-z0-9._:/@-]+$'
                      ),
    storage_class     text NOT NULL CHECK (length(btrim(storage_class)) > 0),
    size_gib          integer NOT NULL CHECK (size_gib > 0),
    snapshot_name     text NOT NULL UNIQUE
                      CHECK (
                          snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'
                          AND snapshot_name = 'cw-ocicache-' || cache_key
                      ),
    builder_pod_name  text
                      CHECK (
                          builder_pod_name IS NULL
                          OR builder_pod_name ~ '^cw-ocicache-[0-9a-f]{16}-build-[0-9a-f]{8}$'
                      ),
    builder_pvc_name  text
                      CHECK (
                          builder_pvc_name IS NULL
                          OR builder_pvc_name ~ '^cw-ocicache-[0-9a-f]{16}-build-[0-9a-f]{8}-workspace$'
                      ),
    state             text NOT NULL
                      CHECK (state IN ('pending', 'building', 'snapshotting', 'ready', 'evicting')),
    last_used_at      timestamp with time zone NOT NULL DEFAULT now(),
    built_at          timestamp with time zone,
    failure_count     integer NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    created_at        timestamp with time zone NOT NULL DEFAULT now(),
    updated_at        timestamp with time zone NOT NULL DEFAULT now(),
    UNIQUE (namespace, storage_class, size_gib, canonical_image),
    CHECK ((state = 'building') OR (builder_pod_name IS NULL)),
    CHECK ((state IN ('building', 'snapshotting', 'evicting')) OR (builder_pvc_name IS NULL)),
    CHECK ((state <> 'ready') OR (built_at IS NOT NULL))
);

CREATE INDEX idx_oci_image_cache_ready
    ON public.oci_image_cache_entries (namespace, storage_class, canonical_image, size_gib)
    WHERE state = 'ready';

CREATE INDEX idx_oci_image_cache_lru
    ON public.oci_image_cache_entries (namespace, last_used_at ASC)
    WHERE state = 'ready';

CREATE FUNCTION public.codewire_oci_image_cache_entry_guard() RETURNS trigger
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
           NEW.snapshot_name,
           NEW.created_at
       ) IS DISTINCT FROM ROW(
           OLD.cache_key,
           OLD.namespace,
           OLD.canonical_image,
           OLD.storage_class,
           OLD.size_gib,
           OLD.snapshot_name,
           OLD.created_at
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'oci image cache entry identity columns are immutable';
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

CREATE TRIGGER oci_image_cache_entries_guard
    BEFORE UPDATE ON public.oci_image_cache_entries
    FOR EACH ROW EXECUTE FUNCTION public.codewire_oci_image_cache_entry_guard();
