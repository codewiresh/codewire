//! Standalone schema initializer for an execution cell's local `cell-pool-db` (#7669).
//!
//! Remote execution cells (`CODEWIRE_CELL_ROLE=execution`) hold zero SQL
//! credentials to the primary EU `codewire-db`. Instead they connect to a
//! cell-local PostgreSQL database (`CELL_POOL_DATABASE_URL`) that stores only
//! ephemeral cell pool inventory and local leader-election metadata:
//!
//! - `public.warm_pool_slots` (decoupled from `public.environments(id)` FK,
//!   retaining the DB-level single-use transition trigger forbidding
//!   `leased`/`draining` -> `ready`)
//! - `public.blank_pvc_slots` (decoupled from `public.environments(id)` FK,
//!   retaining the DB-level single-use transition trigger forbidding
//!   `claimed`/`draining` -> `ready`)
//! - `public.oci_image_cache_entries`
//! - `public.orchestration_leader`

use sqlx::PgPool;

/// Transaction-scoped advisory lock key serializing `cell-pool-db` DDL across
/// concurrent execution-cell replicas at startup (`"cwcellpb"`).
const CELL_POOL_MIGRATION_LOCK_ID: i64 = 0x6377_6365_6C6C_7062;

/// Schema DDL for `cell-pool-db` migration 1.
///
/// Exported for static contract tests verifying FK decoupling and single-use
/// trigger invariants.
pub const CELL_POOL_SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS public.warm_pool_slots (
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
    leased_environment_id text UNIQUE,
    created_at            timestamp with time zone NOT NULL DEFAULT now(),
    updated_at            timestamp with time zone NOT NULL DEFAULT now(),
    CHECK ((state = 'leased') OR (leased_environment_id IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_warm_pool_slots_ready
    ON public.warm_pool_slots (shape, runtime_profile, pool_name, pool_revision, daemon_parked_at DESC)
    WHERE state = 'ready';

CREATE INDEX IF NOT EXISTS idx_warm_pool_slots_orphaned
    ON public.warm_pool_slots (updated_at)
    WHERE state = 'leased' AND leased_environment_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_warm_pool_slots_leased_age
    ON public.warm_pool_slots (namespace, updated_at ASC)
    WHERE state = 'leased' AND leased_environment_id IS NOT NULL;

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

DROP TRIGGER IF EXISTS warm_pool_slots_transition_guard ON public.warm_pool_slots;
CREATE TRIGGER warm_pool_slots_transition_guard
    BEFORE UPDATE ON public.warm_pool_slots
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_warm_pool_slot_transition();

CREATE TABLE IF NOT EXISTS public.blank_pvc_slots (
    pvc_uid                text PRIMARY KEY
                           CHECK (pvc_uid ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    namespace              text NOT NULL CHECK (length(btrim(namespace)) > 0),
    pvc_name               text NOT NULL UNIQUE
                           CHECK (pvc_name ~ '^cw-bpool-[1-9][0-9]{0,9}gi-[0-9a-f]{8}-workspace$'),
    storage_class          text NOT NULL CHECK (length(btrim(storage_class)) > 0),
    size_gib               integer NOT NULL CHECK (size_gib > 0),
    node_name              text NOT NULL CHECK (length(btrim(node_name)) > 0),
    state                  text NOT NULL CHECK (state IN ('provisioning', 'ready', 'claimed', 'draining')),
    claimed_environment_id text UNIQUE,
    claimed_slot_name      text UNIQUE
                           CHECK (
                               claimed_slot_name IS NULL
                               OR claimed_slot_name ~ '^cw-dpool-[1-9][0-9]{0,9}m-[1-9][0-9]{0,9}mi-[1-9][0-9]{0,9}gi-[0-9a-f]{8}-[0-9a-f]{8}$'
                           ),
    created_at             timestamp with time zone NOT NULL DEFAULT now(),
    updated_at             timestamp with time zone NOT NULL DEFAULT now(),
    CHECK ((state = 'claimed') OR (claimed_environment_id IS NULL)),
    CHECK ((state = 'claimed') OR (claimed_slot_name IS NULL)),
    CHECK (NOT (claimed_environment_id IS NOT NULL AND claimed_slot_name IS NOT NULL))
);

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

CREATE INDEX IF NOT EXISTS idx_blank_pvc_slots_ready
    ON public.blank_pvc_slots (namespace, storage_class, size_gib, created_at ASC)
    WHERE state = 'ready';

CREATE INDEX IF NOT EXISTS idx_blank_pvc_slots_orphaned
    ON public.blank_pvc_slots (updated_at)
    WHERE state = 'claimed' AND claimed_environment_id IS NULL;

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

REVOKE ALL ON FUNCTION public.codewire_blank_pvc_slot_transition() FROM PUBLIC;

DROP TRIGGER IF EXISTS blank_pvc_slots_transition_guard ON public.blank_pvc_slots;
CREATE TRIGGER blank_pvc_slots_transition_guard
    BEFORE UPDATE ON public.blank_pvc_slots
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_blank_pvc_slot_transition();

CREATE TABLE IF NOT EXISTS public.oci_image_cache_entries (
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

CREATE INDEX IF NOT EXISTS idx_oci_image_cache_ready
    ON public.oci_image_cache_entries (namespace, storage_class, canonical_image, size_gib)
    WHERE state = 'ready';

CREATE INDEX IF NOT EXISTS idx_oci_image_cache_lru
    ON public.oci_image_cache_entries (namespace, last_used_at ASC)
    WHERE state = 'ready';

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

DROP TRIGGER IF EXISTS oci_image_cache_entries_guard ON public.oci_image_cache_entries;
CREATE TRIGGER oci_image_cache_entries_guard
    BEFORE UPDATE ON public.oci_image_cache_entries
    FOR EACH ROW EXECUTE FUNCTION public.codewire_oci_image_cache_entry_guard();

CREATE TABLE IF NOT EXISTS public.orchestration_leader (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    pod_ip TEXT NOT NULL,
    internal_port INTEGER NOT NULL CHECK (internal_port BETWEEN 1 AND 65535),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
"#;

/// Connects to `cell-pool-db` and ensures the cell-local pool schema is applied.
pub async fn ensure_cell_pool_schema(database_url: &str) -> anyhow::Result<()> {
    let pool =
        codewire_server_core::db::connect_published(database_url, "cell-pool-migrate").await?;
    ensure_cell_pool_schema_on_pool(&pool).await?;
    pool.close().await;
    Ok(())
}

/// Applies the idempotent `cell-pool-db` schema on an existing pool.
pub async fn ensure_cell_pool_schema_on_pool(pool: &PgPool) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(CELL_POOL_MIGRATION_LOCK_ID)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        r#"CREATE TABLE IF NOT EXISTS public.cell_pool_schema_migrations (
               version integer PRIMARY KEY,
               applied_at timestamp with time zone NOT NULL DEFAULT now()
           )"#,
    )
    .execute(&mut *tx)
    .await?;

    apply_cell_pool_migration_if_missing(&mut tx, 1, CELL_POOL_SCHEMA_V1_SQL, "v1").await?;
    apply_cell_pool_migration_if_missing(
        &mut tx,
        2,
        CELL_POOL_SCHEMA_V2_SQL,
        "v2 (warm_pool_slots.rollout_family)",
    )
    .await?;
    apply_cell_pool_migration_if_missing(
        &mut tx,
        3,
        CELL_POOL_SCHEMA_V3_SQL,
        "v3 (oci_image_cache_entries blue-green refresh)",
    )
    .await?;
    apply_cell_pool_migration_if_missing(
        &mut tx,
        4,
        CELL_POOL_SCHEMA_V4_SQL,
        "v4 (warm_pool_slots.storage_layout)",
    )
    .await?;
    apply_cell_pool_migration_if_missing(
        &mut tx,
        5,
        CELL_POOL_SCHEMA_V5_SQL,
        "v5 (oci_image_cache_entries.storage_node)",
    )
    .await?;
    apply_cell_pool_migration_if_missing(
        &mut tx,
        6,
        CELL_POOL_SCHEMA_V6_SQL,
        "v6 (warm_pool_slots.node_name)",
    )
    .await?;

    tx.commit().await?;
    Ok(())
}

async fn apply_cell_pool_migration_if_missing(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    version: i32,
    sql: &'static str,
    label: &str,
) -> anyhow::Result<()> {
    let applied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.cell_pool_schema_migrations WHERE version = $1)",
    )
    .bind(version)
    .fetch_one(&mut **tx)
    .await?;

    if !applied {
        sqlx::raw_sql(sql).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO public.cell_pool_schema_migrations (version) VALUES ($1)")
            .bind(version)
            .execute(&mut **tx)
            .await?;
        tracing::info!("cell-pool-db: applied schema {label}");
    }
    Ok(())
}

/// Schema DDL for `cell-pool-db` migration 2: rollout_family fallback support (#7979).
pub const CELL_POOL_SCHEMA_V2_SQL: &str = r#"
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
"#;

/// Schema DDL for `cell-pool-db` migration 3: blue-green OCI image cache refresh
/// parity with `0139_oci_image_cache_blue_green.sql`.
///
/// Written idempotently (`IF NOT EXISTS` / `DROP CONSTRAINT IF EXISTS`) so both
/// pre-blue-green databases and databases initialized while V1 briefly carried
/// these columns upgrade cleanly.
pub const CELL_POOL_SCHEMA_V3_SQL: &str = r#"
ALTER TABLE public.oci_image_cache_entries
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_check,
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_snapshot_name_check,
    ADD CONSTRAINT oci_image_cache_entries_snapshot_name_check CHECK (
        snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'
    ),
    ADD COLUMN IF NOT EXISTS refresh_state text,
    ADD COLUMN IF NOT EXISTS refresh_snapshot_name text,
    ADD COLUMN IF NOT EXISTS refresh_pod_name text,
    ADD COLUMN IF NOT EXISTS refresh_pvc_name text,
    ADD COLUMN IF NOT EXISTS refresh_started_at timestamp with time zone,
    ADD COLUMN IF NOT EXISTS retiring_snapshot_name text,
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_state_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_state_check
        CHECK (refresh_state IS NULL OR refresh_state IN ('building', 'snapshotting')),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_snapshot_name_key,
    ADD CONSTRAINT oci_image_cache_entries_refresh_snapshot_name_key
        UNIQUE (refresh_snapshot_name),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_snapshot_name_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_snapshot_name_check
        CHECK (refresh_snapshot_name IS NULL OR refresh_snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pod_name_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_pod_name_check
        CHECK (refresh_pod_name IS NULL OR refresh_pod_name ~ '^cw-ocicache-[0-9a-f]{16}-build-[0-9a-f]{8}$'),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pvc_name_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_pvc_name_check
        CHECK (refresh_pvc_name IS NULL OR refresh_pvc_name ~ '^cw-ocicache-[0-9a-f]{16}-build-[0-9a-f]{8}-workspace$'),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_retiring_snapshot_name_check,
    ADD CONSTRAINT oci_image_cache_entries_retiring_snapshot_name_check
        CHECK (retiring_snapshot_name IS NULL OR retiring_snapshot_name ~ '^cw-ocicache-[0-9a-f]{16}$'),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_ready_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_ready_check
        CHECK (refresh_state IS NULL OR state = 'ready'),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pod_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_pod_check
        CHECK ((refresh_state = 'building') OR (state = 'evicting') OR (refresh_pod_name IS NULL)),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_pvc_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_pvc_check
        CHECK ((refresh_state IN ('building', 'snapshotting')) OR (state = 'evicting') OR (refresh_pvc_name IS NULL)),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_snapshot_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_snapshot_check
        CHECK ((refresh_state IN ('building', 'snapshotting')) OR (state = 'evicting') OR (refresh_snapshot_name IS NULL)),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_distinct_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_distinct_check
        CHECK (refresh_snapshot_name IS NULL OR refresh_snapshot_name <> snapshot_name),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_retiring_distinct_check,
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
"#;

/// Schema DDL for `cell-pool-db` migration 4: `warm_pool_slots.storage_layout`
/// parity with `0140_warm_pool_slot_storage_layout.sql`.
pub const CELL_POOL_SCHEMA_V4_SQL: &str = r#"
ALTER TABLE ONLY public.warm_pool_slots
    ADD COLUMN IF NOT EXISTS storage_layout text DEFAULT 'filesystem'::text NOT NULL;

ALTER TABLE ONLY public.warm_pool_slots
    DROP CONSTRAINT IF EXISTS warm_pool_slots_storage_layout_check,
    ADD CONSTRAINT warm_pool_slots_storage_layout_check
        CHECK (storage_layout = ANY (ARRAY['filesystem'::text, 'block'::text]));
"#;

/// Schema DDL for `cell-pool-db` migration 5: `oci_image_cache_entries`
/// `storage_node` and `refresh_storage_node` parity with
/// `0146_oci_cache_and_checkpoint_storage_node.sql`.
pub const CELL_POOL_SCHEMA_V5_SQL: &str = r#"
ALTER TABLE ONLY public.oci_image_cache_entries
    ADD COLUMN IF NOT EXISTS storage_node text,
    ADD COLUMN IF NOT EXISTS refresh_storage_node text;

ALTER TABLE ONLY public.oci_image_cache_entries
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_storage_node_check,
    ADD CONSTRAINT oci_image_cache_entries_storage_node_check
        CHECK (storage_node IS NULL OR length(btrim(storage_node)) > 0),
    DROP CONSTRAINT IF EXISTS oci_image_cache_entries_refresh_storage_node_check,
    ADD CONSTRAINT oci_image_cache_entries_refresh_storage_node_check
        CHECK (refresh_storage_node IS NULL OR length(btrim(refresh_storage_node)) > 0);
"#;

/// Schema DDL for `cell-pool-db` migration 6: `warm_pool_slots.node_name`
/// parity with `0165_org_host_spread_node_name.sql` (#8536).
pub const CELL_POOL_SCHEMA_V6_SQL: &str = r#"
ALTER TABLE ONLY public.warm_pool_slots
    ADD COLUMN IF NOT EXISTS node_name text NOT NULL DEFAULT '';
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_pool_schema_decouples_environments_fk_and_enforces_single_use_triggers() {
        let sql_lower = CELL_POOL_SCHEMA_V1_SQL.to_ascii_lowercase();
        assert!(
            !sql_lower.contains("references public.environments"),
            "cell-pool-db must not carry a foreign key to EU public.environments"
        );
        assert!(
            !sql_lower.contains("references environments"),
            "cell-pool-db must not carry any foreign key to environments"
        );
        for table in [
            "public.warm_pool_slots",
            "public.blank_pvc_slots",
            "public.oci_image_cache_entries",
            "public.orchestration_leader",
        ] {
            assert!(
                sql_lower.contains(table),
                "cell-pool-db schema must define {table}"
            );
        }
        assert!(sql_lower.contains("warm_pool_slots_transition_guard"));
        assert!(
            sql_lower.contains("old.state in ('leased', 'draining') and new.state <> old.state")
        );
        assert!(sql_lower.contains("blank_pvc_slots_transition_guard"));
        assert!(
            sql_lower.contains("old.state in ('claimed', 'draining') and new.state <> old.state")
        );
        assert!(
            !sql_lower.contains("refresh_state"),
            "V1 DDL must stay pre-blue-green so fresh DBs exercise V3"
        );
        assert!(
            !sql_lower.contains("storage_layout"),
            "V1 DDL must stay pre-storage-layout so fresh DBs exercise V4"
        );
    }

    fn extract_table_columns_from_sql(
        sql: &str,
        table: &str,
    ) -> std::collections::BTreeSet<String> {
        let mut columns = std::collections::BTreeSet::new();
        let lower = sql.to_ascii_lowercase();
        let target_create = format!("create table if not exists public.{table}");
        let target_create_plain = format!("create table public.{table}");
        let mut in_create = false;
        let mut in_alter = false;
        for raw_line in lower.lines() {
            let line = raw_line.split("--").next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with(&target_create) || line.starts_with(&target_create_plain) {
                in_create = true;
                continue;
            }
            if in_create {
                if line.starts_with(");") || line == ")" {
                    in_create = false;
                    continue;
                }
                let first = line.split_whitespace().next().unwrap_or("");
                if !first.is_empty()
                    && !matches!(
                        first,
                        "check"
                            | "unique"
                            | "constraint"
                            | "primary"
                            | "foreign"
                            | "exclude"
                            | "and"
                            | "or"
                            | ")"
                            | "),"
                    )
                    && first.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    let rest = line[first.len()..].trim_start();
                    if rest.starts_with("text")
                        || rest.starts_with("integer")
                        || rest.starts_with("bigint")
                        || rest.starts_with("boolean")
                        || rest.starts_with("timestamp")
                        || rest.starts_with("timestamptz")
                        || rest.starts_with("uuid")
                        || rest.starts_with("jsonb")
                    {
                        columns.insert(first.to_owned());
                    }
                }
                continue;
            }
            if line.starts_with(&format!("alter table public.{table}"))
                || line.starts_with(&format!("alter table only public.{table}"))
            {
                in_alter = true;
            }
            if in_alter {
                if let Some(after_add) = line.strip_prefix("add column if not exists ") {
                    if let Some(col) = after_add.split_whitespace().next() {
                        columns.insert(col.trim_end_matches(',').to_owned());
                    }
                } else if let Some(after_add) = line.strip_prefix("add column ")
                    && let Some(col) = after_add.split_whitespace().next()
                {
                    columns.insert(col.trim_end_matches(',').to_owned());
                }
                if line.ends_with(';') {
                    in_alter = false;
                }
            }
        }
        columns
    }

    #[test]
    fn cell_pool_schema_columns_match_codewire_db_migrations() {
        let migrations_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../codewire-server-core/migrations");
        let mut migration_files: Vec<_> = std::fs::read_dir(&migrations_dir)
            .expect("read codewire-server-core migrations directory")
            .map(|entry| entry.expect("dir entry").path())
            .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("sql"))
            .collect();
        migration_files.sort();
        assert!(
            !migration_files.is_empty(),
            "expected SQL migrations in {}",
            migrations_dir.display()
        );

        let all_codewire_db_sql: String = migration_files
            .iter()
            .map(|path| std::fs::read_to_string(path).expect("read migration sql"))
            .collect::<Vec<_>>()
            .join("\n");
        let all_cell_pool_sql = [
            CELL_POOL_SCHEMA_V1_SQL,
            CELL_POOL_SCHEMA_V2_SQL,
            CELL_POOL_SCHEMA_V3_SQL,
            CELL_POOL_SCHEMA_V4_SQL,
            CELL_POOL_SCHEMA_V5_SQL,
            CELL_POOL_SCHEMA_V6_SQL,
        ]
        .join("\n");

        for table in [
            "warm_pool_slots",
            "blank_pvc_slots",
            "oci_image_cache_entries",
        ] {
            let expected = extract_table_columns_from_sql(&all_codewire_db_sql, table);
            let actual = extract_table_columns_from_sql(&all_cell_pool_sql, table);
            assert!(
                !expected.is_empty(),
                "expected columns for public.{table} from codewire-db migrations"
            );
            assert_eq!(
                actual, expected,
                "cell-pool-db schema for public.{table} drifted from codewire-db migrations"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn cell_pool_db_schema_rejects_leased_or_draining_regression_to_ready() {
        let base_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let mut parsed = url::Url::parse(&base_url).expect("parse TEST_DATABASE_URL");
        let temp_db = format!("cw_cell_pool_test_{}", uuid::Uuid::new_v4().simple());

        let admin_pool = PgPool::connect(&base_url).await.expect("connect admin db");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{temp_db}\""
        )))
        .execute(&admin_pool)
        .await
        .expect("create isolated empty cell-pool-db");

        parsed.set_path(&format!("/{temp_db}"));
        let cell_url = parsed.to_string();
        let pool = PgPool::connect(&cell_url)
            .await
            .expect("connect isolated cell-pool-db");

        let test_result = async {
            ensure_cell_pool_schema_on_pool(&pool)
                .await
                .expect("apply cell-pool-db schema v1");
            // Idempotent second call succeeds cleanly.
            ensure_cell_pool_schema_on_pool(&pool)
                .await
                .expect("re-apply cell-pool-db schema v1");

            let pod_uid = "11111111-1111-1111-1111-111111111111";
            let pvc_uid = "22222222-2222-2222-2222-222222222222";
            let rev = "a".repeat(64);

            // Insert warming -> ready -> leased with an unreferenced env ID (no public.environments table)
            // and verify V4 storage_layout column + check constraint work.
            sqlx::query(
                r#"INSERT INTO public.warm_pool_slots
                       (pod_uid, namespace, pod_name, pod_ip, pool_name, pool_revision,
                        shape, runtime_profile, workspace_pvc_name, workspace_pvc_uid, state,
                        storage_layout)
                   VALUES ($1, 'sandboxes', 'cw-dpool-test-1', '10.103.0.10', 'cw-wpool-default', $2,
                           '2000m-4096mi-20gi', 'standard', 'cw-dpool-test-1-workspace', $3, 'warming',
                           'block')"#,
            )
            .bind(pod_uid)
            .bind(&rev)
            .bind(pvc_uid)
            .execute(&pool)
            .await
            .expect("insert warming slot with storage_layout");

            // Verify V3 blue-green OCI cache columns are present and queryable.
            let blue_green_cols: i64 = sqlx::query_scalar(
                r#"SELECT COUNT(*) FROM information_schema.columns
                   WHERE table_schema = 'public'
                     AND table_name = 'oci_image_cache_entries'
                     AND column_name IN (
                         'refresh_state',
                         'refresh_snapshot_name',
                         'refresh_pod_name',
                         'refresh_pvc_name',
                         'refresh_started_at',
                         'retiring_snapshot_name'
                     )"#,
            )
            .fetch_one(&pool)
            .await
            .expect("query oci_image_cache_entries blue-green columns");
            assert_eq!(blue_green_cols, 6);

            sqlx::query("UPDATE public.warm_pool_slots SET state = 'ready' WHERE pod_uid = $1")
                .bind(pod_uid)
                .execute(&pool)
                .await
                .expect("promote ready");

            sqlx::query(
                "UPDATE public.warm_pool_slots SET state = 'leased', leased_environment_id = 'env-us-remote-1' WHERE pod_uid = $1",
            )
            .bind(pod_uid)
            .execute(&pool)
            .await
            .expect("lease slot without EU environments FK");

            // DB trigger MUST forbid leased -> ready.
            let err = sqlx::query(
                "UPDATE public.warm_pool_slots SET state = 'ready', leased_environment_id = NULL WHERE pod_uid = $1",
            )
            .bind(pod_uid)
            .execute(&pool)
            .await
            .expect_err("DB trigger must forbid leased -> ready transition");
            assert!(
                err.to_string().contains("terminal state is immutable"),
                "unexpected trigger error: {err}"
            );
        }
        .await;

        pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{temp_db}\" WITH (FORCE)"
        )))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
        test_result
    }
}
