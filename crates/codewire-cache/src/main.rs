#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use chrono::Utc;
use codewire_cache::config::CacheConfig;
use codewire_cache::disk_lru::DiskLruObjectStore;
use codewire_cache::index::{
    CacheIndexStore, DEFAULT_DELETION_BATCH_SIZE, PgCacheIndexStore, run_blob_deletion_batch,
};
use codewire_cache::jwks::HttpJwksProvider;
use codewire_cache::metrics::CacheMetrics;
use codewire_cache::policy::{CachedPolicyStore, PgPolicyStore};
use codewire_cache::routes::{CacheAppState, build_router, inflight_body_budget};
use codewire_cache::storage::{ObjectStore, S3ObjectStore};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let cfg = CacheConfig::from_env().context("load codewire-cache config")?;
    let pool = codewire_server_core::db::checked_pool_options()
        .max_connections(8)
        .min_connections(0)
        .connect_lazy(&cfg.database_url)
        .context("create postgres pool")?;

    let policy = Arc::new(CachedPolicyStore::new(
        Arc::new(PgPolicyStore::new(pool)),
        Duration::from_secs(cfg.policy_cache_ttl_secs),
    ));
    let index: Option<Arc<dyn CacheIndexStore>> = match cfg.index_database_url.as_deref() {
        Some(index_url) => {
            let index_pool = codewire_server_core::db::checked_pool_options()
                .max_connections(16)
                .min_connections(0)
                .connect(index_url)
                .await
                .context("connect dedicated codewire-cache-db pool")?;
            let store = PgCacheIndexStore::new(index_pool);
            store
                .run_migrations()
                .await
                .context("run codewire-cache-db migrations")?;
            tracing::info!("connected dedicated codewire-cache-db index");
            Some(Arc::new(store))
        }
        None => {
            tracing::info!(
                "CACHE_INDEX_DATABASE_URL not set; running in stateless Slice 1 object mode"
            );
            None
        }
    };
    let jwks = Arc::new(HttpJwksProvider::new(cfg.allowlisted_issuers.clone()));
    let s3_storage: Arc<dyn ObjectStore> =
        Arc::new(S3ObjectStore::new(cfg.s3.clone()).context("init S3 object store")?);
    let (storage, metrics): (Arc<dyn ObjectStore>, Arc<CacheMetrics>) =
        match cfg.local_cache_dir.clone() {
            Some(dir) => {
                tracing::info!(
                    dir = %dir.display(),
                    max_bytes = cfg.local_cache_max_bytes,
                    "enabling node-local NVMe LRU cache tier"
                );
                let lru = Arc::new(
                    DiskLruObjectStore::open(
                        dir,
                        cfg.local_cache_max_bytes,
                        cfg.max_object_bytes,
                        s3_storage,
                    )
                    .await
                    .context("init local NVMe LRU cache")?,
                );
                let metrics = Arc::new(CacheMetrics::new().with_local_tier(lru.stats()));
                (lru, metrics)
            }
            None => (s3_storage, Arc::new(CacheMetrics::new())),
        };

    let state = Arc::new(CacheAppState {
        cache_origin: cfg.cache_origin.clone(),
        identity_issuer_base: cfg.identity_issuer_base.clone(),
        max_object_bytes: cfg.max_object_bytes,
        inflight_body_budget: inflight_body_budget(cfg.max_inflight_body_bytes),
        policy,
        index: index.clone(),
        jwks,
        signer: cfg.signing_keys,
        storage: storage.clone(),
        metrics: metrics.clone(),
    });

    let gc_handle = index.map(|gc_index| {
        let gc_storage = storage.clone();
        let gc_metrics = metrics.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                match run_blob_deletion_batch(
                    gc_index.as_ref(),
                    gc_storage.as_ref(),
                    gc_metrics.as_ref(),
                    Utc::now(),
                    DEFAULT_DELETION_BATCH_SIZE,
                )
                .await
                {
                    Ok(summary)
                        if summary.expired_evicted > 0
                            || summary.deleted > 0
                            || summary.failed > 0 =>
                    {
                        tracing::info!(
                            expired_evicted = summary.expired_evicted,
                            deleted = summary.deleted,
                            failed = summary.failed,
                            "cache blob GC batch completed"
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "cache blob GC batch failed");
                    }
                }
            }
        })
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(cfg.listen_addr)
        .await
        .with_context(|| format!("bind {}", cfg.listen_addr))?;
    tracing::info!(addr = %cfg.listen_addr, origin = %cfg.cache_origin, "codewire-cache listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve codewire-cache")?;
    if let Some(handle) = gc_handle {
        handle.abort();
    }
    tracing::info!("codewire-cache shutdown complete");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => tracing::info!("received SIGINT, draining codewire-cache"),
        () = terminate => tracing::info!("received SIGTERM, draining codewire-cache"),
    }
}
