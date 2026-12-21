//! Lock-free Prometheus metrics for `codewire-cache`.
//!
//! Exposed on internal `GET /metrics` (never routed through the public
//! HTTPRoute, which allows only `/healthz`, `/readyz`, and `/v1/*`).

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::disk_lru::DiskLruStats;

#[derive(Default)]
pub struct CacheMetrics {
    pub oidc_exchange_ok: AtomicU64,
    pub oidc_exchange_invalid_jwt: AtomicU64,
    pub oidc_exchange_forbidden: AtomicU64,
    pub oidc_exchange_bad_request: AtomicU64,
    pub oidc_exchange_internal_error: AtomicU64,

    pub webdav_hit: AtomicU64,
    pub webdav_miss: AtomicU64,
    pub webdav_put: AtomicU64,
    pub webdav_error: AtomicU64,

    pub cas_hit: AtomicU64,
    pub cas_miss: AtomicU64,
    pub cas_put_created: AtomicU64,
    pub cas_put_idempotent: AtomicU64,
    pub cas_digest_mismatch: AtomicU64,
    pub cas_error: AtomicU64,

    pub turbo_hit: AtomicU64,
    pub turbo_miss: AtomicU64,
    pub turbo_put: AtomicU64,
    pub turbo_error: AtomicU64,

    pub gha_hit: AtomicU64,
    pub gha_miss: AtomicU64,
    pub gha_put: AtomicU64,
    pub gha_error: AtomicU64,

    pub blob_deletions_completed: AtomicU64,
    pub blob_deletions_failed: AtomicU64,
    pub blob_deletions_bytes_reclaimed: AtomicU64,
    pub blob_deletions_pending: AtomicU64,

    pub sweeper_is_leader: AtomicU64,
    pub sweeper_runs_ok: AtomicU64,
    pub sweeper_runs_error: AtomicU64,
    pub evictions_expired_total: AtomicU64,
    pub evictions_lru_non_protected_total: AtomicU64,
    pub evictions_lru_protected_total: AtomicU64,
    pub evicted_bytes_total: AtomicU64,

    pub bytes_uploaded: AtomicU64,
    pub bytes_downloaded: AtomicU64,

    local_tier: Option<Arc<DiskLruStats>>,
}

impl CacheMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_local_tier(mut self, stats: Arc<DiskLruStats>) -> Self {
        self.local_tier = Some(stats);
        self
    }

    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    pub fn set(gauge: &AtomicU64, value: u64) {
        gauge.store(value, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1536);
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);

        let _ = writeln!(
            out,
            "# HELP codewire_cache_oidc_exchanges_total Total OIDC token exchange attempts by outcome."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_oidc_exchanges_total counter");
        let _ = writeln!(
            out,
            "codewire_cache_oidc_exchanges_total{{outcome=\"ok\"}} {}",
            load(&self.oidc_exchange_ok)
        );
        let _ = writeln!(
            out,
            "codewire_cache_oidc_exchanges_total{{outcome=\"invalid_jwt\"}} {}",
            load(&self.oidc_exchange_invalid_jwt)
        );
        let _ = writeln!(
            out,
            "codewire_cache_oidc_exchanges_total{{outcome=\"forbidden\"}} {}",
            load(&self.oidc_exchange_forbidden)
        );
        let _ = writeln!(
            out,
            "codewire_cache_oidc_exchanges_total{{outcome=\"bad_request\"}} {}",
            load(&self.oidc_exchange_bad_request)
        );
        let _ = writeln!(
            out,
            "codewire_cache_oidc_exchanges_total{{outcome=\"internal_error\"}} {}",
            load(&self.oidc_exchange_internal_error)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_operations_total Total cache data-plane operations by protocol and outcome."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_operations_total counter");
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"webdav\",outcome=\"hit\"}} {}",
            load(&self.webdav_hit)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"webdav\",outcome=\"miss\"}} {}",
            load(&self.webdav_miss)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"webdav\",outcome=\"put\"}} {}",
            load(&self.webdav_put)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"webdav\",outcome=\"error\"}} {}",
            load(&self.webdav_error)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"cas\",outcome=\"hit\"}} {}",
            load(&self.cas_hit)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"cas\",outcome=\"miss\"}} {}",
            load(&self.cas_miss)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"cas\",outcome=\"put_created\"}} {}",
            load(&self.cas_put_created)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"cas\",outcome=\"put_idempotent\"}} {}",
            load(&self.cas_put_idempotent)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"cas\",outcome=\"digest_mismatch\"}} {}",
            load(&self.cas_digest_mismatch)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"cas\",outcome=\"error\"}} {}",
            load(&self.cas_error)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"turbo\",outcome=\"hit\"}} {}",
            load(&self.turbo_hit)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"turbo\",outcome=\"miss\"}} {}",
            load(&self.turbo_miss)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"turbo\",outcome=\"put\"}} {}",
            load(&self.turbo_put)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"turbo\",outcome=\"error\"}} {}",
            load(&self.turbo_error)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"gha\",outcome=\"hit\"}} {}",
            load(&self.gha_hit)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"gha\",outcome=\"miss\"}} {}",
            load(&self.gha_miss)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"gha\",outcome=\"put\"}} {}",
            load(&self.gha_put)
        );
        let _ = writeln!(
            out,
            "codewire_cache_operations_total{{protocol=\"gha\",outcome=\"error\"}} {}",
            load(&self.gha_error)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_blob_deletions_total Total async cache blob GC deletions by outcome."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_blob_deletions_total counter");
        let _ = writeln!(
            out,
            "codewire_cache_blob_deletions_total{{outcome=\"completed\"}} {}",
            load(&self.blob_deletions_completed)
        );
        let _ = writeln!(
            out,
            "codewire_cache_blob_deletions_total{{outcome=\"failed\"}} {}",
            load(&self.blob_deletions_failed)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_blob_deletions_bytes_total Total object-storage bytes reclaimed by async blob GC."
        );
        let _ = writeln!(
            out,
            "# TYPE codewire_cache_blob_deletions_bytes_total counter"
        );
        let _ = writeln!(
            out,
            "codewire_cache_blob_deletions_bytes_total {}",
            load(&self.blob_deletions_bytes_reclaimed)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_blob_deletions_pending Current number of pending tombstone rows in cache_blob_deletions."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_blob_deletions_pending gauge");
        let _ = writeln!(
            out,
            "codewire_cache_blob_deletions_pending {}",
            load(&self.blob_deletions_pending)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_sweeper_leader Whether this replica currently holds the cache sweeper advisory lock (1=leader, 0=standby)."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_sweeper_leader gauge");
        let _ = writeln!(
            out,
            "codewire_cache_sweeper_leader {}",
            load(&self.sweeper_is_leader)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_sweeper_runs_total Total background cache sweeper cycles by outcome."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_sweeper_runs_total counter");
        let _ = writeln!(
            out,
            "codewire_cache_sweeper_runs_total{{outcome=\"ok\"}} {}",
            load(&self.sweeper_runs_ok)
        );
        let _ = writeln!(
            out,
            "codewire_cache_sweeper_runs_total{{outcome=\"error\"}} {}",
            load(&self.sweeper_runs_error)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_evictions_total Total cache objects evicted by reason."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_evictions_total counter");
        let _ = writeln!(
            out,
            "codewire_cache_evictions_total{{reason=\"expired\"}} {}",
            load(&self.evictions_expired_total)
        );
        let _ = writeln!(
            out,
            "codewire_cache_evictions_total{{reason=\"lru_non_protected\"}} {}",
            load(&self.evictions_lru_non_protected_total)
        );
        let _ = writeln!(
            out,
            "codewire_cache_evictions_total{{reason=\"lru_protected\"}} {}",
            load(&self.evictions_lru_protected_total)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_evicted_bytes_total Total cache bytes evicted by LRU quota enforcement."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_evicted_bytes_total counter");
        let _ = writeln!(
            out,
            "codewire_cache_evicted_bytes_total {}",
            load(&self.evicted_bytes_total)
        );

        let _ = writeln!(
            out,
            "# HELP codewire_cache_bytes_total Total cache payload bytes transferred by direction."
        );
        let _ = writeln!(out, "# TYPE codewire_cache_bytes_total counter");
        let _ = writeln!(
            out,
            "codewire_cache_bytes_total{{direction=\"upload\"}} {}",
            load(&self.bytes_uploaded)
        );
        let _ = writeln!(
            out,
            "codewire_cache_bytes_total{{direction=\"download\"}} {}",
            load(&self.bytes_downloaded)
        );

        if let Some(ref local) = self.local_tier {
            let _ = writeln!(
                out,
                "# HELP codewire_cache_local_tier_total Total node-local NVMe LRU tier operations by outcome."
            );
            let _ = writeln!(out, "# TYPE codewire_cache_local_tier_total counter");
            let _ = writeln!(
                out,
                "codewire_cache_local_tier_total{{outcome=\"hit\"}} {}",
                load(&local.hits)
            );
            let _ = writeln!(
                out,
                "codewire_cache_local_tier_total{{outcome=\"miss\"}} {}",
                load(&local.misses)
            );
            let _ = writeln!(
                out,
                "codewire_cache_local_tier_total{{outcome=\"put\"}} {}",
                load(&local.puts)
            );
            let _ = writeln!(
                out,
                "codewire_cache_local_tier_total{{outcome=\"eviction\"}} {}",
                load(&local.evictions)
            );
            let _ = writeln!(
                out,
                "codewire_cache_local_tier_total{{outcome=\"error\"}} {}",
                load(&local.errors)
            );
            let _ = writeln!(
                out,
                "# HELP codewire_cache_local_tier_bytes Current bytes stored in the node-local NVMe LRU tier."
            );
            let _ = writeln!(out, "# TYPE codewire_cache_local_tier_bytes gauge");
            let _ = writeln!(
                out,
                "codewire_cache_local_tier_bytes {}",
                load(&local.current_bytes)
            );
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_prometheus_includes_local_tier_metrics_when_attached() {
        let local = Arc::new(DiskLruStats::default());
        local.hits.store(7, Ordering::Relaxed);
        local.misses.store(2, Ordering::Relaxed);
        local.puts.store(3, Ordering::Relaxed);
        local.evictions.store(1, Ordering::Relaxed);
        local.current_bytes.store(4096, Ordering::Relaxed);

        let text = CacheMetrics::new()
            .with_local_tier(local)
            .render_prometheus();
        assert!(text.contains(r#"codewire_cache_local_tier_total{outcome="hit"} 7"#));
        assert!(text.contains(r#"codewire_cache_local_tier_total{outcome="miss"} 2"#));
        assert!(text.contains(r#"codewire_cache_local_tier_total{outcome="put"} 3"#));
        assert!(text.contains(r#"codewire_cache_local_tier_total{outcome="eviction"} 1"#));
        assert!(text.contains("codewire_cache_local_tier_bytes 4096"));
    }
}
