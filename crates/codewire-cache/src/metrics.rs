//! Lock-free Prometheus metrics for `codewire-cache`.
//!
//! Exposed on internal `GET /metrics` (never routed through the public
//! HTTPRoute, which allows only `/healthz`, `/readyz`, and `/v1/*`).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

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

    pub bytes_uploaded: AtomicU64,
    pub bytes_downloaded: AtomicU64,
}

impl CacheMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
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

        out
    }
}
