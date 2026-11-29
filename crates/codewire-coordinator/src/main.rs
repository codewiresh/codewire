//! `codewire-coordinator` -- Rust tailnet coordinator entry point.

use std::sync::Arc;
use std::time::Duration;

use codewire_coordinator::{
    CoordinatorState, DerpMap, OrchestrationAccessAudit, derp_verify_router, router,
};
use codewire_server_core::auth::AuthState;
use codewire_server_core::{AppBuilder, ServiceConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = ServiceConfig::from_env("coordinator")?;
    let tracing_guard = codewire_server_core::obs::init_with_traces(&cfg)?;
    let derp_map = DerpMap::from_env()?;

    codewire_server_core::migrate::ensure_schema_logged(&cfg.database_url).await?;
    let pool = codewire_server_core::db::connect_published(&cfg.database_url, "main").await?;
    let auth = AuthState { pool: pool.clone() };
    let nats = codewire_server_core::nats::connect_with_login(
        cfg.nats_url.as_deref(),
        cfg.nats_login
            .as_ref()
            .map(|(user, password)| (user.as_str(), password.as_str())),
        cfg.nats_token.as_deref(),
    )
    .await?;
    let mut state = CoordinatorState::new(pool.clone(), cfg.session_secret.clone(), derp_map);
    if let Some(audit) = OrchestrationAccessAudit::from_env()? {
        state = state.with_access_audit(Arc::new(audit));
    }
    state.spawn_revocation_listener();
    if let Some(client) = nats {
        state = state.with_nats_client(client, cfg.nats_kv_replicas).await?;
    }

    // DERP's client admission lookup (#2844), on its own listener so no
    // ingress route reaches it. Unset in local runs and tests.
    let derp_verify = match std::env::var("COORDINATOR_DERP_VERIFY_ADDR") {
        Ok(raw) if !raw.trim().is_empty() => {
            let addr: std::net::SocketAddr = raw.trim().parse()?;
            Some(tokio::spawn(codewire_server_core::serve(
                derp_verify_router(state.clone()),
                addr,
            )))
        }
        _ => None,
    };

    let app = AppBuilder::new("codewire-coordinator")
        .with_health_and_db(pool)
        .with_routes(router(state, auth))
        .into_router();

    let main = codewire_server_core::serve_with_h2_keepalive(
        app,
        cfg.bind_addr,
        codewire_server_core::Http2KeepaliveConfig::new(
            Duration::from_secs(15),
            Duration::from_secs(20),
        ),
    );
    let served = async {
        let Some(derp_verify) = derp_verify else {
            return main.await;
        };
        tokio::pin!(main);
        tokio::select! {
            result = &mut main => result,
            // It ends on its own only at shutdown, or when it cannot bind.
            result = derp_verify => {
                result??;
                main.await
            }
        }
    }
    .await;
    // Flush queued spans before the process exits.
    tracing_guard.shutdown().await;
    served
}
