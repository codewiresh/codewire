//! Orchestration's side of hosted egress (#4000): admitting a guest's egress
//! stream for the cw-egress on its node, the policy each sandbox enforces,
//! and what cw-egress reports back. Served as `EgressService` on the
//! internal-connect listener.
//!
//! cw-egress itself needs no Kubernetes Role or ClusterRole: orchestration
//! reviews every token and reads every Pod, with the TokenReview and Pod
//! access it already has.

use std::sync::Arc;

use sqlx::PgPool;

use crate::runtime::{RuntimeAttestation, RuntimeDriver};
use crate::workspace_binding::PgBindingStore;

pub mod admission;
pub mod assignment;
pub mod confidential_hold;
mod enforcement_audit;
pub mod front_door_hosts;
pub mod gateway_check;
pub mod interception_ca;
pub mod interception_trust;
pub(crate) mod leader_forward;
pub mod lockdown;
pub mod own_mode;
pub mod pre_switch;
pub mod reapply;
pub mod reports;
pub mod service;
pub mod settings;
pub mod startup;

/// What the egress service takes from the rest of orchestration: hosted
/// interception's inputs (#4001) and the organization policy store's switch.
#[derive(Default)]
pub struct ServiceInputs {
    /// The credential relay's admitted epochs, which front-door sessions join.
    pub front_doors: Option<Arc<crate::front_door::FrontDoorEpochs>>,
    /// The credential service's private origin, which makes each Pod's CA.
    pub credential_broker: Option<String>,
    /// The platform network policy store's switch. While it is off every
    /// environment is assigned `open` (#6120).
    pub network_policies: bool,
    /// Optional pre-constructed [`PgBindingStore`] shared with
    /// `WorkspaceBindingState` so orchestration does not open two duplicate
    /// binding pools per Pod.
    pub bindings: Option<Arc<PgBindingStore>>,
    /// Optional pre-constructed [`interception_ca::InterceptionCaSource`]
    /// shared with `WorkerContext` so `EgressService::Admit` and `metal-v2`
    /// create pre-warming reuse one HTTP/2 TLS channel to the credential
    /// service.
    pub interception_cas: Option<Arc<dyn interception_ca::InterceptionCaSource>>,
}

/// Builds the shared relay-authenticated `EnsureInterceptionCa` client when a
/// platform credential broker origin is configured.
pub fn build_interception_cas(
    credential_broker: Option<&str>,
) -> anyhow::Result<Option<Arc<dyn interception_ca::InterceptionCaSource>>> {
    match credential_broker {
        None => Ok(None),
        Some(origin) => Ok(Some(Arc::new(interception_ca::RelayInterceptionCas::new(
            codewire_tls::ClientTlsEndpoint::new(
                origin.to_owned(),
                std::path::PathBuf::from(
                    crate::credential_relay_client::CREDENTIAL_RELAY_BROKER_ROOTS_FILE,
                ),
            )?,
            std::path::PathBuf::from(codewire_daemon_proto::CREDENTIAL_RELAY_TOKEN_PATH),
        ))
            as Arc<dyn interception_ca::InterceptionCaSource>)),
    }
}

/// The service's state with `settings` whenever the broker settings are read,
/// with the switch on or off (#6070), so a broker Sandbox is served whatever
/// the switch says; `None` without them (`settings` is `None` then too), and
/// nothing serves `EgressService`. It authorizes each caller the same way either way.
/// cw-egress runs in orchestration's own namespace (`POD_NAMESPACE`), and its
/// callers are accepted only from there.
pub fn service_state(
    settings: Option<settings::EgressSettings>,
    runtime: Option<Arc<dyn RuntimeDriver>>,
    database_url: &str,
    pool: PgPool,
    server_namespace: &str,
    sandbox_namespace: &str,
    inputs: ServiceInputs,
) -> anyhow::Result<Option<service::EgressServiceState>> {
    let ServiceInputs {
        front_doors,
        credential_broker,
        network_policies,
        bindings,
        interception_cas,
    } = inputs;
    let Some(settings) = settings else {
        return Ok(None);
    };
    let runtime =
        runtime.ok_or_else(|| anyhow::anyhow!("hosted egress needs the Kubernetes runtime"))?;
    anyhow::ensure!(
        !server_namespace.trim().is_empty(),
        "hosted egress needs POD_NAMESPACE, the namespace cw-egress runs in"
    );
    let attestation: Arc<dyn RuntimeAttestation> = runtime;
    // An intercepting sandbox's admission carries its CA certificate, which
    // only the credential service can make (#4001, #4002). Every broker-mode
    // Sandbox intercepts when hosted egress is on; a Pod whose trust record
    // carries a CA still gets it when hosted egress is off (#6200), so the
    // source exists wherever the credential runtime does.
    let interception_cas = match interception_cas {
        Some(shared) => Some(shared),
        None => match credential_broker {
            None if settings.enabled => {
                anyhow::bail!("hosted interception needs the platform credential runtime")
            }
            other => build_interception_cas(other.as_deref())?,
        },
    };
    let bindings = match bindings {
        Some(shared) => shared,
        None => Arc::new(PgBindingStore::connect_lazy(database_url)?),
    };
    let leader_forwarder =
        leader_forward::LeaderForwarder::from_env(pool.clone(), server_namespace.to_owned());
    Ok(Some(service::EgressServiceState {
        attestation,
        bindings,
        pool,
        network_policies,
        server_namespace: server_namespace.to_owned(),
        sandbox_namespace: sandbox_namespace.to_owned(),
        // No deployment sets a platform allow (see `settings::PLATFORM_ALLOWS`).
        platform: Vec::new(),
        interception: {
            assignment::check_interception_bindings(settings.enabled)?;
            settings.enabled
        },
        confidential_interception: settings.confidential_interception,
        starts: Default::default(),
        front_doors,
        interception_cas,
        // No startup sweep to wait for unless the caller gives one ([`mount`]).
        reapplied: reapply::PoliciesReapplied::finished(),
        // No drain unless the caller gives one ([`mount`]).
        draining: tokio_util::sync::CancellationToken::new(),
        // No interception wakeup hub unless the caller gives one ([`mount`]).
        interception_notifications: None,
        leader_forwarder,
    }))
}

/// Inputs from the service's configuration needed to mount `EgressService`.
pub struct EgressMountContext<'a> {
    pub broker_enabled: bool,
    pub runtime: Option<Arc<dyn crate::runtime::RuntimeDriver>>,
    pub pool: sqlx::PgPool,
    pub pod_namespace: &'a str,
    pub sandbox_namespace: &'a str,
    pub network_policies: bool,
    pub credential_broker: Option<String>,
    pub draining: tokio_util::sync::CancellationToken,
    pub kube: Option<kube::Client>,
    pub bindings: Option<Arc<PgBindingStore>>,
    pub interception_cas: Option<Arc<dyn interception_ca::InterceptionCaSource>>,
}

/// The internal listener's router, with `EgressService` mounted whenever the
/// deployment has the broker settings. Every method authenticates cw-egress by
/// TokenReview of its own token, so the mount carries no layer;
/// WatchAssignment streams. It decides no lockdown until `reapplied`, the
/// startup re-apply of broker policies, has finished ([`reapply`]).
pub fn mount(
    app: codewire_server_core::http::AppBuilder,
    ctx: EgressMountContext<'_>,
    database_url: &str,
    settings: settings::EgressSettings,
    front_doors: Option<Arc<crate::front_door::FrontDoorEpochs>>,
    reapplied: Arc<reapply::PoliciesReapplied>,
    interception_notifications: Option<Arc<crate::workspace_binding::InterceptionNotifications>>,
) -> anyhow::Result<axum::Router> {
    let state = service_state(
        ctx.broker_enabled.then_some(settings),
        ctx.runtime,
        database_url,
        ctx.pool,
        ctx.pod_namespace,
        ctx.sandbox_namespace,
        ServiceInputs {
            front_doors,
            network_policies: ctx.network_policies,
            credential_broker: ctx.credential_broker,
            bindings: ctx.bindings,
            interception_cas: ctx.interception_cas,
        },
    )?;
    Ok(match state {
        Some(state) => {
            let state = Arc::new(service::EgressServiceState {
                reapplied,
                draining: ctx.draining,
                interception_notifications,
                ..state
            });
            spawn_report_sweep(state.pool.clone());
            if let Some(kube) = ctx.kube {
                interception_trust::spawn_sweep(
                    state.pool.clone(),
                    kube::Api::namespaced(kube.clone(), &state.sandbox_namespace),
                );
                front_door_hosts::spawn_sweep(
                    state.pool.clone(),
                    kube::Api::namespaced(kube, &state.sandbox_namespace),
                );
            }
            app.with_connect_routes(service::egress_router(state))
        }
        None => app,
    }
    .into_router())
}

/// How often orchestration deletes the enforcement rows of Pods that are
/// gone ([`reports::sweep`]).
pub const REPORT_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

fn spawn_report_sweep(pool: PgPool) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(REPORT_SWEEP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match reports::sweep(&pool).await {
                Ok(0) => {}
                Ok(swept) => tracing::info!(swept, "swept egress enforcement rows of gone Pods"),
                Err(error) => tracing::warn!(%error, "egress enforcement sweep failed"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> PgPool {
        PgPool::connect_lazy("postgres://unused@127.0.0.1:1/unused").unwrap()
    }

    #[tokio::test]
    async fn nothing_is_served_without_the_broker_settings() {
        // Without them nothing else is needed: no runtime, no namespace.
        let state = service_state(
            None,
            None,
            "postgres://unused",
            pool(),
            "",
            "",
            ServiceInputs::default(),
        )
        .unwrap();
        assert!(state.is_none());
    }

    /// #6070: with the switch off and the broker settings kept, the service
    /// is mounted, so broker Sandboxes are still served.
    #[tokio::test]
    async fn the_switch_off_with_the_broker_settings_still_serves() {
        let client = kube::Client::new(
            tower::service_fn(|_: axum::http::Request<kube::client::Body>| async {
                Ok::<_, std::convert::Infallible>(
                    axum::http::Response::builder()
                        .status(404)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
            }),
            "dev",
        );
        let runtime =
            crate::runtime::kubernetes::KubernetesDriver::shared(client, Default::default());
        let state = service_state(
            Some(settings::EgressSettings::default()),
            Some(runtime),
            "postgres://unused",
            pool(),
            "dev",
            "sb",
            ServiceInputs::default(),
        )
        .unwrap()
        .expect("mounted with the switch off");
        assert!(!state.interception && state.interception_cas.is_none());
    }

    #[tokio::test]
    async fn on_without_a_runtime_namespace_or_credential_broker_fails_startup() {
        let on = || settings::EgressSettings {
            enabled: true,
            confidential_interception: false,
        };
        let with_broker = || ServiceInputs {
            front_doors: None,
            credential_broker: Some("https://credentials.codewire.test".into()),
            network_policies: true,
            ..Default::default()
        };
        assert!(
            service_state(
                Some(on()),
                None,
                "postgres://unused",
                pool(),
                "dev",
                "sb",
                with_broker()
            )
            .is_err()
        );
        // Startup builds the state without calling Kubernetes.
        let client = kube::Client::new(
            tower::service_fn(|_: axum::http::Request<kube::client::Body>| async {
                Ok::<_, std::convert::Infallible>(
                    axum::http::Response::builder()
                        .status(404)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
            }),
            "dev",
        );
        let runtime =
            crate::runtime::kubernetes::KubernetesDriver::shared(client, Default::default());
        assert!(
            service_state(
                Some(on()),
                Some(runtime.clone()),
                "postgres://unused",
                pool(),
                " ",
                "sb",
                with_broker(),
            )
            .is_err()
        );
        // Hosted egress always intercepts broker-mode Sandboxes (#4002), and
        // an intercepting admission carries a CA only the credential service
        // can make, so hosted egress needs the platform credential runtime.
        assert!(
            service_state(
                Some(on()),
                Some(runtime.clone()),
                "postgres://unused",
                pool(),
                "dev",
                "sb",
                ServiceInputs::default(),
            )
            .is_err()
        );
        let state = service_state(
            Some(on()),
            Some(runtime.clone()),
            "postgres://unused",
            pool(),
            "dev",
            "sb",
            with_broker(),
        )
        .unwrap()
        .unwrap();
        assert!(state.interception);
        assert!(state.interception_cas.is_some());
        // The store's switch reaches the assignment (#6120).
        assert!(state.network_policies);
        // With hosted egress off (#6070), a Pod whose trust record carries a
        // CA still gets it (#6200).
        let off = service_state(
            Some(settings::EgressSettings::default()),
            Some(runtime),
            "postgres://unused",
            pool(),
            "dev",
            "sb",
            ServiceInputs {
                front_doors: None,
                credential_broker: Some("https://credentials.codewire.test".into()),
                network_policies: false,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(!off.interception && off.interception_cas.is_some());
    }
}
