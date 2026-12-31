//! Isolated public mutation and private TLS broker process ownership.
//!
//! Neither orchestration (the credential relay) nor the daemon constructs these
//! protected handles.
//! Configuration never falls back to shared service credentials or kubeconfig;
//! schema migrations and authority provisioning belong to their existing owners.

mod config;
mod credential_uses;
mod hardening;

#[cfg(test)]
mod kind;
mod ssh;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tracing_tests;

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use codewire_access::{HttpProvider, builtin_provider_catalog};
use codewire_credential_broker::GitHubAppAuthorizationOwner;
use codewire_credential_broker::credential_uses::CredentialUses;
use codewire_credential_broker::platform::bridge::{
    PlatformBridgeAuthenticator, PlatformCredentialBridgeService,
};
use codewire_credential_broker::platform::keepalive::OAuthKeepAlive;
use codewire_credential_broker::provider_oauth::antigravity::AntigravitySignIn;
use codewire_credential_broker::provider_oauth::claude::ClaudeSignIn;
use codewire_credential_broker::provider_oauth::codex::CodexDeviceLogin;
use codewire_credential_broker::provider_oauth::github::GitHubDeviceLogin;
use codewire_credential_broker::{BrokerUpstreamTransport, ProviderHttpsTransport};
use codewire_platform_credentials::PlatformAccessProfileStore;
use codewire_protected_store::openbao_workload_identity::{
    KubernetesOpenBaoWorkloadIdentity, OpenBaoWorkloadIdentity,
};
use codewire_protected_store::secret_envelope::{
    AwsKmsProvider, DefaultAwsCredentialsProvider, KekProvider, OpenBaoTransitHmac,
    OpenBaoTransitProvider, TransitHmac,
};
use codewire_server_core::auth::AuthState;
use codewire_server_core::connect::ConnectAuthLayer;
use codewire_server_core::http::AppBuilder;
use codewire_tls::{ServerTlsFiles, TlsIncoming};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, PgPool};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
use crate::KubernetesPlatformBridgeAuthenticator;
use crate::mutation::{CredentialMutationOwner, RevocationTransports};
use crate::repositories::GithubRepositoryOwner;
pub use config::{CredentialServiceConfig, RewrapConfig};
pub use hardening::harden_process;

const DATABASE_TIMEOUT: Duration = Duration::from_secs(10);
/// A pooled database connection idle this long is pinged before reuse.
const DATABASE_REPROVE_AFTER_IDLE: Duration = Duration::from_secs(1);
const TRANSPORT_GRACE: Duration = Duration::from_secs(5);

/// Diagnostics when `RUST_LOG` is unset: closed runtime events plus the
/// broker's secret-free per-phase timing lines on their dedicated target.
pub const DEFAULT_LOG_FILTER: &str = "info,codewire_credential_broker::timing=info";

/// Closed failure classes; provider, SQL, filesystem, Kubernetes and transport
/// errors are never retained as a source or formatted into logs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RuntimeError {
    #[error("invalid isolated credential configuration: {0}")]
    Configuration(&'static str),
    #[error("isolated credential database unavailable")]
    Database,
    #[error("isolated credential Kubernetes identity unavailable")]
    Kubernetes,
    #[error("isolated credential OpenBao authority unavailable")]
    OpenBao,
    #[error("isolated credential AWS KMS authority unavailable")]
    AwsKms,
    #[error("credential provider transport unavailable")]
    Provider,
    #[error("credential broker TLS identity unavailable")]
    Tls,
    #[error("credential listener unavailable")]
    Listener,
    #[error("credential HTTP service stopped unexpectedly")]
    Http,
    #[error("credential private service stopped unexpectedly")]
    Private,
    #[error("credential owner cleanup failed")]
    Cleanup,
    #[error("credential shutdown signal unavailable")]
    Signal,
    #[error("credential process hardening unavailable")]
    Hardening,
}

/// Closed, value-blind failure classes for the one-shot `rewrap-keks` command.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum RewrapCommandError {
    #[error("credential-kek-rewrap failure_class=configuration-invalid")]
    Configuration,
    #[error("credential-kek-rewrap failure_class=kubernetes-unavailable")]
    Kubernetes,
    #[error("credential-kek-rewrap failure_class=openbao-unavailable")]
    OpenBao,
    #[error("credential-kek-rewrap failure_class=aws-kms-unavailable")]
    AwsKms,
    #[error("credential-kek-rewrap failure_class=database-unavailable")]
    Database,
    #[error("{0}")]
    Rewrap(#[from] crate::rewrap::RewrapError),
    #[error("credential-kek-rewrap failure_class=rewrap-incomplete")]
    Incomplete(Box<crate::rewrap::KekRewrapReport>),
}

/// Connect to PostgreSQL and both OpenBao Transit KEK authorities, run one
/// value-blind batch rewrap pass across all credential and application
/// envelope tables, and close the pool before returning (#7042).
pub async fn run_rewrap(
    config: RewrapConfig,
) -> Result<crate::rewrap::KekRewrapReport, RewrapCommandError> {
    let options = config
        .database_url
        .parse::<PgConnectOptions>()
        .map_err(|_| RewrapCommandError::Configuration)?
        .application_name("codewire-credential-service-rewrap")
        .disable_statement_logging();
    let pool = tokio::time::timeout(
        DATABASE_TIMEOUT,
        database_pool_options(config.database_max_connections).connect_with(options),
    )
    .await
    .map_err(|_| RewrapCommandError::Database)?
    .map_err(|_| RewrapCommandError::Database)?;

    let outcome = async {
        let kube_config = kube::Config::incluster().map_err(|_| RewrapCommandError::Kubernetes)?;
        let client = build_kube_client(kube_config).map_err(|_| RewrapCommandError::Kubernetes)?;
        let (authorities, _seal) =
            kek_authorities(config.keks, &client)
                .await
                .map_err(|error| match error {
                    RuntimeError::Kubernetes => RewrapCommandError::Kubernetes,
                    RuntimeError::AwsKms => RewrapCommandError::AwsKms,
                    _ => RewrapCommandError::OpenBao,
                })?;
        let credential = authorities.credential_provider();
        let application = authorities.delegation_provider();
        let report =
            crate::rewrap::rewrap_all_envelopes(&pool, credential.as_ref(), application.as_ref())
                .await?;
        if report.totals().failed > 0 {
            return Err(RewrapCommandError::Incomplete(Box::new(report)));
        }
        Ok(report)
    }
    .await;

    pool.close().await;
    outcome
}

/// With hosted placeholders on, every hosted lease reads, and on its first use
/// creates, its environment's placeholder key (#4001). A login that cannot
/// select and insert that table would leave every lease without a placeholder,
/// so startup fails instead.
async fn placeholder_keys_granted(pool: &PgPool) -> Result<(), RuntimeError> {
    if placeholder_keys_privileges(pool)
        .await
        .map_err(|_| RuntimeError::Database)?
    {
        Ok(())
    } else {
        Err(RuntimeError::Configuration(
            "hosted placeholders need SELECT and INSERT on platform_placeholder_keys",
        ))
    }
}

/// Whether this login holds both SELECT and INSERT on the key table; false
/// when the table does not exist.
pub(crate) async fn placeholder_keys_privileges(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(\
             pg_catalog.has_table_privilege(current_user, \
                 pg_catalog.to_regclass('public.platform_placeholder_keys'), 'SELECT') \
             AND pg_catalog.has_table_privilege(current_user, \
                 pg_catalog.to_regclass('public.platform_placeholder_keys'), 'INSERT'), \
             false)",
    )
    .fetch_one(pool)
    .await
}

/// Every projection with a winning secret reads its binding, and a bound
/// secret's lease its value version (#4003): without SELECT on the four
/// binding columns each one would fail at its first read,
/// so the service refuses to start, and a rollout stalls while the version
/// already running keeps serving. Infra's grant lands first.
async fn binding_columns_granted(pool: &PgPool) -> Result<(), RuntimeError> {
    if binding_columns_privileges(pool)
        .await
        .map_err(|_| RuntimeError::Database)?
    {
        Ok(())
    } else {
        Err(RuntimeError::Configuration(
            "application-secret projection needs SELECT on tenant_secrets.binding, binding_id, binding_generation and value_version",
        ))
    }
}

/// Whether this login can SELECT all four binding columns of
/// `tenant_secrets`; false when the table or a column does not exist.
pub(crate) async fn binding_columns_privileges(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) = 4 FROM pg_catalog.pg_attribute a \
         WHERE a.attrelid = pg_catalog.to_regclass('public.tenant_secrets') \
         AND a.attname = ANY(ARRAY['binding','binding_id','binding_generation','value_version']) \
         AND a.attnum > 0 AND NOT a.attisdropped \
         AND pg_catalog.has_column_privilege(current_user, a.attrelid, a.attnum, 'SELECT')",
    )
    .fetch_one(pool)
    .await
}

/// Every hosted projection reads its Pod's first-bind record of bound secrets
/// (#4003, migration 0070), so the service refuses to start without SELECT
/// on that column, as it does for the binding columns above.
async fn first_bind_column_granted(pool: &PgPool) -> Result<(), RuntimeError> {
    if first_bind_column_privileges(pool)
        .await
        .map_err(|_| RuntimeError::Database)?
    {
        Ok(())
    } else {
        Err(RuntimeError::Configuration(
            "application-secret projection needs SELECT on sandbox_workspace_bindings.bound_secrets",
        ))
    }
}

/// Whether this login can SELECT `sandbox_workspace_bindings.bound_secrets`;
/// false when the table or the column does not exist.
pub(crate) async fn first_bind_column_privileges(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) = 1 FROM pg_catalog.pg_attribute a \
         WHERE a.attrelid = pg_catalog.to_regclass('public.sandbox_workspace_bindings') \
         AND a.attname = 'bound_secrets' \
         AND a.attnum > 0 AND NOT a.attisdropped \
         AND pg_catalog.has_column_privilege(current_user, a.attrelid, a.attnum, 'SELECT')",
    )
    .fetch_one(pool)
    .await
}

/// Run the production service using only explicit restricted dependencies.
/// The caller retains the runtime until this returns: dropping this future
/// cannot prove provider or database cleanup after an issued mutation.
pub async fn run(
    config: CredentialServiceConfig,
    shutdown: impl Future<Output = Result<(), RuntimeError>> + Send,
) -> Result<(), RuntimeError> {
    // Config rejects every SQLx/libpq default and requires an explicit nonempty
    // password, so this parser cannot consult pgpass or ambient key files.
    let options = config
        .database_url
        .parse::<PgConnectOptions>()
        .map_err(|_| RuntimeError::Configuration("CREDENTIAL_DATABASE_URL"))?
        .application_name("codewire-credential-service")
        .disable_statement_logging();
    let pool = tokio::time::timeout(
        DATABASE_TIMEOUT,
        database_pool_options(config.database_max_connections).connect_with(options),
    )
    .await
    .map_err(|_| RuntimeError::Database)?
    .map_err(|_| RuntimeError::Database)?;
    let granted = match binding_columns_granted(&pool).await {
        Ok(()) => first_bind_column_granted(&pool).await,
        Err(error) => Err(error),
    };
    let result = match granted {
        Ok(()) => run_connected(config, pool.clone(), shutdown).await,
        Err(error) => Err(error),
    };
    // Every owner has drained before its underlying connection pool closes.
    pool.close().await;
    result
}

/// The credential database pool of the service and of its Kind fixture, at
/// most `max_connections`.
fn database_pool_options(max_connections: u32) -> PgPoolOptions {
    database_pool_options_reproving_after(DATABASE_REPROVE_AFTER_IDLE)
        .max_connections(max_connections)
}

/// sqlx would ping every connection on every acquire, and one lease acquires
/// many times. sqlx already pings each connection when it is released and
/// closes it if that fails, so a connection idle for less than
/// `reprove_after_idle` was proven live that recently and is used as is. A
/// longer-idle one is pinged first; if the ping fails it is closed and
/// replaced, and the caller never sees the failure.
///
/// A connection that dies within that window (a Postgres restart or failover
/// during active use, which fails in-flight statements anyway) fails the one
/// statement that next uses it and is then discarded on release. That lease
/// fails as Unavailable, which ends that Sandbox's bridge epoch; its next
/// request opens a new one.
fn database_pool_options_reproving_after(reprove_after_idle: Duration) -> PgPoolOptions {
    codewire_server_core::db::checked_pool_options()
        .max_connections(config::DEFAULT_DATABASE_MAX_CONNECTIONS)
        .acquire_timeout(Duration::from_secs(5))
        // As every service pool: retired after two minutes, so the pool
        // settles at the concurrency it has needed lately (#6262).
        .max_lifetime(Some(codewire_server_core::db::MAX_LIFETIME))
        .test_before_acquire(false)
        .before_acquire(move |connection, metadata| {
            Box::pin(async move {
                // A rejected connection is closed without logging the error.
                Ok(metadata.idle_for < reprove_after_idle
                    || codewire_server_core::db::is_writable_primary(connection).await)
            })
        })
}

/// The service's KEK authorities and its local-boot seal key, as
/// configured: OpenBao in promotable builds, where the seal (#4003) signs
/// with the credential service's own login.
async fn kek_authorities(
    keks: config::KekAuthorityConfig,
    client: &kube::Client,
) -> Result<
    (
        crate::authority::RuntimeKekAuthorities,
        crate::delegation::BootSeal,
    ),
    RuntimeError,
> {
    Ok(match keks {
        config::KekAuthorityConfig::OpenBao {
            credential,
            application,
            local_boot_seal,
        } => {
            let identity: Arc<dyn OpenBaoWorkloadIdentity> = Arc::new(
                KubernetesOpenBaoWorkloadIdentity::from_env(
                    client.clone(),
                    "CREDENTIAL_BAO_AUDIENCE",
                )
                .map_err(|_| RuntimeError::Kubernetes)?,
            );
            let credential_openbao = Arc::new(
                OpenBaoTransitProvider::new(*credential, identity.clone())
                    .map_err(|_| RuntimeError::OpenBao)?,
            );
            let application_openbao = Arc::new(
                OpenBaoTransitProvider::new(*application, identity)
                    .map_err(|_| RuntimeError::OpenBao)?,
            );
            credential_openbao
                .authority_id()
                .await
                .map_err(|_| RuntimeError::OpenBao)?;
            application_openbao
                .authority_id()
                .await
                .map_err(|_| RuntimeError::OpenBao)?;
            let seal = match local_boot_seal {
                Some(seal) => Some(Arc::new(
                    OpenBaoTransitHmac::new(credential_openbao.clone(), seal.mount, seal.key)
                        .map_err(|_| RuntimeError::OpenBao)?,
                ) as Arc<dyn TransitHmac>),
                None => None,
            };
            (
                crate::authority::RuntimeKekAuthorities::new(
                    credential_openbao,
                    application_openbao,
                ),
                crate::delegation::BootSeal::new(seal),
            )
        }
        config::KekAuthorityConfig::AwsKms(kms_config) => {
            let credentials = Arc::new(
                DefaultAwsCredentialsProvider::from_env(&kms_config)
                    .map_err(|_| RuntimeError::AwsKms)?,
            );
            let provider = Arc::new(
                AwsKmsProvider::new(*kms_config, credentials).map_err(|_| RuntimeError::AwsKms)?,
            );
            provider
                .authority_id()
                .await
                .map_err(|_| RuntimeError::AwsKms)?;
            (
                crate::authority::RuntimeKekAuthorities::new(provider.clone(), provider),
                crate::delegation::BootSeal::default(),
            )
        }
        #[cfg(feature = "kind-e2e")]
        config::KekAuthorityConfig::KindTest => {
            tracing::warn!("using the Kind-only credential KEK test provider");
            let test = Arc::new(codewire_protected_store::secret_envelope::TestKekProvider);
            (
                crate::authority::RuntimeKekAuthorities::new(test.clone(), test),
                crate::delegation::BootSeal::default(),
            )
        }
    })
}

/// Builds the in-cluster Kubernetes client on the shared span-free transport
/// so blackholed API server endpoints fail over across Service dials and
/// trigger TCP/HTTP2 keepalive eviction (#7481).
fn build_kube_client(kube_config: kube::Config) -> kube::Result<kube::Client> {
    codewire_server_core::span_free::kube_client(kube_config)
}

async fn run_connected(
    config: CredentialServiceConfig,
    pool: PgPool,
    shutdown: impl Future<Output = Result<(), RuntimeError>> + Send,
) -> Result<(), RuntimeError> {
    // Explicit in-cluster configuration never searches the user's kubeconfig.
    let kube_config = kube::Config::incluster().map_err(|_| RuntimeError::Kubernetes)?;
    let client = build_kube_client(kube_config).map_err(|_| RuntimeError::Kubernetes)?;
    let (authorities, seal) = kek_authorities(config.keks, &client).await?;
    // The platform process serves many environments. Resolve the finite product
    // destination families; each operation still requires its exact profile lease.
    // This long-lived process is the only broker that keeps provider
    // connections alive between requests; per-environment brokers do not.
    let upstream = ProviderHttpsTransport::resolve_pooled(&std::collections::BTreeSet::from([
        HttpProvider::OpenAiApiKey,
        HttpProvider::CodexOAuth,
        HttpProvider::AnthropicApiKey,
        HttpProvider::AnthropicSubscriptionToken,
        HttpProvider::AnthropicClaudeSignIn,
        HttpProvider::AnthropicBedrock,
        HttpProvider::GeminiApiKey,
        HttpProvider::AmpApiKey,
        HttpProvider::KimiApiKey,
        HttpProvider::ZaiApiKey,
        HttpProvider::AntigravityOAuth,
        HttpProvider::GitHubOAuth,
    ]))
    .await
    .map_err(|_| RuntimeError::Provider)?;
    // GitHub App authorization has a separate fixed transport family, shared
    // by the browser authorization, the App's device login and durable
    // refresh. Guest requests still cannot reach its OAuth exchange or
    // account-discovery endpoints.
    let (github_app_authorization, github_login) = match config.github_app_authorization {
        Some(config) => {
            let transport: Arc<dyn BrokerUpstreamTransport> = Arc::new(
                ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([
                    HttpProvider::GitHubAppAuthorization,
                ]))
                .await
                .map_err(|_| RuntimeError::Provider)?,
            );
            let device = config
                .device_login_config()
                .map_err(|_| RuntimeError::Configuration("GitHub App authorization"))?;
            (
                Some(Arc::new(GitHubAppAuthorizationOwner::new(
                    config,
                    transport.clone(),
                ))),
                Some(GitHubDeviceLogin::new(device, transport)),
            )
        }
        None => {
            tracing::warn!(
                "GitHub App authorization is not configured: CREDENTIAL_GITHUB_APP_CLIENT_ID, CREDENTIAL_GITHUB_APP_CLIENT_SECRET, and CREDENTIAL_GITHUB_APP_SLUG are not set"
            );
            (None, None)
        }
    };
    // Codex device login has its own family: only the three enrollment
    // routes, never the Codex bridge.
    let codex_login = CodexDeviceLogin::new(Arc::new(
        ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([
            HttpProvider::CodexDeviceEnrollment,
        ]))
        .await
        .map_err(|_| RuntimeError::Provider)?,
    ));
    // The Claude sign-in has its own family: Claude's token endpoint and the
    // OAuth profile read only, never the Anthropic route.
    let claude_sign_in = ClaudeSignIn::new(Arc::new(
        ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([
            HttpProvider::ClaudeSignInEnrollment,
        ]))
        .await
        .map_err(|_| RuntimeError::Provider)?,
    ));
    // Antigravity sign-in has its own family: Google's OAuth token endpoint
    // only, never the Cloud Code API routes.
    let antigravity_sign_in = AntigravitySignIn::new(Arc::new(
        ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([
            HttpProvider::AntigravitySignInEnrollment,
        ]))
        .await
        .map_err(|_| RuntimeError::Provider)?,
    ));
    let store = authorities.credential_store(pool.clone());
    // Unbound Pods' interception CAs are forgotten once their Pod leaves the
    // cluster (#5030, #4002).
    let interception_sweep = Some(Arc::new(crate::interception::InterceptionCaSweep::new(
        store.clone(),
        crate::interception::KubernetesPods::new(client.clone()),
    )));
    // Idle rotating OAuth credentials are refreshed by this same process,
    // through the same journal, transport and App owner as on-demand refresh.
    let keepalive = config.oauth_keepalive.map(|keepalive| {
        Arc::new(OAuthKeepAlive::new(
            store.clone(),
            Arc::new(upstream.clone()),
            github_app_authorization.clone(),
            keepalive,
        ))
    });
    let repositories = Arc::new(GithubRepositoryOwner::new(
        pool.clone(),
        store.clone(),
        Arc::new(upstream.clone()),
        github_app_authorization.clone(),
    ));
    let authenticator = authorities.kubernetes_authenticator(
        client.clone(),
        pool.clone(),
        config.relay_namespace.clone(),
    );
    let authenticator = match &config.credential_uses {
        Some(audit) => authenticator.with_identity_minter(Arc::new(audit.clone())),
        None => authenticator,
    };
    let bridge = PlatformCredentialBridgeService::new(
        Arc::new(authenticator),
        store.clone(),
        PlatformAccessProfileStore::new(pool.clone(), builtin_provider_catalog()),
        upstream,
    );
    let bridge = match &github_app_authorization {
        Some(owner) => bridge
            .with_github_app_authorization_owner(owner.clone())
            .map_err(|_| RuntimeError::Configuration("GitHub App authorization owner"))?,
        None => bridge,
    };
    let bridge = hosted_epochs(bridge, config.credential_uses, &pool).await?;
    let bridge = ssh::configure(bridge, &config.runtime_directory)?;
    tracing::info!(
        namespace = %config.sandbox_namespace,
        "interception CAs wired"
    );
    let bridge = bridge
        .with_interception_cas(Arc::new(
            crate::interception::PlatformInterceptionCas::with_metal_vms(
                crate::interception::SandboxPods::new(
                    crate::interception::KubernetesPods::new(client.clone()),
                    config.sandbox_namespace,
                ),
                crate::interception::PostgresMetalVms::new(pool.clone()),
                store.clone(),
            ),
        ))
        .map_err(|_| RuntimeError::Configuration("interception CAs"))?;
    // Revoking a credential also asks its provider, each over a transport
    // that admits only that one request (#4717); GitHub's needs the App.
    let revocation = RevocationTransports {
        codex: revocation_transport(HttpProvider::CodexTokenRevocation).await?,
        antigravity: revocation_transport(HttpProvider::AntigravityTokenRevocation).await?,
        github: if github_app_authorization.is_some() {
            Some(revocation_transport(HttpProvider::GitHubAppTokenRevocation).await?)
        } else {
            None
        },
    };
    let gmail_sign_in = match config.gmail_oauth {
        Some(gmail_config) => {
            let transport = Arc::new(
                ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([
                    HttpProvider::GmailSignInEnrollment,
                ]))
                .await
                .map_err(|_| RuntimeError::Provider)?,
            );
            Some(
                codewire_credential_broker::provider_oauth::gmail::GmailSignIn::new(
                    gmail_config,
                    transport,
                ),
            )
        }
        None => None,
    };
    let slack_sign_in = match config.slack_oauth {
        Some(slack_config) => {
            let transport = Arc::new(
                ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([
                    HttpProvider::SlackSignInEnrollment,
                ]))
                .await
                .map_err(|_| RuntimeError::Provider)?,
            );
            Some(
                codewire_credential_broker::provider_oauth::slack::SlackSignIn::new(
                    slack_config,
                    transport,
                ),
            )
        }
        None => None,
    };
    let notion_sign_in = match config.notion_oauth {
        Some(notion_config) => {
            let transport = Arc::new(
                ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([
                    HttpProvider::NotionSignInEnrollment,
                ]))
                .await
                .map_err(|_| RuntimeError::Provider)?,
            );
            Some(
                codewire_credential_broker::provider_oauth::notion::NotionSignIn::new(
                    notion_config,
                    transport,
                ),
            )
        }
        None => None,
    };
    let mutation = Arc::new(
        CredentialMutationOwner::new(
            pool.clone(),
            store,
            codex_login,
            claude_sign_in,
            antigravity_sign_in,
            github_login,
            github_app_authorization,
        )
        .with_provider_revocation(revocation)
        .with_gmail_sign_in(gmail_sign_in)
        .with_slack_sign_in(slack_sign_in)
        .with_notion_sign_in(notion_sign_in)
        .with_reserved_hosts(config.reserved_hosts),
    );
    crate::mutation::assistant_channels::spawn_sendblue_pairing_confirmation_listener(
        pool.clone(),
        mutation.stop_token(),
    );
    serve_owned(
        Listeners {
            public: config.public_listen,
            public_origin: config.public_origin,
            private: config.private_listen,
            tls: config.private_tls,
            drain: config.shutdown_drain,
        },
        pool,
        authorities.delegation_provider(),
        seal,
        mutation,
        repositories,
        bridge,
        keepalive,
        interception_sweep,
        shutdown,
    )
    .await
}

/// What hosted epochs get beyond their leases: their environment's
/// placeholders (#4001, #4002), and their credential uses reported for the
/// Sandbox audit log (#6189) when orchestration's address is set.
async fn hosted_epochs<A, U>(
    bridge: PlatformCredentialBridgeService<A, U>,
    credential_uses: Option<credential_uses::OrchestrationAudit>,
    pool: &PgPool,
) -> Result<PlatformCredentialBridgeService<A, U>, RuntimeError>
where
    A: PlatformBridgeAuthenticator + 'static,
    U: BrokerUpstreamTransport + Clone + 'static,
{
    placeholder_keys_granted(pool).await?;
    let Some(audit) = credential_uses else {
        return Ok(bridge);
    };
    let uses = CredentialUses::new();
    let bridge = bridge
        .with_credential_uses(uses.clone())
        .map_err(|_| RuntimeError::Configuration("credential use reporting"))?;
    // Best effort for the process's life: what was folded since the last
    // report is lost when the process ends.
    credential_uses::spawn(credential_uses::Reporter::new(uses, audit));
    tracing::info!("credential uses are reported for the Sandbox audit log");
    Ok(bridge)
}

/// A resolved transport for one revocation family (#4717).
async fn revocation_transport(
    family: HttpProvider,
) -> Result<Arc<dyn BrokerUpstreamTransport>, RuntimeError> {
    Ok(Arc::new(
        ProviderHttpsTransport::resolve(&std::collections::BTreeSet::from([family]))
            .await
            .map_err(|_| RuntimeError::Provider)?,
    ))
}

/// The interception CA sweep as this service runs it.
type InterceptionSweep = crate::interception::InterceptionCaSweep<
    Arc<codewire_platform_credentials::PlatformCredentialStore>,
    crate::interception::KubernetesPods,
>;

struct Listeners {
    public: std::net::SocketAddr,
    public_origin: http::HeaderValue,
    private: std::net::SocketAddr,
    tls: ServerTlsFiles,
    /// How long the public listener keeps admitted mutations' responses open
    /// after shutdown begins (#6535).
    drain: Duration,
}

// Generic dependency composition stays private. Synthetic tests can exercise
// these exact listeners/owners without adding production fixture switches.
// Every owner is an explicit argument so one place shows its start and drain.
#[allow(clippy::too_many_arguments)]
async fn serve_owned<A, U>(
    listeners: Listeners,
    pool: PgPool,
    provider: Arc<dyn KekProvider>,
    seal: crate::delegation::BootSeal,
    mutation: Arc<CredentialMutationOwner>,
    repositories: Arc<GithubRepositoryOwner>,
    bridge: PlatformCredentialBridgeService<A, U>,
    keepalive: Option<Arc<OAuthKeepAlive>>,
    interception_sweep: Option<Arc<InterceptionSweep>>,
    shutdown: impl Future<Output = Result<(), RuntimeError>> + Send,
) -> Result<(), RuntimeError>
where
    A: PlatformBridgeAuthenticator + 'static,
    U: BrokerUpstreamTransport + Clone + 'static,
{
    let ready = Arc::new(AtomicBool::new(false));
    let drain = listeners.drain;
    let stop = CancellationToken::new();
    let mut servers = JoinSet::new();
    let result = async {
        listeners
            .tls
            .validate()
            .await
            .map_err(|_| RuntimeError::Tls)?;
        let public = TcpListener::bind(listeners.public)
            .await
            .map_err(|_| RuntimeError::Listener)?;
        let private = TcpListener::bind(listeners.private)
            .await
            .map_err(|_| RuntimeError::Listener)?;
        let incoming =
            TlsIncoming::new(private, listeners.tls.clone()).map_err(|_| RuntimeError::Tls)?;
        let delegation = crate::delegation::router(pool.clone(), provider, bridge.clone(), seal);
        let app = AppBuilder::new("codewire-credential-service")
            .with_routes(delegation)
            .with_health_and_db_probe(pool.clone(), {
                let ready = ready.clone();
                let tls = listeners.tls.clone();
                move || {
                    let ready = ready.clone();
                    let tls = tls.clone();
                    async move {
                        ready.load(Ordering::Acquire)
                            && matches!(
                                tokio::time::timeout(Duration::from_secs(1), tls.validate()).await,
                                Ok(Ok(()))
                            )
                            && ready.load(Ordering::Acquire)
                    }
                }
            })
            .with_connect_routes_auth(
                mutation.router(),
                ConnectAuthLayer::credential_mutation(
                    AuthState { pool: pool.clone() },
                    listeners.public_origin.clone(),
                ),
            )
            .with_connect_routes_auth(
                repositories.router(),
                ConnectAuthLayer::github_repository(AuthState { pool }, listeners.public_origin),
            )
            .into_router();
        let grpc = bridge.clone().into_server();
        let private_stop = stop.clone();
        servers.spawn(async move {
            tonic::transport::Server::builder()
                .layer(codewire_server_core::http::grpc_request_trace_layer())
                .add_service(grpc)
                .serve_with_incoming_shutdown(incoming, private_stop.cancelled_owned())
                .await
                .map_err(|_| RuntimeError::Private)
        });
        let public_stop = stop.clone();
        servers.spawn(async move {
            axum::serve(public, app)
                .with_graceful_shutdown(public_stop.cancelled_owned())
                .await
                .map_err(|_| RuntimeError::Http)
        });
        ready.store(true, Ordering::Release);
        tracing::info!("isolated credential listeners ready");
        if let Some(keepalive) = &keepalive {
            keepalive.start();
        }
        if let Some(sweep) = &interception_sweep {
            sweep.start();
        }
        tokio::select! {
            biased;
            result = shutdown => result,
            result = servers.join_next() => match result {
                Some(Ok(Err(error))) => Err(error),
                _ => Err(RuntimeError::Listener),
            },
        }
    }
    .await;
    ready.store(false, Ordering::Release);
    // Close all admission owners synchronously before allowing transport
    // grace. Then join every owner, including active blocking refresh tasks.
    // Mutations already admitted, such as a device enrollment waiting for its
    // approval, drain instead of being cancelled (#6535).
    mutation.start_drain();
    repositories.start_shutdown();
    bridge.start_shutdown();
    if let Some(keepalive) = &keepalive {
        keepalive.start_shutdown();
    }
    if let Some(sweep) = &interception_sweep {
        sweep.start_shutdown();
    }
    stop.cancel();
    let (mutation_result, (), bridge_result, ()) = tokio::join!(
        async {
            // The public listener's graceful shutdown keeps the drained
            // mutations' open responses; its grace starts once they end.
            let drained = mutation.drain(drain).await;
            if tokio::time::timeout(TRANSPORT_GRACE, async {
                while servers.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                servers.shutdown().await;
            }
            drained
        },
        repositories.shutdown(),
        bridge.shutdown(),
        async {
            // A keep-alive refresh past `begin` reaches its terminal outcome.
            if let Some(keepalive) = &keepalive {
                keepalive.shutdown().await;
            }
            if let Some(sweep) = &interception_sweep {
                sweep.shutdown().await;
            }
        },
    );
    result
        .and(mutation_result.map_err(|_| RuntimeError::Cleanup))
        .and(bridge_result.map_err(|_| RuntimeError::Cleanup))
}
