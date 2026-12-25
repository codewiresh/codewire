//! `codewire-idp` — entry point.
//!
//! Assembles the OIDC [`Provider`](codewire_oidc::Provider) from the Postgres
//! stores + Codewire glue and serves it: discovery, JWKS, authorize, token
//! (authorization_code + refresh_token), userinfo, introspection, revocation,
//! end_session, and RFC 8628 device flow, plus the Codewire resume-after-login
//! callback and browser device-verification route — alongside
//! health/readiness.

use anyhow::Context as _;
use codewire_server_core::auth::AuthState;
use codewire_server_core::{AppBuilder, ServiceConfig};
use std::ffi::OsString;
use std::net::SocketAddr;

/// Where `/metrics` is served on its own (#4546). Prometheus runs on host
/// networking, which no NetworkPolicy peer can name, so the port Prometheus
/// scrapes admits any source and serves nothing but metrics, while the API
/// port admits only the edge and the dashboard.
const METRICS_ADDR_ENV: &str = "IDP_METRICS_ADDR";
const DEFAULT_METRICS_ADDR: &str = "0.0.0.0:8092";

fn metrics_addr(value: Option<&str>) -> anyhow::Result<SocketAddr> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_METRICS_ADDR)
        .parse()
        .with_context(|| {
            format!("{METRICS_ADDR_ENV} must be a socket address such as {DEFAULT_METRICS_ADDR}")
        })
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CommandMode {
    Serve,
    RewrapSigningKeks,
    /// Setup makes the server's admin (#4121); the password is on stdin.
    CreateAdmin {
        email: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match parse_command(std::env::args_os().skip(1))? {
        CommandMode::Serve => serve().await,
        CommandMode::RewrapSigningKeks => rewrap_signing_keks().await,
        CommandMode::CreateAdmin { email } => create_admin(&email).await,
    }
}

fn parse_command(args: impl IntoIterator<Item = OsString>) -> anyhow::Result<CommandMode> {
    let mut args = args.into_iter();
    match (args.next(), args.next(), args.next(), args.next()) {
        (None, None, None, None) => Ok(CommandMode::Serve),
        (Some(command), None, None, None) if command == "rewrap-signing-keks" => {
            Ok(CommandMode::RewrapSigningKeks)
        }
        (Some(command), Some(flag), Some(email), None)
            if command == "create-admin" && flag == "--email" =>
        {
            let email = email
                .into_string()
                .map_err(|_| anyhow::anyhow!("the admin's email must be UTF-8"))?;
            Ok(CommandMode::CreateAdmin { email })
        }
        _ => anyhow::bail!(
            "usage: codewire-idp [rewrap-signing-keks | create-admin --email <address>]"
        ),
    }
}

async fn rewrap_signing_keks() -> anyhow::Result<()> {
    let database_url = codewire_server_core::config::database_url_from_env()
        .map_err(|_| anyhow::anyhow!("jwk-rewrap failure_class=missing-database-url"))?;
    let keyring = codewire_idp::SigningKeyEnvelopeProvider::from_env()
        .await
        .map_err(|_| anyhow::anyhow!("jwk-rewrap failure_class=keyring-invalid"))?;
    let pool = codewire_server_core::db::connect(&database_url)
        .await
        .map_err(|_| anyhow::anyhow!("jwk-rewrap failure_class=database-unavailable"))?;
    let report = codewire_idp::PgKeyStore::new(pool.clone(), keyring)
        .rewrap_signing_envelopes()
        .await
        .map_err(|error| anyhow::anyhow!(error.0))?;

    println!("{}", format_rewrap_report(&report));
    pool.close().await;
    Ok(())
}

/// `codewire-idp create-admin --email <address>`: makes the server's admin
/// with the password read from stdin, so it never appears in a process list
/// or a shell history. A second run changes nothing.
async fn create_admin(email: &str) -> anyhow::Result<()> {
    use std::io::Read as _;
    let database_url = codewire_server_core::config::database_url_from_env()?;
    codewire_server_core::migrate::ensure_schema_logged(&database_url).await?;
    let pool = codewire_server_core::db::connect(&database_url).await?;
    let idp_cfg = codewire_idp::IdpConfig::from_env()?;
    let mail = codewire_email::EmailClient::from_env().await?;
    let mut password = String::new();
    std::io::stdin().read_to_string(&mut password)?;
    let password = password.trim_end_matches(['\n', '\r']);
    let outcome = codewire_idp::admin_bootstrap::create_admin(
        &pool,
        email,
        password,
        &mail,
        &idp_cfg.frontend_url,
    )
    .await;
    pool.close().await;
    match outcome? {
        codewire_idp::admin_bootstrap::CreateAdmin::Created {
            verification_sent: true,
        } => println!("created the admin {email}; open the verification email before signing in"),
        codewire_idp::admin_bootstrap::CreateAdmin::Created {
            verification_sent: false,
        } => println!("created the admin {email}"),
        codewire_idp::admin_bootstrap::CreateAdmin::AdminExists => {
            println!("this server already has an admin; nothing changed")
        }
    }
    Ok(())
}

fn format_rewrap_report(report: &codewire_idp::SigningKekRewrapReport) -> String {
    format!(
        "jwk-rewrap active_kek_id={} total={} signing={} rewrapped={} already_active={} public_only={}",
        report.active_kek_id,
        report.total,
        report.signing,
        report.rewrapped,
        report.already_active,
        report.public_only,
    )
}

async fn serve() -> anyhow::Result<()> {
    let cfg = ServiceConfig::from_env("idp")?;
    let tracing_guard = codewire_server_core::obs::init_with_traces(&cfg)?;
    // The abuse alerts must see the first count after a restart (#3297).
    codewire_idp::expose_abuse_metrics();

    codewire_server_core::migrate::ensure_schema_logged(&cfg.database_url).await?;
    let pool = codewire_server_core::db::connect_published(&cfg.database_url, "main").await?;
    let idp_cfg = codewire_idp::IdpConfig::from_env()?;
    let email = codewire_email::EmailClient::from_env().await?;
    let signing_keyring = codewire_idp::SigningKeyEnvelopeProvider::from_env().await?;

    // Seed built-in public clients. Existing registrations converge their
    // grants and scope allowlists intentionally.
    if let Err(e) = codewire_idp::provisioning::ensure_desktop_client(&pool).await {
        tracing::warn!(error = %e, "oidc: failed to seed desktop client");
    }
    if let Err(e) = codewire_idp::provisioning::ensure_ios_client(&pool).await {
        tracing::warn!(error = %e, "oidc: failed to seed iOS client");
    }
    if let Err(e) = codewire_idp::provisioning::ensure_cli_client(&pool).await {
        tracing::warn!(error = %e, "oidc: failed to seed CLI client");
    }

    let secure = idp_cfg.frontend_url.starts_with("https");
    let provider = codewire_idp::build_provider(
        pool.clone(),
        &idp_cfg,
        signing_keyring,
        cfg.session_secret.clone(),
    )
    .await?;
    let oidc = codewire_idp::service::router_with_rate_limits(
        provider.clone(),
        pool.clone(),
        secure,
        idp_cfg.oauth_rate_limits,
    );

    let auth_state = AuthState { pool: pool.clone() };
    let device_verification =
        codewire_idp::device_verification::router(provider.clone(), auth_state.clone());

    // Session-core credential auth (`/api/auth/{sign-up,sign-in,sign-out,
    // get-session}`). Cookies are `Secure` only for HTTPS frontends.
    let signup_mode =
        codewire_idp::auth_session::signup_policy::mode_router(&idp_cfg.signup_invite_policy);
    // Keys the client-address hashes the sign-up limit counts.
    let client_address_key = codewire_server_core::internal_hmac::derive_internal_hmac_secret(
        &cfg.session_secret,
        codewire_idp::client_address::CLIENT_ADDRESS_KEY_LABEL,
    )
    .map_err(|_| anyhow::anyhow!("the session secret for client-address hashes is not set"))?;
    let session_auth = codewire_idp::auth_session::router_with_signup_delivery(
        pool.clone(),
        secure,
        idp_cfg.signup_invite_policy.clone(),
        idp_cfg.frontend_url.clone(),
        email.clone(),
        idp_cfg.turnstile_secret_key.clone(),
        idp_cfg.turnstile_bypass_email.clone(),
        client_address_key.clone(),
    );
    // Sign in with GitHub or Google: off unless a provider's client pair is
    // configured; half a pair stops startup.
    let oauth_providers = codewire_idp::oauth::OAuthProviders::from_env()?;
    let oauth_state_key = codewire_idp::oauth::StateCookieKey::derive(&cfg.session_secret)?;
    codewire_idp::oauth::spawn_expired_state_sweeper(pool.clone());
    codewire_idp::mcp_clients::spawn_unused_dcr_client_sweeper(
        pool.clone(),
        idp_cfg.dcr_unused_grace_secs,
    );
    tracing::info!(
        providers = ?oauth_providers
            .configured()
            .into_iter()
            .map(codewire_idp::oauth::Provider::as_str)
            .collect::<Vec<_>>(),
        "oauth sign-in providers"
    );
    let oauth = codewire_idp::oauth::router(
        pool.clone(),
        secure,
        idp_cfg.signup_invite_policy.clone(),
        idp_cfg.frontend_url.clone(),
        email.clone(),
        idp_cfg.turnstile_secret_key.clone(),
        idp_cfg.turnstile_bypass_email.clone(),
        oauth_providers,
        client_address_key,
        oauth_state_key,
        idp_cfg.operator_email.clone(),
    );
    let email_password = codewire_idp::email_password::router(
        pool.clone(),
        idp_cfg.frontend_url.clone(),
        email.clone(),
        auth_state.clone(),
        idp_cfg.operator_email.clone(),
    );
    let access_admin = codewire_idp::access_admin::router(
        pool.clone(),
        idp_cfg.frontend_url.clone(),
        email.clone(),
        auth_state.clone(),
    );
    let operational_notice =
        codewire_idp::operational_notice::router(pool.clone(), email.clone(), auth_state.clone());
    let two_factor = codewire_idp::two_factor::router(
        pool.clone(),
        cfg.session_secret.clone(),
        secure,
        auth_state.clone(),
    );
    // An admin deletes an account or organization with a fresh second factor
    // (#4541).
    let account_admin_delete = codewire_idp::account_admin_delete::router(
        pool.clone(),
        cfg.session_secret.clone(),
        idp_cfg.frontend_url.clone(),
        auth_state.clone(),
    );
    let organization_admin_delete = codewire_idp::organization_admin_delete::router(
        pool.clone(),
        cfg.session_secret.clone(),
        idp_cfg.frontend_url.clone(),
        auth_state.clone(),
    );
    let sign_in_admin =
        codewire_idp::sign_in_admin::router(pool.clone(), idp_cfg.frontend_url.clone(), auth_state);
    // Fresh-proof authenticator replacement and recovery-code regeneration:
    // cookie-only, exact-Origin account controls.
    // Organization invitation emails that orchestration queued (#3847).
    codewire_idp::invitation_email::spawn(
        pool.clone(),
        std::sync::Arc::new(codewire_idp::invitation_email::EmailInvitationMailer(
            email.clone(),
        )),
        &idp_cfg.frontend_url,
    );
    // The operator's email for each piece of feedback orchestration stored
    // (#5466).
    codewire_idp::feedback_notice::spawn(
        pool.clone(),
        std::sync::Arc::new(codewire_idp::feedback_notice::EmailFeedbackMailer(
            email.clone(),
        )),
        idp_cfg.operator_email.clone(),
        &idp_cfg.frontend_url,
    );
    codewire_idp::maintenance_email::spawn(
        pool.clone(),
        std::sync::Arc::new(codewire_idp::maintenance_email::EmailMaintenanceMailer(
            email.clone(),
        )),
    );
    codewire_idp::operational_notice::worker::spawn(
        pool.clone(),
        std::sync::Arc::new(
            codewire_idp::operational_notice::worker::EmailOperationalNoticeMailer(email.clone()),
        ),
    );
    // Unplanned Sandbox restart emails to organization owners (#5997).
    codewire_idp::sandbox_restart_email::spawn(
        pool.clone(),
        std::sync::Arc::new(
            codewire_idp::sandbox_restart_email::EmailRestartNoticeMailer(email.clone()),
        ),
        &idp_cfg.frontend_url,
    );
    // Account-suspension Sandbox stop emails to affected members (#6107).
    codewire_idp::sandbox_suspension_email::spawn(
        pool.clone(),
        std::sync::Arc::new(
            codewire_idp::sandbox_suspension_email::EmailSuspensionNoticeMailer(email.clone()),
        ),
        &idp_cfg.frontend_url,
    );
    if let Some(audience_cfg) = codewire_idp::audience_sync::AudienceSyncConfig::from_env()? {
        let reconcile_interval = audience_cfg.reconcile_interval;
        tracing::info!(
            origin = %audience_cfg.origin,
            newsletter_id = %audience_cfg.newsletter_id,
            reconcile_interval_secs = reconcile_interval.as_secs(),
            "liminal audience sync enabled"
        );
        let client = codewire_idp::audience_sync::HttpLiminalSyncClient::new(audience_cfg)?;
        codewire_idp::audience_sync::spawn(
            pool.clone(),
            std::sync::Arc::new(client),
            reconcile_interval,
        );
    }
    let two_factor_replacement = codewire_idp::two_factor::replacement_router(
        pool.clone(),
        cfg.session_secret.clone(),
        secure,
        idp_cfg.frontend_url.clone(),
        email.clone(),
    );
    let password_add = codewire_idp::password_add::password_add_router(
        pool.clone(),
        cfg.session_secret.clone(),
        idp_cfg.frontend_url.clone(),
        email,
    );

    // The IdP's own routes, each inside the standard request span, as the
    // health and metrics routes are through `AppBuilder`.
    let routes = codewire_idp::request_spans::request_spans(
        axum::Router::new()
            .merge(oidc)
            .merge(device_verification)
            .merge(session_auth)
            .merge(signup_mode)
            .merge(oauth)
            .merge(email_password)
            .merge(access_admin)
            .merge(operational_notice)
            .merge(account_admin_delete)
            .merge(organization_admin_delete)
            .merge(sign_in_admin)
            .merge(two_factor)
            .merge(two_factor_replacement)
            .merge(password_add),
    );
    let app = codewire_idp::private_api::private_api_responses(
        AppBuilder::new("codewire-idp")
            .with_health_and_db(pool)
            .into_router()
            .merge(routes),
    );

    let metrics_bind = metrics_addr(std::env::var(METRICS_ADDR_ENV).ok().as_deref())?;
    let metrics = codewire_server_core::metrics::router("codewire-idp");

    tracing::info!(
        bind = %cfg.bind_addr,
        metrics = %metrics_bind,
        issuer = %idp_cfg.issuer,
        "codewire-idp starting"
    );
    let served = tokio::try_join!(
        codewire_server_core::serve(app, cfg.bind_addr),
        codewire_server_core::serve(metrics, metrics_bind),
    );
    // Flush queued spans before the process exits.
    tracing_guard.shutdown().await;
    served?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_listen_on_their_own_port_unless_set() {
        assert_eq!(metrics_addr(None).unwrap(), "0.0.0.0:8092".parse().unwrap());
        assert_eq!(
            metrics_addr(Some(" ")).unwrap(),
            "0.0.0.0:8092".parse().unwrap()
        );
        assert_eq!(
            metrics_addr(Some("127.0.0.1:9100")).unwrap(),
            "127.0.0.1:9100".parse().unwrap()
        );
        assert!(metrics_addr(Some("8092")).is_err());
    }

    #[test]
    fn no_arguments_preserve_server_mode() {
        assert_eq!(parse_command(Vec::new()).unwrap(), CommandMode::Serve);
    }

    #[test]
    fn create_admin_takes_only_an_email() {
        assert_eq!(
            parse_command(["create-admin", "--email", "admin@example.test"].map(OsString::from))
                .unwrap(),
            CommandMode::CreateAdmin {
                email: "admin@example.test".into()
            }
        );
        for args in [
            vec!["create-admin"],
            vec!["create-admin", "--email"],
            vec!["create-admin", "--password", "secret"],
            vec![
                "create-admin",
                "--email",
                "admin@example.test",
                "--password",
            ],
        ] {
            assert!(parse_command(args.into_iter().map(OsString::from)).is_err());
        }
    }

    #[test]
    fn rewrap_requires_one_exact_explicit_command() {
        assert_eq!(
            parse_command([OsString::from("rewrap-signing-keks")]).unwrap(),
            CommandMode::RewrapSigningKeks
        );
        assert!(parse_command([OsString::from("unknown")]).is_err());
        assert!(
            parse_command([
                OsString::from("rewrap-signing-keks"),
                OsString::from("extra")
            ])
            .is_err()
        );
    }

    #[test]
    fn rewrap_report_contains_only_value_blind_fields() {
        let report = codewire_idp::SigningKekRewrapReport {
            active_kek_id: "v2".into(),
            total: 3,
            signing: 2,
            rewrapped: 1,
            already_active: 1,
            public_only: 1,
        };
        assert_eq!(
            format_rewrap_report(&report),
            "jwk-rewrap active_kek_id=v2 total=3 signing=2 rewrapped=1 already_active=1 public_only=1"
        );
    }
}
