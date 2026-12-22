//! `cw login`: sign in to a Codewire server with the device flow, then save
//! the sign-in and the default organization.

use super::*;

#[derive(Debug, Args)]
pub(crate) struct LoginArgs {
    #[arg(long, value_name = "ID_OR_SLUG", help = "Default organization to save")]
    pub(crate) org: Option<String>,
    #[arg(
        long = "as",
        value_name = "NEW_NAME",
        help = "Save this server sign-in under a short alias (for `cw -s NAME` and `cw server use NAME`)"
    )]
    pub(crate) as_name: Option<String>,
    /// The CA that signs this server's HTTPS certificate, for a self-hosted
    /// server with a private certificate. It is copied into cw's config and
    /// trusted for this server's host alone, never the public CAs as well.
    #[arg(long, value_name = "PEM_FILE")]
    pub(crate) ca_file: Option<std::path::PathBuf>,
}

pub(crate) async fn handle_login_command(globals: &Globals, args: LoginArgs) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let target = config::servers::prepare_login_target(
        globals.server.as_deref(),
        args.as_name.as_deref(),
        &paths,
        &env,
    )?;
    let server_url = target.server_url.clone();
    let sandbox = target.sandbox;
    let configured_org = target
        .existing_config
        .as_ref()
        .filter(|saved| config::same_server_url(&saved.server_url, &server_url))
        .and_then(|saved| {
            let org = saved.default_org.trim();
            (!org.is_empty()).then(|| org.to_owned())
        });
    let ca = args
        .ca_file
        .as_deref()
        .map(config::read_ca_file)
        .transpose()?;
    let previous_pin = target
        .existing_config
        .as_ref()
        .filter(|saved| config::same_server_url(&saved.server_url, &server_url))
        .and_then(|saved| saved.deployment_ca.clone());
    let pinned_platform =
        config::ResolvedPlatformConfig::static_token(&server_url, "", false, None)
            .with_deployment_ca(ca.as_ref().map(|(ca, _)| ca.clone()));
    let http = pinned_platform
        .client_config()?
        .http_client_builder()?
        .build()
        .context("build the HTTP client")?;
    // Say where before waiting, and wait a bounded time (#4598).
    let host = server_host(&server_url);
    if sandbox {
        eprintln!("Connecting to {host} (this sandbox's server)…");
        eprintln!("{SANDBOX_SIGN_IN_WARNING}");
    } else {
        eprintln!("Connecting to {host}…");
    }
    let client = match tokio::time::timeout(
        LOGIN_REACH_TIMEOUT,
        OAuthClient::discover_with_http(&server_url, http),
    )
    .await
    {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => return Err(login_reach_error(error, &host, ca.is_some())),
        Err(_) => {
            return Err(unreachable(
                &host,
                &format!("no answer within {} s", LOGIN_REACH_TIMEOUT.as_secs()),
            ));
        }
    };

    let keys = super::login_screen::KeyWatch::new();
    let (credentials, user) = login_with_device(&client, &keys).await?;
    let FinishedLogin {
        orgs,
        org_resolution,
        pin,
    } = match finish_login_with(
        &client,
        &credentials,
        &keys,
        LoginOrgChoice::for_terminal(
            configured_org.as_deref(),
            args.org.as_deref(),
            &crate::output::TerminalFacts::probe(),
            &env,
        ),
        |bearer| {
            let server_url = server_url.clone();
            let deployment_ca = pinned_platform.deployment_ca().cloned();
            let token = bearer.expose_secret().to_owned();
            async move {
                let login_platform =
                    config::ResolvedPlatformConfig::static_token(server_url, token, false, None)
                        .with_deployment_ca(deployment_ca);
                organization_client(&login_platform)?.list_orgs().await
            }
        },
        |orgs| Ok(prompt_select_org(orgs)?.clone()),
        |default_org| {
            let pin = ca
                .as_ref()
                .map(|(ca, pem)| config::save_deployment_ca(&target.target_dir, ca, pem))
                .transpose()?;
            save_login_in(
                &target.target_dir,
                &server_url,
                &credentials,
                default_org,
                &user,
                pin.as_ref(),
            )?;
            let account_label = user
                .email
                .as_deref()
                .and_then(trimmed_str)
                .map(str::to_owned)
                .unwrap_or_else(|| oauth_user_display_name(&user));
            config::servers::commit_login_target_with_account(
                &paths.platform_config_dir,
                &target,
                Some(&account_label),
            )?;
            Ok(pin)
        },
    )
    .await
    {
        Ok(finished) => finished,
        Err((error, revocation)) => {
            eprintln!("{}", revocation.notice());
            return Err(error);
        }
    };
    drop(keys);
    if pin.is_none() {
        config::delete_deployment_ca(&target.target_dir)?;
    }
    eprintln!("Logged in as {}.", oauth_user_display_name(&user));
    if let Some(alias) = &target.alias_to_activate {
        eprintln!("Active server: {} ({server_url}).", alias);
    }
    report_pin(&server_url, previous_pin.as_ref(), pin.as_ref());
    let style =
        crate::output::Capabilities::from_process(crate::output::OutputMode::Text).stderr_style();
    eprintln!("{}", login_outcome(&org_resolution, &orgs, style));
    Ok(())
}

/// Message returned when a device login is cancelled by Ctrl-C before saving.
pub(crate) const LOGIN_CANCELLED_MESSAGE: &str = "login cancelled; nothing was saved";

/// Run the OAuth device-code flow and fetch user info while watching `keys`
/// for Ctrl-C. Once the server issues tokens, any cancellation or userinfo
/// failure revokes them server-side and prints the revocation notice (#6365).
pub(crate) async fn login_with_device(
    client: &OAuthClient,
    keys: &super::login_screen::KeyWatch,
) -> anyhow::Result<(OAuthCredentials, OAuthUserInfo)> {
    let auth = client
        .authorize_device()
        .await
        .context("device auth failed")?;

    let interval = Duration::from_secs(auth.interval.max(5));
    let deadline = Instant::now() + Duration::from_secs(auth.expires_in.max(1));
    let sign_in_url = super::login_screen::device_sign_in_url(
        &auth.verification_uri,
        &auth.verification_uri_complete,
        &auth.user_code,
    );
    let polled = poll_device_authorization(client, &auth.device_code, interval, deadline, keys);
    let Some(credentials) =
        super::login_screen::device_login_wait(&sign_in_url, &auth.user_code, keys, polled).await?
    else {
        anyhow::bail!(LOGIN_CANCELLED_MESSAGE);
    };
    match complete_device_login_with(client, credentials, keys, |bearer| async move {
        client
            .userinfo(&bearer)
            .await
            .context("read OAuth user info")
    })
    .await
    {
        Ok(pair) => Ok(pair),
        Err((error, revocation)) => {
            eprintln!("{}", revocation.notice());
            Err(error)
        }
    }
}

async fn poll_device_authorization(
    client: &OAuthClient,
    device_code: &str,
    mut interval: Duration,
    deadline: Instant,
    keys: &super::login_screen::KeyWatch,
) -> anyhow::Result<Option<OAuthCredentials>> {
    loop {
        if keys.was_cancelled() {
            return Ok(None);
        }
        if Instant::now() > deadline {
            anyhow::bail!("timed out waiting for authorization");
        }
        tokio::select! {
            biased;
            () = keys.cancelled() => return Ok(None),
            () = tokio::time::sleep(interval) => {}
        }
        if keys.was_cancelled() {
            return Ok(None);
        }

        // Let an in-flight token exchange finish so tokens issued as Ctrl-C
        // arrives are still returned and revoked rather than leaked live (#6365).
        let poll = match client.exchange_device_code(device_code).await {
            Ok(poll) => poll,
            Err(_) if keys.was_cancelled() => return Ok(None),
            // Each HTTP poll has its own bounded request budget; this loop's
            // device-code expiry remains the overall authorization deadline.
            Err(error) if error.oauth_code() == Some("authorization_pending") => continue,
            // The edge's rate limit answers 429 without an OAuth body; back
            // off as the token endpoint asks with `slow_down`, to at most a
            // minute between polls.
            Err(error) if error.oauth_code() == Some("slow_down") || error.is_rate_limited() => {
                interval = interval
                    .saturating_add(Duration::from_secs(5))
                    .min(Duration::from_secs(60));
                continue;
            }
            Err(error) if error.oauth_code() == Some("access_denied") => {
                anyhow::bail!("authorization denied")
            }
            Err(error) if error.oauth_code() == Some("expired_token") => {
                anyhow::bail!("device code expired")
            }
            Err(error) => return Err(error).context("device authorization poll"),
        };
        let credentials = client
            .credentials_from_device_token(poll)
            .context("validate OAuth device token")?;
        return Ok(Some(credentials));
    }
}

async fn complete_device_login_with<FetchUser, UserFut>(
    client: &OAuthClient,
    credentials: OAuthCredentials,
    keys: &super::login_screen::KeyWatch,
    fetch_userinfo: FetchUser,
) -> Result<(OAuthCredentials, OAuthUserInfo), (anyhow::Error, UnsavedLoginRevocation)>
where
    FetchUser: FnOnce(codewire_client::BearerToken) -> UserFut,
    UserFut: std::future::Future<Output = anyhow::Result<OAuthUserInfo>>,
{
    let attempt = async {
        anyhow::ensure!(!keys.was_cancelled(), LOGIN_CANCELLED_MESSAGE);
        let bearer = credentials
            .bearer_token()
            .context("validate OAuth access token")?;
        let user = tokio::select! {
            biased;
            () = keys.cancelled() => anyhow::bail!(LOGIN_CANCELLED_MESSAGE),
            result = fetch_userinfo(bearer) => result?,
        };
        anyhow::ensure!(!keys.was_cancelled(), LOGIN_CANCELLED_MESSAGE);
        Ok::<OAuthUserInfo, anyhow::Error>(user)
    }
    .await;

    match attempt {
        Ok(user) => Ok((credentials, user)),
        Err(error) => {
            let revocation = revoke_unsaved_login(client, &credentials).await;
            Err((error, revocation))
        }
    }
}

/// Outcome of revoking a device-flow sign-in that was issued by the server
/// but not saved locally.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnsavedLoginRevocation {
    /// The server revoked the sign-in's refresh and access tokens.
    Revoked,
    /// The server did not confirm the sign-in ended.
    NotConfirmed {
        reason: String,
        access_token_expires_at_unix: u64,
    },
}

impl UnsavedLoginRevocation {
    pub(crate) fn notice(&self) -> String {
        match self {
            Self::Revoked => {
                "Sign-in was not saved; the server ended the issued sign-in.".to_owned()
            }
            Self::NotConfirmed {
                reason,
                access_token_expires_at_unix,
            } => {
                const EXPIRY_FMT: &[time::format_description::FormatItem<'_>] =
                    time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
                let until = i64::try_from(*access_token_expires_at_unix)
                    .ok()
                    .and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
                    .and_then(|expiry| expiry.format(EXPIRY_FMT).ok())
                    .map(|expiry| format!(" until {expiry}"))
                    .unwrap_or_default();
                format!(
                    "Sign-in was not saved, and the server did not confirm it ended: {reason}. \
                     Its access token stays valid{until}, and its refresh token until it expires on the server."
                )
            }
        }
    }
}

/// Revoke a sign-in issued by the device flow that was not saved locally,
/// so an aborted or failed `cw login` does not leave a live session on the
/// user's account (#6365).
pub(crate) async fn revoke_unsaved_login(
    client: &OAuthClient,
    credentials: &OAuthCredentials,
) -> UnsavedLoginRevocation {
    match client.revoke_credentials(credentials).await {
        Ok(()) => UnsavedLoginRevocation::Revoked,
        Err(error) => {
            let reason = match error {
                codewire_client::AuthClientError::Request(error)
                    if error.is_connect() || error.is_timeout() =>
                {
                    "the server could not be reached".to_owned()
                }
                error => error.to_string(),
            };
            UnsavedLoginRevocation::NotConfirmed {
                reason,
                access_token_expires_at_unix: credentials.expires_at_unix(),
            }
        }
    }
}

struct LoginOrgChoice<'a> {
    configured_org: Option<&'a str>,
    requested_org: Option<&'a str>,
    interactive: bool,
}

impl<'a> LoginOrgChoice<'a> {
    /// Use the same interactivity predicate as `additions::org_choice` so
    /// multi-org login falls through to `SelectionRequired` instead of bailing
    /// and revoking issued tokens when stdin is a TTY but stderr cannot draw
    /// the picker.
    fn for_terminal(
        configured_org: Option<&'a str>,
        requested_org: Option<&'a str>,
        facts: &crate::output::TerminalFacts,
        env: &impl config::Env,
    ) -> Self {
        Self {
            configured_org,
            requested_org,
            interactive: super::guided::available_for(OutputFormat::Text, facts, env),
        }
    }
}

struct FinishedLogin {
    orgs: Vec<OrgWithRole>,
    org_resolution: LoginOrgResolution,
    pin: Option<config::PinnedCa>,
}

/// Complete `cw login` after `credentials` have been issued by the server.
/// Any failure or Ctrl-C before `save` succeeds revokes `credentials`
/// server-side and returns the revocation outcome alongside the original
/// error (#6365).
async fn finish_login_with<ListOrgs, ListFut, PickOrg, Save>(
    client: &OAuthClient,
    credentials: &OAuthCredentials,
    keys: &super::login_screen::KeyWatch,
    org_choice: LoginOrgChoice<'_>,
    list_orgs: ListOrgs,
    pick_org: PickOrg,
    save: Save,
) -> Result<FinishedLogin, (anyhow::Error, UnsavedLoginRevocation)>
where
    ListOrgs: FnOnce(&codewire_client::BearerToken) -> ListFut,
    ListFut: std::future::Future<Output = anyhow::Result<Vec<OrgWithRole>>>,
    PickOrg: FnOnce(&[OrgWithRole]) -> anyhow::Result<OrgWithRole>,
    Save: FnOnce(Option<&str>) -> anyhow::Result<Option<config::PinnedCa>>,
{
    let attempt = async {
        anyhow::ensure!(!keys.was_cancelled(), LOGIN_CANCELLED_MESSAGE);
        let bearer = credentials
            .bearer_token()
            .context("validate OAuth access token")?;
        let orgs = tokio::select! {
            biased;
            () = keys.cancelled() => anyhow::bail!(LOGIN_CANCELLED_MESSAGE),
            result = list_orgs(&bearer) => result.context("list organizations after login")?,
        };
        anyhow::ensure!(!keys.was_cancelled(), LOGIN_CANCELLED_MESSAGE);
        let org_resolution =
            resolve_login_org(&orgs, org_choice.configured_org, org_choice.requested_org)?;
        let org_resolution = match org_resolution {
            LoginOrgResolution::SelectionRequired if org_choice.interactive => {
                LoginOrgResolution::Selected(pick_org(&orgs)?)
            }
            resolution => resolution,
        };
        anyhow::ensure!(!keys.was_cancelled(), LOGIN_CANCELLED_MESSAGE);
        let default_org = match &org_resolution {
            LoginOrgResolution::Selected(org) => Some(org.id.as_str()),
            LoginOrgResolution::NoOrganizations | LoginOrgResolution::SelectionRequired => None,
        };
        let pin = save(default_org)?;
        Ok::<FinishedLogin, anyhow::Error>(FinishedLogin {
            orgs,
            org_resolution,
            pin,
        })
    }
    .await;

    match attempt {
        Ok(finished) => Ok(finished),
        Err(error) => {
            let revocation = revoke_unsaved_login(client, credentials).await;
            Err((error, revocation))
        }
    }
}

/// What `cw login` says once the sign-in is saved. The sign-in has
/// succeeded by then, so nothing here is an error: an account in no
/// organization yet is a new invitee's normal state (#4530), and one in
/// several with no terminal to ask at gets the command that picks one
/// (#5873; journey `login-default-org`).
pub(super) fn login_outcome(
    resolution: &LoginOrgResolution,
    orgs: &[OrgWithRole],
    style: crate::output::Style,
) -> String {
    match resolution {
        LoginOrgResolution::Selected(org) if org.cloud_activation_pending => format!(
            "Default org: {} ({}).\n{} Cloud sandboxes are waiting for capacity activation; local sandboxes work now: cw create --local",
            org.name,
            org.slug,
            style.status(crate::output::Status::Next),
        ),
        LoginOrgResolution::Selected(org) => format!("Default org: {} ({}).", org.name, org.slug),
        // The same words as `cw ls`, `cw org list` and a cloud create (#4592).
        LoginOrgResolution::NoOrganizations => {
            format!("{}.", super::sentence(&super::NoOrganization.to_string()))
        }
        LoginOrgResolution::SelectionRequired => format!(
            "You're in {} organizations and none is your default yet.\n{} cw org set {}",
            orgs.len(),
            style.status(crate::output::Status::Next),
            orgs.first().map_or("SLUG", |org| org.slug.as_str()),
        ),
    }
}

/// Say which CA this login pinned, and what it replaced.
fn report_pin(
    server_url: &str,
    previous: Option<&config::PinnedCa>,
    pin: Option<&config::PinnedCa>,
) {
    match (previous, pin) {
        (_, Some(pin)) if previous == Some(pin) => {
            eprintln!("CA for {server_url}: unchanged.");
        }
        (_, Some(pin)) => {
            if let Some(previous) = previous {
                eprintln!("CA for {server_url} replaced. Was:");
                for fingerprint in &previous.fingerprints {
                    eprintln!("  SHA-256 {fingerprint}");
                }
                eprintln!("Now:");
            } else {
                eprintln!("CA pinned for {server_url}:");
            }
            for fingerprint in &pin.fingerprints {
                eprintln!("  SHA-256 {fingerprint}");
            }
        }
        (Some(previous), None) => {
            eprintln!("CA for {server_url} removed; the public CAs verify it now. Was:");
            for fingerprint in &previous.fingerprints {
                eprintln!("  SHA-256 {fingerprint}");
            }
        }
        (None, None) => {}
    }
}

/// A certificate the server's host could not be verified with: say which
/// option fixes it.
/// How long `cw login` waits for the server's first answer.
const LOGIN_REACH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The host a server URL names, as messages say it.
fn server_host(server_url: &str) -> String {
    url::Url::parse(server_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| server_url.to_owned())
}

/// The server could not be reached: one sentence, and what to do (#4598).
fn unreachable(host: &str, cause: &str) -> anyhow::Error {
    crate::error_report::with_next_step(
        anyhow::anyhow!("couldn't reach {host} ({cause})"),
        "check your network, or name another server with `cw login --server URL`",
    )
}

/// Why discovery failed, in the user's terms: a certificate it refused, a
/// server it could not reach, or the server's own answer.
fn login_reach_error(
    error: codewire_client::AuthClientError,
    host: &str,
    pinned: bool,
) -> anyhow::Error {
    if let codewire_client::AuthClientError::Request(request) = &error
        && let Some(refused) = crate::error_report::sandbox_egress_refused_request(request)
    {
        return refused;
    }
    if let codewire_client::AuthClientError::Request(request) = &error
        && !codewire_client::DeploymentCa::refused_certificate(request)
        // Only a connection that never opened. A server that answered
        // and then failed the request was reached (#4658 review).
        && (request.is_connect() || request.is_timeout())
    {
        let cause = if request.is_timeout() {
            "it didn't answer in time".to_owned()
        } else {
            let mut cause: &dyn std::error::Error = request;
            while let Some(source) = cause.source() {
                cause = source;
            }
            cause.to_string()
        };
        return unreachable(host, &cause);
    }
    login_tls_hint(error, pinned).context(format!("no Codewire server answered at {host}"))
}

fn login_tls_hint(error: codewire_client::AuthClientError, pinned: bool) -> anyhow::Error {
    let certificate = matches!(&error, codewire_client::AuthClientError::Request(request)
        if codewire_client::DeploymentCa::refused_certificate(request));
    match (certificate, pinned) {
        (true, false) => anyhow::Error::new(error).context(
            "the server's certificate is not from a public CA; if it is a self-hosted server with its own CA, pass that CA with `cw login --ca-file`",
        ),
        (true, true) => anyhow::Error::new(error)
            .context("the server's certificate is not signed by the CA given with --ca-file"),
        (false, _) => anyhow::Error::new(error),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod reach_tests {
    use super::*;

    #[test]
    fn an_unreachable_server_is_one_sentence_with_what_to_do() {
        // #4598: named before the wait, then one sentence and a next step.
        assert_eq!(
            server_host("https://codewire.example:8443/x"),
            "codewire.example"
        );
        assert_eq!(server_host("not a url"), "not a url");
        let error = unreachable("10.255.255.1", "no answer within 20 s");
        assert_eq!(
            format!("{error:#}"),
            "check your network, or name another server with `cw login --server URL`: \
             couldn't reach 10.255.255.1 (no answer within 20 s)"
        );
        assert_eq!(
            error.to_string(),
            "check your network, or name another server with `cw login --server URL`",
            "the next step is the outer layer the printer lifts out"
        );
        assert_eq!(LOGIN_REACH_TIMEOUT.as_secs(), 20);
    }

    /// A refused port is unreachable; a server that accepts the connection
    /// and then closes it was reached, so it is not called unreachable.
    #[tokio::test]
    async fn only_a_connection_that_never_opened_is_unreachable() {
        let get = |port: u16| async move {
            let error = reqwest::Client::new()
                .get(format!("http://127.0.0.1:{port}/"))
                .send()
                .await
                .unwrap_err();
            login_reach_error(error.into(), "127.0.0.1", false).to_string()
        };
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused_port = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(
            get(refused_port).await.starts_with("check your network"),
            "a refused port is unreachable"
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hang_up = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let answered = get(port).await;
        hang_up.await.unwrap();
        assert_eq!(answered, "no Codewire server answered at 127.0.0.1");
    }
}
