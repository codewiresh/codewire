use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::PathBuf;

use codewire_access::{ManagedCredentialClient, ManagedCredentialClientPlacement};
use codewire_daemon_proto::{
    HOSTED_EGRESS_TRUST_BUNDLE_PATH, HOSTED_EGRESS_TRUST_CA_DIR, HOSTED_EGRESS_TRUST_CA_PATH,
    HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH, LOCAL_EGRESS_TRUST_JAVA_CACERTS_PATH,
    SANDBOX_SERVER_URL_ENV,
};

use crate::config::{
    Config, CredentialBridgeTransport, DAEMON_AUTH_TOKEN_ENV, HOME_ROOT_ENV,
    MANAGED_CREDENTIAL_CLIENTS_ENV,
};
use crate::java_trust::{JAVA_TOOL_OPTIONS_ENV, java_tool_options_value};

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Default `TERM` for PTY sessions started without a terminal type (#5306).
pub const DEFAULT_PTY_TERM: &str = "xterm-256color";

/// A managed conversation's own environment and session IDs on a trusted
/// host, which its driver gives only to its native agent, so a lead can run
/// `cw run "$CW_ENVIRONMENT" --parent "$CW_SESSION_ID"`. A host daemon keeps
/// the environment of whatever started it, which may be such an agent; its
/// sessions never inherit those values, so no child sees a stale identity.
pub const CONVERSATION_IDENTITY_ENV: [&str; 2] = ["CW_ENVIRONMENT", "CW_SESSION_ID"];

/// Only explicit per-command/terminal inputs outrank an application projection.
/// Keep their names separate from the flattened image/project environment.
#[derive(Debug)]
pub struct ProcessEnvironment {
    pub entries: Vec<String>,
    pub override_names: BTreeSet<String>,
}

pub fn build_process_env(
    config: &Config,
    extra: &[String],
    term: &str,
) -> io::Result<ProcessEnvironment> {
    #[cfg(target_os = "linux")]
    crate::trust_bundle::refresh_for_config(config);
    build_process_env_in(config, extra, term, std::env::vars())
}

/// [`build_process_env`] over an explicit daemon environment instead of this
/// process's own. The daemon itself always passes its own; tests pass a
/// synthetic one, so that no value of the environment they run in enters
/// them or their failure output.
pub fn build_process_env_in(
    config: &Config,
    extra: &[String],
    term: &str,
    daemon_environment: impl IntoIterator<Item = (String, String)>,
) -> io::Result<ProcessEnvironment> {
    let persisted = load_persisted_environment(config);
    let inherited = config
        .process_execution
        .base_environment(daemon_environment);
    let fallback_shell = default_shell_for(config);
    build_managed_process_env_from(config, persisted, extra, term, inherited, &fallback_shell)
}

/// [`build_process_env`] for a PTY session, defaulting `TERM` to
/// [`DEFAULT_PTY_TERM`] when neither `term` nor `extra` supplies a non-empty
/// terminal type.
pub fn build_pty_process_env(
    config: &Config,
    extra: &[String],
    term: &str,
) -> io::Result<ProcessEnvironment> {
    build_pty_process_env_in(config, extra, term, std::env::vars())
}

/// [`build_pty_process_env`] over an explicit daemon environment.
pub fn build_pty_process_env_in(
    config: &Config,
    extra: &[String],
    term: &str,
    daemon_environment: impl IntoIterator<Item = (String, String)>,
) -> io::Result<ProcessEnvironment> {
    let (extra, term) = resolve_pty_term_inputs(extra, term);
    build_process_env_in(config, &extra, term, daemon_environment)
}

/// Resolve `extra` and `term` for a PTY session so `TERM` is never unset or
/// empty: an explicit non-empty `TERM` in `extra` wins, then a non-empty
/// `term` argument, otherwise [`DEFAULT_PTY_TERM`].
fn resolve_pty_term_inputs<'a>(extra: &'a [String], term: &'a str) -> (Cow<'a, [String]>, &'a str) {
    let explicit_extra_term = extra
        .iter()
        .rev()
        .find_map(|entry| entry.strip_prefix("TERM="));
    match explicit_extra_term {
        Some(value) if !value.trim().is_empty() => (Cow::Borrowed(extra), ""),
        Some(_) => {
            let filtered = extra
                .iter()
                .filter(|entry| !entry.starts_with("TERM="))
                .cloned()
                .collect();
            let fallback = if term.trim().is_empty() {
                DEFAULT_PTY_TERM
            } else {
                term
            };
            (Cow::Owned(filtered), fallback)
        }
        None => {
            let effective = if term.trim().is_empty() {
                DEFAULT_PTY_TERM
            } else {
                term
            };
            (Cow::Borrowed(extra), effective)
        }
    }
}

/// The PATH a session of this daemon gets when it names no environment of
/// its own, as a managed agent's driver does: the shared builder's, over
/// `daemon_environment`. A workspace environment that sets PATH therefore
/// wins over the daemon's own, and a daemon started without one gets the
/// default. `None` when no session environment can be built.
pub fn session_path_in(
    config: &Config,
    daemon_environment: impl IntoIterator<Item = (String, String)>,
) -> Option<std::ffi::OsString> {
    build_process_env_in(config, &[], "", daemon_environment)
        .ok()?
        .entries
        .iter()
        .rev()
        .find_map(|entry| entry.strip_prefix("PATH="))
        .map(Into::into)
}

/// The managed projected sandbox environment variables for `config` (#7833):
/// managed credential client placeholders, host-bound credential/Git variables,
/// egress-trust CA variables, `CARGO_NET_GIT_FETCH_WITH_CLI`, loopback
/// `NO_PROXY`/`no_proxy`, and `CODEWIRE_SANDBOX_SERVER_URL`.
///
/// Never includes internal daemon secrets (`CODEWIRE_DAEMON_AUTH_TOKEN`, etc.),
/// generic shell defaults (`HOME`, `PATH`, `USER`, `SHELL`, `TERM`), or
/// per-command overrides.
pub fn projected_sandbox_env(config: &Config) -> io::Result<BTreeMap<String, String>> {
    projected_sandbox_env_in(config, std::env::vars())
}

/// [`projected_sandbox_env`] over an explicit daemon environment instead of
/// this process's own, for deterministic unit tests.
pub fn projected_sandbox_env_in(
    config: &Config,
    daemon_environment: impl IntoIterator<Item = (String, String)>,
) -> io::Result<BTreeMap<String, String>> {
    let persisted = load_persisted_environment(config);
    let inherited: Vec<(String, String)> = config
        .process_execution
        .base_environment(daemon_environment)
        .into_iter()
        .collect();
    let mut projected = resolve_managed_credential_env(config)?;
    if let Some(origin) = &config.sandbox_server_url {
        projected.insert(SANDBOX_SERVER_URL_ENV.to_owned(), origin.clone());
    }
    for (name, value) in &config.cache_env {
        projected.insert(name.clone(), value.clone());
    }
    let is_already_set = |name: &str| {
        inherited.iter().any(|(key, _)| key == name)
            || environment_names(&persisted).any(|key| key == name)
    };
    if config
        .interception
        .as_ref()
        .is_some_and(codewire_access::Interception::hosted_ca_installed)
    {
        for (name, value) in hosted_egress_ca_defaults(config) {
            if !is_already_set(name) {
                projected.insert(name.to_owned(), value);
            }
        }
        let current_java_opts = persisted
            .iter()
            .rev()
            .find_map(|entry| {
                entry
                    .split_once('=')
                    .filter(|(k, _)| *k == JAVA_TOOL_OPTIONS_ENV)
                    .map(|(_, v)| v)
            })
            .or_else(|| {
                inherited
                    .iter()
                    .rev()
                    .find(|(k, _)| k == JAVA_TOOL_OPTIONS_ENV)
                    .map(|(_, v)| v.as_str())
            });
        if let Some(value) =
            java_tool_options_value(current_java_opts, HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH)
        {
            projected.insert(JAVA_TOOL_OPTIONS_ENV.to_owned(), value);
        }
    } else if config
        .credential_bridge
        .as_ref()
        .is_some_and(|identity| identity.transport == CredentialBridgeTransport::Local)
    {
        if has_intercepted_git(config.interception.as_ref())
            && !is_already_set("CARGO_NET_GIT_FETCH_WITH_CLI")
        {
            projected.insert("CARGO_NET_GIT_FETCH_WITH_CLI".to_owned(), "true".to_owned());
        }
        // Local VMs bake guest-init trust CA paths into `RuncExecution.base_environment`
        // under `/run/codewire-host/`. Carry them into the projected env so
        // `systemd --user` services and login shells inherit them too.
        if let crate::execution::ProcessExecution::Runc(runc) = &config.process_execution {
            let wants_codex_ca = config
                .managed_credential_clients
                .contains(ManagedCredentialClient::Codex)
                || config
                    .managed_credential_clients
                    .contains(ManagedCredentialClient::OpenAi);
            for entry in &runc.base_environment {
                let Some((name, value)) = entry.split_once('=') else {
                    continue;
                };
                if name == JAVA_TOOL_OPTIONS_ENV
                    && value.contains(LOCAL_EGRESS_TRUST_JAVA_CACERTS_PATH)
                {
                    let persisted_java_opts = persisted.iter().rev().find_map(|entry| {
                        entry
                            .split_once('=')
                            .filter(|(k, _)| *k == JAVA_TOOL_OPTIONS_ENV)
                            .map(|(_, v)| v)
                    });
                    if let Some(persisted_value) = persisted_java_opts {
                        if let Some(merged) = java_tool_options_value(
                            Some(persisted_value),
                            LOCAL_EGRESS_TRUST_JAVA_CACERTS_PATH,
                        ) {
                            projected.insert(JAVA_TOOL_OPTIONS_ENV.to_owned(), merged);
                        }
                    } else {
                        projected
                            .entry(JAVA_TOOL_OPTIONS_ENV.to_owned())
                            .or_insert_with(|| value.to_owned());
                    }
                    continue;
                }
                let is_local_trust = matches!(
                    name,
                    "NODE_EXTRA_CA_CERTS"
                        | "SSL_CERT_DIR"
                        | "REQUESTS_CA_BUNDLE"
                        | "DENO_CERT"
                        | "AWS_CA_BUNDLE"
                ) || (name == "CODEX_CA_CERTIFICATE" && wants_codex_ca);
                if is_local_trust
                    && value.starts_with("/run/codewire-host/")
                    && !environment_names(&persisted).any(|key| key == name)
                {
                    projected
                        .entry(name.to_owned())
                        .or_insert_with(|| value.to_owned());
                }
            }
        }
    }
    if config.managed_credential_clients.uses_loopback_http() {
        for name in codewire_access::NO_PROXY_NAMES {
            let current = persisted
                .iter()
                .rev()
                .find_map(|entry| {
                    entry
                        .split_once('=')
                        .filter(|(k, _)| *k == name)
                        .map(|(_, v)| v)
                })
                .or_else(|| {
                    inherited
                        .iter()
                        .rev()
                        .find(|(k, _)| k == name)
                        .map(|(_, v)| v.as_str())
                });
            if let Some(value) = config.managed_credential_clients.no_proxy(current) {
                projected.insert(name.to_owned(), value);
            }
        }
    }
    projected.retain(|name, _| !is_non_overridable_environment_name(name));
    Ok(projected)
}

fn resolve_managed_credential_env(config: &Config) -> io::Result<BTreeMap<String, String>> {
    if config.managed_credential_clients != Default::default()
        && (config.credential_bridge.is_none() || config.launch_projection.is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed credential client selection has no launch authority",
        ));
    }
    let placement = match config
        .credential_bridge
        .as_ref()
        .map(|identity| identity.transport)
    {
        Some(CredentialBridgeTransport::Hosted) => ManagedCredentialClientPlacement::Platform,
        Some(CredentialBridgeTransport::Local) | None => ManagedCredentialClientPlacement::Native,
    };
    let managed = config
        .managed_credential_clients
        .for_placement_intercepted(placement, config.interception.as_ref());
    let managed = match config.interception.as_ref() {
        Some(interception)
            if !interception.bound_env().is_empty() || !interception.bound_git().is_empty() =>
        {
            let default_trust_bundle = match config
                .credential_bridge
                .as_ref()
                .map(|identity| identity.transport)
            {
                Some(CredentialBridgeTransport::Local) => {
                    codewire_daemon_proto::LOCAL_EGRESS_TRUST_BUNDLE_PATH
                }
                Some(CredentialBridgeTransport::Hosted) | None => {
                    codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH
                }
            };
            let trust_bundle = interception
                .bound_trust_bundle()
                .or_else(|| interception.github_trust_bundle())
                .unwrap_or(default_trust_bundle);
            managed
                .with_intercepted_bound_credentials(
                    interception.bound_env(),
                    interception.bound_git(),
                    trust_bundle,
                )
                .map_err(|_| managed_environment_collision())?
        }
        _ => managed,
    };
    Ok(managed.environment)
}

fn build_managed_process_env_from(
    config: &Config,
    persisted: Vec<String>,
    extra: &[String],
    term: &str,
    inherited: impl IntoIterator<Item = (String, String)>,
    fallback_shell: &str,
) -> io::Result<ProcessEnvironment> {
    if protects_native_codex_home(config)
        && environment_names(&persisted)
            .chain(environment_names(extra))
            .any(|name| name == "CODEX_HOME")
    {
        return Err(managed_environment_collision());
    }
    config
        .managed_credential_clients
        .check_collisions(environment_names(&persisted))
        .map_err(|_| managed_environment_collision())?;
    config
        .managed_credential_clients
        .check_collisions(environment_names(extra))
        .map_err(|_| managed_environment_collision())?;
    let managed_environment = resolve_managed_credential_env(config)?;
    let managed_names = managed_environment.keys().cloned().collect::<BTreeSet<_>>();
    let selected_reserved = config
        .managed_credential_clients
        .reserved_environment_keys();
    let mut inherited = inherited.into_iter().collect::<Vec<_>>();
    // An inherited value of a selected client's name is removed, whether or
    // not that name is projected: the Anthropic form that was not selected,
    // for one, is reserved but absent, never an empty string.
    inherited.retain(|(name, _)| {
        !managed_names.contains(name) && !selected_reserved.contains(name.as_str())
    });
    inherited.extend(managed_environment);
    // A managed client variable is Codewire's while its client is selected.
    // Most are reserved, so a declared one was refused above or at
    // admission. The rest (the `gh` names) cannot be reserved without
    // refusing running environments, so here the managed value simply wins
    // over a declared one, on every placement: a declared environment entry
    // is dropped, and an application secret of that name is not applied. Only
    // an explicit value for this one command still outranks it.
    let reserved = config
        .managed_credential_clients
        .reserved_environment_keys();
    let mut persisted = persisted;
    persisted.retain(|entry| {
        entry
            .split_once('=')
            .is_none_or(|(name, _)| !managed_names.contains(name))
    });
    // The binding's server replaces any image or persisted value; a
    // session's own env still wins.
    if let Some(origin) = &config.sandbox_server_url {
        persisted.retain(|entry| {
            entry
                .split_once('=')
                .is_none_or(|(name, _)| name != SANDBOX_SERVER_URL_ENV)
        });
        persisted.push(format!("{SANDBOX_SERVER_URL_ENV}={origin}"));
    }
    if !config.cache_env.is_empty() {
        persisted.retain(|entry| {
            entry.split_once('=').is_none_or(|(name, _)| {
                !config
                    .cache_env
                    .iter()
                    .any(|(cache_name, _)| cache_name == name)
            })
        });
        for (name, value) in &config.cache_env {
            persisted.push(format!("{name}={value}"));
        }
    }
    if config
        .interception
        .as_ref()
        .is_some_and(codewire_access::Interception::hosted_ca_installed)
    {
        name_hosted_egress_ca(config, &mut persisted, &mut inherited);
    } else if config
        .credential_bridge
        .as_ref()
        .is_some_and(|identity| identity.transport == CredentialBridgeTransport::Local)
        && has_intercepted_git(config.interception.as_ref())
    {
        default_env_var(
            "CARGO_NET_GIT_FETCH_WITH_CLI",
            "true",
            &persisted,
            &mut inherited,
        );
    }
    let mut entries =
        build_process_env_from(config, persisted, extra, term, inherited, fallback_shell);
    bypass_proxy_for_loopback(config.managed_credential_clients, &mut entries);
    let mut override_names = command_override_names(extra, term);
    override_names.extend(
        managed_names
            .into_iter()
            .filter(|name| !reserved.contains(name.as_str())),
    );
    // The launch projection would otherwise replace the extended list with
    // an application secret of the same name, dropping the loopback entries.
    // While an HTTP client is selected the list above is final; declared
    // entries belong in the environment configuration, which it extends.
    if config.managed_credential_clients.uses_loopback_http() {
        override_names.extend(codewire_access::NO_PROXY_NAMES.map(str::to_owned));
    }
    Ok(ProcessEnvironment {
        entries,
        override_names,
    })
}

/// Every managed HTTP route is this workspace's loopback ingress. A proxy the
/// image, the project or one command names (`HTTP_PROXY`, `HTTPS_PROXY`,
/// `ALL_PROXY`) must never receive those requests, which carry prompts and
/// repository content. Whatever exemption list a process would get, the
/// loopback destinations are appended to it, in both spellings; a declared
/// list is extended, never replaced. The rule is `codewire-access`'s, shared
/// with every placement.
fn bypass_proxy_for_loopback(
    clients: codewire_access::ManagedCredentialClients,
    entries: &mut Vec<String>,
) {
    for name in codewire_access::NO_PROXY_NAMES {
        let prefix = format!("{name}=");
        // A later entry of the same name is the one a process sees.
        let current = entries.iter().rposition(|entry| entry.starts_with(&prefix));
        let Some(value) = clients.no_proxy(current.map(|index| &entries[index][prefix.len()..]))
        else {
            continue;
        };
        match current {
            Some(index) => entries[index] = format!("{prefix}{value}"),
            None => entries.push(format!("{prefix}{value}")),
        }
    }
}

/// An intercepted hosted Sandbox's launches trust its front door (#6072), as
/// a local guest's workload does: `NODE_EXTRA_CA_CERTS` names the CA the
/// daemon installed, `SSL_CERT_DIR` the single merged CA directory (holding
/// `<hash>.0` alongside live symlinks to `/etc/ssl/certs`, so OpenSSL, `curl`,
/// Python, Go (`gh`, `agy`), and Rust CLIs using `openssl-probe` /
/// `rustls-native-certs` (`fj`) all trust the front door alongside the image's
/// roots for intercepted provider hosts and host-bound application secrets
/// alike, #4001, #4003, #7610), `REQUESTS_CA_BUNDLE` the merged trust bundle
/// (because Python `requests` / `certifi` ignores `SSL_CERT_DIR`, #7611),
/// `CODEX_CA_CERTIFICATE` the bundle while the Codex client is selected, and
/// `CARGO_NET_GIT_FETCH_WITH_CLI=true` while GitHub or a host-bound Git Basic
/// host is intercepted (because Cargo's embedded `libgit2` ignores
/// `GIT_CONFIG_*` `sslCAInfo` and credential helpers). A name the image or the
/// project already sets is kept, and that tool then does not trust the front
/// door; a kept `SSL_CERT_DIR` or `REQUESTS_CA_BUNDLE`, and a `GIT_SSL_CAINFO`
/// that overrides Git's setting, are logged, as a local guest logs them.
fn hosted_egress_ca_defaults(config: &Config) -> Vec<(&'static str, String)> {
    let mut trust = vec![
        (
            "NODE_EXTRA_CA_CERTS",
            HOSTED_EGRESS_TRUST_CA_PATH.to_owned(),
        ),
        ("SSL_CERT_DIR", HOSTED_EGRESS_TRUST_CA_DIR.to_owned()),
        (
            "REQUESTS_CA_BUNDLE",
            HOSTED_EGRESS_TRUST_BUNDLE_PATH.to_owned(),
        ),
        ("DENO_CERT", HOSTED_EGRESS_TRUST_BUNDLE_PATH.to_owned()),
        ("AWS_CA_BUNDLE", HOSTED_EGRESS_TRUST_BUNDLE_PATH.to_owned()),
    ];
    if config
        .managed_credential_clients
        .contains(ManagedCredentialClient::Codex)
        || config
            .managed_credential_clients
            .contains(ManagedCredentialClient::OpenAi)
    {
        trust.push((
            "CODEX_CA_CERTIFICATE",
            HOSTED_EGRESS_TRUST_BUNDLE_PATH.to_owned(),
        ));
    }
    if has_intercepted_git(config.interception.as_ref()) {
        trust.push(("CARGO_NET_GIT_FETCH_WITH_CLI", "true".to_owned()));
    }
    trust
}

fn name_hosted_egress_ca(
    config: &Config,
    persisted: &mut [String],
    inherited: &mut Vec<(String, String)>,
) {
    let github = config
        .interception
        .as_ref()
        .is_some_and(|interception| interception.github().is_some());
    for (name, path) in hosted_egress_ca_defaults(config) {
        if !default_env_var(name, &path, persisted, inherited)
            && matches!(
                name,
                "SSL_CERT_DIR" | "REQUESTS_CA_BUNDLE" | "DENO_CERT" | "AWS_CA_BUNDLE"
            )
        {
            tracing::info!(
                name,
                "the image or project sets this name, so it is kept and clients using it do not trust the egress front door"
            );
        }
    }
    apply_java_tool_options(persisted, inherited, HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH);
    // Git reads this variable after its configuration, so it replaces the
    // projection's `sslCAInfo` for GitHub too.
    let name = "GIT_SSL_CAINFO";
    if github
        && (inherited.iter().any(|(inherited, _)| inherited == name)
            || environment_names(persisted).any(|persisted| persisted == name))
    {
        tracing::info!(
            name,
            "the image or project sets this name, so Git does not trust the egress front door"
        );
    }
}

fn apply_java_tool_options(
    persisted: &mut [String],
    inherited: &mut Vec<(String, String)>,
    truststore_path: &str,
) {
    let persisted_index = persisted.iter().rposition(|entry| {
        entry
            .split_once('=')
            .is_some_and(|(name, _)| name == JAVA_TOOL_OPTIONS_ENV)
    });
    let inherited_index = inherited
        .iter()
        .rposition(|(name, _)| name == JAVA_TOOL_OPTIONS_ENV);
    let current = persisted_index
        .and_then(|idx| persisted[idx].split_once('=').map(|(_, v)| v))
        .or_else(|| inherited_index.map(|idx| inherited[idx].1.as_str()));
    match java_tool_options_value(current, truststore_path) {
        Some(updated) => {
            if let Some(idx) = persisted_index {
                persisted[idx] = format!("{JAVA_TOOL_OPTIONS_ENV}={updated}");
            } else if let Some(idx) = inherited_index {
                inherited[idx].1 = updated;
            } else {
                inherited.push((JAVA_TOOL_OPTIONS_ENV.to_owned(), updated));
            }
        }
        None => {
            tracing::info!(
                name = JAVA_TOOL_OPTIONS_ENV,
                "the image or project sets javax.net.ssl.trustStore, so it is kept and JVM clients do not trust the egress front door"
            );
        }
    }
}

fn has_intercepted_git(interception: Option<&codewire_access::Interception>) -> bool {
    interception.is_some_and(|interception| {
        interception.github().is_some() || !interception.bound_git().is_empty()
    })
}

/// Insert `name=value` into `inherited` only when neither `inherited` nor
/// `persisted` already sets `name`. Returns `true` when inserted.
fn default_env_var(
    name: &str,
    value: &str,
    persisted: &[String],
    inherited: &mut Vec<(String, String)>,
) -> bool {
    let set = inherited.iter().any(|(inherited, _)| inherited == name)
        || environment_names(persisted).any(|persisted| persisted == name);
    if !set {
        inherited.push((name.to_owned(), value.to_owned()));
    }
    !set
}

fn environment_names(entries: &[String]) -> impl Iterator<Item = &str> {
    entries
        .iter()
        .filter_map(|entry| entry.split_once('=').map(|(name, _)| name))
}

fn managed_environment_collision() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "environment conflicts with managed credential client routing",
    )
}

fn protects_native_codex_home(config: &Config) -> bool {
    matches!(
        &config.process_execution,
        crate::execution::ProcessExecution::Runc(_)
    )
}

fn command_override_names(extra: &[String], term: &str) -> BTreeSet<String> {
    let mut names: BTreeSet<_> = extra
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .filter(|(name, _)| !is_non_overridable_environment_name(name))
        .map(|(name, _)| name.to_owned())
        .collect();
    if !term.is_empty() {
        names.insert("TERM".into());
    }
    names
}

fn build_process_env_from(
    config: &Config,
    persisted: Vec<String>,
    extra: &[String],
    term: &str,
    inherited: impl IntoIterator<Item = (String, String)>,
    fallback_shell: &str,
) -> Vec<String> {
    let mut override_keys = HashMap::<String, bool>::new();
    let mut session_override = HashMap::<String, bool>::new();
    for entry in &persisted {
        if let Some((key, _)) = entry.split_once('=') {
            if is_non_overridable_environment_name(key) {
                continue;
            }
            override_keys.insert(key.into(), true);
        }
    }
    if !term.is_empty() {
        override_keys.insert("TERM".into(), true);
        session_override.insert("TERM".into(), true);
    }
    for entry in extra {
        if let Some((key, _)) = entry.split_once('=') {
            if is_non_overridable_environment_name(key) {
                continue;
            }
            override_keys.insert(key.into(), true);
            session_override.insert(key.into(), true);
        }
    }

    let mut env = Vec::new();
    for (key, value) in inherited {
        if is_internal_environment_name(&key)
            || (config.host.is_some() && CONVERSATION_IDENTITY_ENV.contains(&key.as_str()))
        {
            continue;
        }
        if override_keys.contains_key(&key) {
            continue;
        }
        if value.is_empty() && matches!(key.as_str(), "HOME" | "USER" | "SHELL" | "PATH") {
            continue;
        }
        env.push(format!("{key}={value}"));
    }

    if !has_non_empty_env_value(&env, "HOME") && !override_keys.contains_key("HOME") {
        env.push(format!("HOME={}", config.home_root.display()));
    }
    if !has_non_empty_env_value(&env, "USER") && !override_keys.contains_key("USER") {
        env.push("USER=codewire".into());
    }
    if !has_non_empty_env_value(&env, "SHELL") && !override_keys.contains_key("SHELL") {
        env.push(format!("SHELL={fallback_shell}"));
    }
    if !has_non_empty_env_value(&env, "PATH") && !override_keys.contains_key("PATH") {
        env.push(format!("PATH={DEFAULT_PATH}"));
    }
    #[cfg(unix)]
    if crate::assistant_channels::has_any_assistant_channel(config.managed_credential_clients) {
        let local_bin = crate::assistant_channels::local_bin_dir(&config.home_root);
        let local_bin = local_bin.to_string_lossy();
        if let Some(path_entry) = env.iter_mut().find(|entry| entry.starts_with("PATH=")) {
            let current = &path_entry["PATH=".len()..];
            if !current.split(':').any(|segment| segment == local_bin) {
                *path_entry = format!("PATH={local_bin}:{current}");
            }
        }
    }
    if !term.is_empty() {
        env.push(format!("TERM={term}"));
    }
    for entry in persisted {
        if let Some((key, _)) = entry.split_once('=')
            && (is_non_overridable_environment_name(key) || session_override.contains_key(key))
        {
            continue;
        }
        env.push(entry);
    }
    env.extend(
        extra
            .iter()
            .filter(|entry| {
                entry
                    .split_once('=')
                    .is_none_or(|(key, _)| !is_non_overridable_environment_name(key))
            })
            .cloned(),
    );
    env
}

pub fn load_persisted_environment(config: &Config) -> Vec<String> {
    let path: PathBuf = match &config.host {
        Some(host) => {
            // Never consult HOME/.codewire in host placement, even as fallback.
            if config.validate_host().is_err() {
                return Vec::new();
            }
            let path = host.state_root.join("environment.json");
            if !fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
                return Vec::new();
            }
            path
        }
        None => config.home_root.join(".codewire/environment.json"),
    };
    let Ok(data) = fs::read(&path) else {
        return Vec::new();
    };
    if data.is_empty() {
        return Vec::new();
    }

    let Ok(values) = serde_json::from_slice::<BTreeMap<String, String>>(&data) else {
        tracing::warn!(path = %path.display(), "workspace daemon: ignoring invalid persisted environment");
        return Vec::new();
    };

    values
        .into_iter()
        .filter(|(key, _)| !is_non_overridable_environment_name(key))
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

/// Daemon configuration that no session, command or managed agent may see.
/// Every other variable of the daemon's own environment is child-visible.
pub fn is_internal_environment_name(name: &str) -> bool {
    matches!(
        name,
        DAEMON_AUTH_TOKEN_ENV
            | MANAGED_CREDENTIAL_CLIENTS_ENV
            | codewire_daemon_proto::WORKSPACE_POD_UID_ENV
            | codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD_ENV
            | codewire_daemon_proto::HOSTED_ROOT_EXEC_DEFAULT_ROOT_ENV
            | "CODEWIRE_HOSTED_PLATFORM_DIAL_FD"
    )
}

/// Adjusts a built process environment for opt-in `user="root"` execution
/// (#7875): sets `HOME=/root`, `USER=root`, `LOGNAME=root`, and ensures
/// standard sbin directories are on `PATH` unless explicitly overridden by the
/// caller's request `env`.
pub(crate) fn apply_root_user_env(environment: &mut ProcessEnvironment) {
    for (key, value) in [("HOME", "/root"), ("USER", "root"), ("LOGNAME", "root")] {
        if environment.override_names.contains(key) {
            continue;
        }
        let prefix = format!("{key}=");
        environment
            .entries
            .retain(|entry| !entry.starts_with(&prefix));
        environment.entries.push(format!("{key}={value}"));
    }
    if !environment.override_names.contains("PATH") {
        let sbin_dirs = ["/usr/local/sbin", "/usr/sbin", "/sbin"];
        if let Some(path_entry) = environment
            .entries
            .iter_mut()
            .find(|entry| entry.starts_with("PATH="))
        {
            let current = &path_entry["PATH=".len()..];
            let missing: Vec<&str> = sbin_dirs
                .iter()
                .copied()
                .filter(|dir| !current.split(':').any(|segment| segment == *dir))
                .collect();
            if !missing.is_empty() {
                *path_entry = format!("PATH={}:{current}", missing.join(":"));
            }
        } else {
            environment
                .entries
                .push("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
        }
    }
}

/// Daemon configuration that persisted defaults or per-command `extra` env
/// entries may never override: internal secrets (stripped everywhere) plus
/// `CODEWIRE_HOME_ROOT` (child-visible from the daemon's own environment, but
/// never spoofable by a project or command request).
fn is_non_overridable_environment_name(name: &str) -> bool {
    is_internal_environment_name(name) || name == HOME_ROOT_ENV
}

pub fn default_shell() -> String {
    if let Ok(shell) = std::env::var("SHELL")
        && !shell.is_empty()
    {
        return shell;
    }
    if is_executable("/bin/bash") {
        return "/bin/bash".into();
    }
    "/bin/sh".into()
}

pub fn default_shell_for(config: &Config) -> String {
    config.process_execution.default_shell(default_shell)
}

/// Shell used for non-interactive SSH exec commands (`ssh host "cmd"`),
/// keeping POSIX/bash semantics even when the user's interactive login shell
/// is `zsh`.
pub fn non_interactive_exec_shell() -> String {
    if is_executable("/bin/bash") {
        return "/bin/bash".into();
    }
    "/bin/sh".into()
}

fn is_executable(path: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        fs::metadata(path)
            .map(|metadata| metadata.is_file())
            .unwrap_or(false)
    }
}

fn has_non_empty_env_value(env: &[String], key: &str) -> bool {
    let prefix = format!("{key}=");
    env.iter()
        .any(|entry| entry.starts_with(&prefix) && entry.len() > prefix.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CredentialBridgeConfig, LaunchProjectionConfig};

    fn test_config(home_root: PathBuf) -> Config {
        Config {
            listen_addr: "127.0.0.1:0".into(),
            workspace_root: PathBuf::from("/workspace"),
            home_root,
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: crate::DaemonAuthToken::new("daemon-env-test-token").unwrap(),
            process_execution: crate::execution::ProcessExecution::Native,
            credential_bridge: None,
            managed_credential_clients: Default::default(),
            interception: None,
            host: None,
            launch_projection: None,
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        }
    }

    /// The managed environment of one command with no declared values.
    fn managed_entries(config: &Config) -> Vec<String> {
        build_managed_process_env_from(config, Vec::new(), &[], "", Vec::new(), "/bin/sh")
            .unwrap()
            .entries
    }

    /// Off (#3999), every managed value is exactly the plain projection's;
    /// on, the Anthropic base is gone and the bearer is the placeholder, and
    /// nothing else changes.
    #[test]
    fn an_intercepted_boot_changes_only_the_anthropic_names() {
        let config = selected_config(
            PathBuf::from("/home/codewire"),
            &["codex", "openai", "anthropic", "ssh"],
            CredentialBridgeTransport::Local,
        );
        let off = managed_entries(&config);
        for (name, value) in config
            .managed_credential_clients
            .for_placement(ManagedCredentialClientPlacement::Native)
            .environment
        {
            assert!(off.contains(&format!("{name}={value}")), "{name}");
        }

        let placeholder =
            codewire_access::CredentialPlaceholder::parse(&format!("cwp1_{}A", "C".repeat(42)))
                .unwrap();
        let openai_placeholder =
            codewire_access::CredentialPlaceholder::parse(&format!("cwp1_{}A", "D".repeat(42)))
                .unwrap();
        let mut intercepted = config.clone();
        intercepted.interception = Some(
            codewire_access::Interception::new(Some(placeholder.clone()))
                .with_openai(openai_placeholder.clone()),
        );
        let on = managed_entries(&intercepted);
        assert!(
            !on.iter()
                .any(|entry| entry.starts_with("ANTHROPIC_BASE_URL="))
        );
        assert!(!on.iter().any(|entry| entry.starts_with("OPENAI_BASE_URL=")));
        assert!(on.contains(&format!(
            "ANTHROPIC_AUTH_TOKEN={}",
            placeholder.with_anthropic_prefix(codewire_access::AnthropicPlaceholderPrefix::OAuth)
        )));
        assert!(on.contains(&format!("OPENAI_API_KEY={}", openai_placeholder.as_str())));
        let others = |entries: &[String]| {
            entries
                .iter()
                .filter(|entry| !entry.starts_with("ANTHROPIC_") && !entry.starts_with("OPENAI_"))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(others(&on), others(&off));
    }

    /// A hosted daemon that installed its egress CA (#6072) names it in
    /// every launch, and the bundle while Codex is selected; one that did not
    /// names neither; an image's or project's own value is kept.
    #[test]
    fn a_hosted_launch_names_the_installed_egress_ca_never_over_its_own() {
        let value = |entries: &[String], name: &str| {
            entries
                .iter()
                .find_map(|entry| entry.strip_prefix(&format!("{name}=")))
                .map(str::to_owned)
        };
        let mut config = selected_config(
            PathBuf::from("/home/codewire"),
            &["codex", "anthropic"],
            CredentialBridgeTransport::Hosted,
        );
        config.interception = Some(codewire_access::Interception::new(None));
        let not_installed = managed_entries(&config);
        assert_eq!(value(&not_installed, "NODE_EXTRA_CA_CERTS"), None);
        assert_eq!(value(&not_installed, "REQUESTS_CA_BUNDLE"), None);
        assert_eq!(value(&not_installed, "DENO_CERT"), None);
        assert_eq!(value(&not_installed, "AWS_CA_BUNDLE"), None);
        assert_eq!(value(&not_installed, "CODEX_CA_CERTIFICATE"), None);
        assert_eq!(value(&not_installed, "JAVA_TOOL_OPTIONS"), None);

        config.interception = config
            .interception
            .map(codewire_access::Interception::with_hosted_ca_installed);
        let installed = managed_entries(&config);
        assert_eq!(
            value(&installed, "NODE_EXTRA_CA_CERTS").as_deref(),
            Some(HOSTED_EGRESS_TRUST_CA_PATH)
        );
        assert_eq!(
            value(&installed, "REQUESTS_CA_BUNDLE").as_deref(),
            Some(HOSTED_EGRESS_TRUST_BUNDLE_PATH)
        );
        assert_eq!(
            value(&installed, "DENO_CERT").as_deref(),
            Some(HOSTED_EGRESS_TRUST_BUNDLE_PATH)
        );
        assert_eq!(
            value(&installed, "AWS_CA_BUNDLE").as_deref(),
            Some(HOSTED_EGRESS_TRUST_BUNDLE_PATH)
        );
        assert_eq!(
            value(&installed, "JAVA_TOOL_OPTIONS").as_deref(),
            Some(
                "-Djavax.net.ssl.trustStore=/codewire/run/egress-trust/cacerts.jks \
                 -Djavax.net.ssl.trustStorePassword=changeit"
            )
        );
        assert_eq!(value(&installed, "SSL_CERT_FILE"), None);
        assert_eq!(value(&installed, "CURL_CA_BUNDLE"), None);
        assert_eq!(
            value(&installed, "CODEX_CA_CERTIFICATE").as_deref(),
            Some(HOSTED_EGRESS_TRUST_BUNDLE_PATH)
        );

        let image = vec![
            ("NODE_EXTRA_CA_CERTS".to_owned(), "/opt/corp.pem".to_owned()),
            (
                "REQUESTS_CA_BUNDLE".to_owned(),
                "/opt/corp-requests.pem".to_owned(),
            ),
            ("DENO_CERT".to_owned(), "/opt/corp-deno.pem".to_owned()),
            ("AWS_CA_BUNDLE".to_owned(), "/opt/corp-aws.pem".to_owned()),
            (
                "JAVA_TOOL_OPTIONS".to_owned(),
                "-Djavax.net.ssl.trustStore=/opt/corp.jks".to_owned(),
            ),
        ];
        let project = vec!["CODEX_CA_CERTIFICATE=/opt/project.crt".to_owned()];
        let own = build_managed_process_env_from(&config, project, &[], "", image, "/bin/sh")
            .unwrap()
            .entries;
        assert_eq!(
            value(&own, "NODE_EXTRA_CA_CERTS").as_deref(),
            Some("/opt/corp.pem")
        );
        assert_eq!(
            value(&own, "REQUESTS_CA_BUNDLE").as_deref(),
            Some("/opt/corp-requests.pem")
        );
        assert_eq!(
            value(&own, "DENO_CERT").as_deref(),
            Some("/opt/corp-deno.pem")
        );
        assert_eq!(
            value(&own, "AWS_CA_BUNDLE").as_deref(),
            Some("/opt/corp-aws.pem")
        );
        assert_eq!(
            value(&own, "JAVA_TOOL_OPTIONS").as_deref(),
            Some("-Djavax.net.ssl.trustStore=/opt/corp.jks")
        );
        assert_eq!(
            value(&own, "CODEX_CA_CERTIFICATE").as_deref(),
            Some("/opt/project.crt")
        );

        // User/image JAVA_TOOL_OPTIONS without trustStore is extended rather than replaced.
        let heap_only = build_managed_process_env_from(
            &config,
            vec!["JAVA_TOOL_OPTIONS=-Xmx2g".to_owned()],
            &[],
            "",
            Vec::new(),
            "/bin/sh",
        )
        .unwrap()
        .entries;
        assert_eq!(
            value(&heap_only, "JAVA_TOOL_OPTIONS").as_deref(),
            Some(
                "-Xmx2g -Djavax.net.ssl.trustStore=/codewire/run/egress-trust/cacerts.jks \
                 -Djavax.net.ssl.trustStorePassword=changeit"
            )
        );

        let project_requests = vec!["REQUESTS_CA_BUNDLE=/opt/project-requests.pem".to_owned()];
        let from_project = build_managed_process_env_from(
            &config,
            project_requests,
            &[],
            "",
            Vec::new(),
            "/bin/sh",
        )
        .unwrap()
        .entries;
        assert_eq!(
            value(&from_project, "REQUESTS_CA_BUNDLE").as_deref(),
            Some("/opt/project-requests.pem")
        );

        let command_override = vec!["REQUESTS_CA_BUNDLE=/opt/cmd-requests.pem".to_owned()];
        let from_command = build_managed_process_env_from(
            &config,
            Vec::new(),
            &command_override,
            "",
            Vec::new(),
            "/bin/sh",
        )
        .unwrap()
        .entries;
        assert_eq!(
            value(&from_command, "REQUESTS_CA_BUNDLE").as_deref(),
            Some("/opt/cmd-requests.pem")
        );

        let mut claude_only = selected_config(
            PathBuf::from("/home/codewire"),
            &["anthropic"],
            CredentialBridgeTransport::Hosted,
        );
        claude_only.interception =
            Some(codewire_access::Interception::new(None).with_hosted_ca_installed());
        let claude_only = managed_entries(&claude_only);
        assert!(value(&claude_only, "NODE_EXTRA_CA_CERTS").is_some());
        assert_eq!(
            value(&claude_only, "REQUESTS_CA_BUNDLE").as_deref(),
            Some(HOSTED_EGRESS_TRUST_BUNDLE_PATH)
        );
        assert_eq!(value(&claude_only, "CODEX_CA_CERTIFICATE"), None);
    }

    /// A hosted launch that projects GitHub's placeholder (#4001) hands Git
    /// and `gh` the placeholder and the front door's trust: Git's helper and
    /// `GH_TOKEN`, Git's `sslCAInfo` for `https://github.com/` naming the
    /// bundle, and `SSL_CERT_DIR` naming the single merged CA directory (never
    /// colon-separated, #7610), never over an image's or project's own. Any
    /// launch with an installed CA gets `SSL_CERT_DIR` (covering host-bound
    /// secrets too); without an installed CA, no `SSL_CERT_DIR` is set.
    #[test]
    fn a_hosted_launch_with_githubs_placeholder_gives_git_and_gh_the_front_doors_trust() {
        let value = |entries: &[String], name: &str| {
            entries
                .iter()
                .find_map(|entry| entry.strip_prefix(&format!("{name}=")))
                .map(str::to_owned)
        };
        let git_config = |entries: &[String]| {
            let count: usize = value(entries, "GIT_CONFIG_COUNT").unwrap().parse().unwrap();
            (0..count)
                .map(|index| {
                    (
                        value(entries, &format!("GIT_CONFIG_KEY_{index}")).unwrap(),
                        value(entries, &format!("GIT_CONFIG_VALUE_{index}")).unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let placeholder =
            codewire_access::CredentialPlaceholder::parse(&format!("cwp1_{}A", "G".repeat(42)))
                .unwrap();
        let mut config = selected_config(
            PathBuf::from("/home/codewire"),
            &["github", "anthropic"],
            CredentialBridgeTransport::Hosted,
        );
        let installed = codewire_access::Interception::new(None).with_hosted_ca_installed();
        config.interception = Some(
            installed
                .clone()
                .with_github(placeholder.clone(), HOSTED_EGRESS_TRUST_BUNDLE_PATH),
        );
        let github = managed_entries(&config);
        assert_eq!(
            value(&github, "SSL_CERT_DIR").as_deref(),
            Some(HOSTED_EGRESS_TRUST_CA_DIR)
        );
        assert!(!value(&github, "SSL_CERT_DIR").unwrap().contains(':'));
        assert_eq!(
            value(&github, "GH_TOKEN").as_deref(),
            Some(placeholder.as_str())
        );
        assert_eq!(
            value(&github, "CARGO_NET_GIT_FETCH_WITH_CLI").as_deref(),
            Some("true")
        );
        let entries = git_config(&github);
        assert!(entries.contains(&(
            "http.https://github.com/.sslCAInfo".to_owned(),
            HOSTED_EGRESS_TRUST_BUNDLE_PATH.to_owned()
        )));
        assert!(
            entries
                .iter()
                .any(|(key, value)| key == "credential.https://github.com.helper"
                    && value.contains(placeholder.as_str()))
        );

        let image = vec![
            ("SSL_CERT_DIR".to_owned(), "/opt/corp-certs".to_owned()),
            (
                "CARGO_NET_GIT_FETCH_WITH_CLI".to_owned(),
                "false".to_owned(),
            ),
        ];
        let own = build_managed_process_env_from(&config, Vec::new(), &[], "", image, "/bin/sh")
            .unwrap()
            .entries;
        assert_eq!(
            value(&own, "SSL_CERT_DIR").as_deref(),
            Some("/opt/corp-certs")
        );
        assert_eq!(
            value(&own, "CARGO_NET_GIT_FETCH_WITH_CLI").as_deref(),
            Some("false")
        );
        let project = vec![
            "SSL_CERT_DIR=/opt/project-certs".to_owned(),
            "CARGO_NET_GIT_FETCH_WITH_CLI=false".to_owned(),
        ];
        let own = build_managed_process_env_from(&config, project, &[], "", Vec::new(), "/bin/sh")
            .unwrap()
            .entries;
        assert_eq!(
            value(&own, "SSL_CERT_DIR").as_deref(),
            Some("/opt/project-certs")
        );
        assert_eq!(
            value(&own, "CARGO_NET_GIT_FETCH_WITH_CLI").as_deref(),
            Some("false")
        );

        config.interception = Some(installed);
        let without = managed_entries(&config);
        assert_eq!(
            value(&without, "SSL_CERT_DIR").as_deref(),
            Some(HOSTED_EGRESS_TRUST_CA_DIR)
        );
        assert_eq!(value(&without, "CARGO_NET_GIT_FETCH_WITH_CLI"), None);
        assert_ne!(
            value(&without, "GH_TOKEN").as_deref(),
            Some(placeholder.as_str())
        );
        config.interception = Some(
            codewire_access::Interception::new(None)
                .with_github(placeholder.clone(), HOSTED_EGRESS_TRUST_BUNDLE_PATH),
        );
        assert_eq!(value(&managed_entries(&config), "SSL_CERT_DIR"), None);
        assert_eq!(
            value(&managed_entries(&config), "CARGO_NET_GIT_FETCH_WITH_CLI"),
            None
        );

        // Host-bound Git Basic credentials also need `git` CLI on both hosted
        // and local placements so Cargo reads their `GIT_CONFIG_*` entries.
        let key = codewire_access::PlaceholderKey::from_slice(&[0x55; 32]).unwrap();
        let env_id = codewire_access::EnvironmentId::parse("env-cargo-bound-git").unwrap();
        let cred_id = codewire_access::CredentialId::parse("cred-bound-git").unwrap();
        let bound_git = vec![
            codewire_access::BoundCredentialGitEntry::new(
                codewire_access::BoundHost::parse(
                    "git.corp.example",
                    &codewire_access::ReservedHosts::default(),
                )
                .unwrap(),
                "git-user",
                codewire_access::BoundCredentialPlaceholder::derive(&key, &env_id, &cred_id, None),
            )
            .unwrap(),
        ];
        let mut bound_hosted = selected_config(
            PathBuf::from("/home/codewire"),
            &["anthropic"],
            CredentialBridgeTransport::Hosted,
        );
        bound_hosted.interception = Some(
            codewire_access::Interception::new(None)
                .with_hosted_ca_installed()
                .with_bound_credentials(
                    Vec::new(),
                    bound_git.clone(),
                    HOSTED_EGRESS_TRUST_BUNDLE_PATH,
                ),
        );
        assert_eq!(
            value(
                &managed_entries(&bound_hosted),
                "CARGO_NET_GIT_FETCH_WITH_CLI"
            )
            .as_deref(),
            Some("true")
        );

        let mut bound_local = selected_config(
            PathBuf::from("/home/codewire"),
            &["anthropic"],
            CredentialBridgeTransport::Local,
        );
        bound_local.interception = Some(
            codewire_access::Interception::new(None).with_bound_credentials(
                Vec::new(),
                bound_git,
                codewire_daemon_proto::LOCAL_EGRESS_TRUST_BUNDLE_PATH,
            ),
        );
        assert_eq!(
            value(
                &managed_entries(&bound_local),
                "CARGO_NET_GIT_FETCH_WITH_CLI"
            )
            .as_deref(),
            Some("true")
        );
    }

    fn selected_config(
        home_root: PathBuf,
        slots: &[&str],
        transport: CredentialBridgeTransport,
    ) -> Config {
        let mut config = test_config(home_root);
        config.managed_credential_clients =
            codewire_access::ManagedCredentialClients::from_profile_slots(slots.iter().copied())
                .unwrap();
        config.credential_bridge = Some(CredentialBridgeConfig {
            transport,
            environment_id: uuid::Uuid::from_u128(29),
            environment_generation: 7,
            ingress_socket: "/run/codewire/credentials.sock".into(),
            ingress_uid: 1000,
            ingress_gid: 1000,
        });
        config.launch_projection = Some(LaunchProjectionConfig {
            selection_sha256: [7; 32],
            native: None,
        });
        config
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_saved_environment_uses_only_state_root_and_preserves_home_state() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        fs::create_dir_all(home.join(".codewire")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let home_path = home.join(".codewire/environment.json");
        fs::write(&home_path, br#"{"ORIGIN":"home-must-not-be-read"}"#).unwrap();
        let mut config = test_config(home);
        config.host = Some(crate::HostConfig {
            state_root: state.clone(),
        });
        assert!(load_persisted_environment(&config).is_empty());
        fs::write(
            state.join("environment.json"),
            br#"{"ORIGIN":"explicit-host-state"}"#,
        )
        .unwrap();
        assert_eq!(
            load_persisted_environment(&config),
            vec!["ORIGIN=explicit-host-state"]
        );
        assert_eq!(
            fs::read(&home_path).unwrap(),
            br#"{"ORIGIN":"home-must-not-be-read"}"#
        );
        #[cfg(unix)]
        {
            fs::remove_file(state.join("environment.json")).unwrap();
            std::os::unix::fs::symlink(&home_path, state.join("environment.json")).unwrap();
            assert!(load_persisted_environment(&config).is_empty());
        }
    }

    #[test]
    fn selected_managed_routing_replaces_only_selected_inherited_provider_values() {
        for (transport, expected_codex_home) in [
            (
                CredentialBridgeTransport::Local,
                codewire_access::CODEX_NATIVE_HOME,
            ),
            (
                CredentialBridgeTransport::Hosted,
                codewire_access::CODEX_PLATFORM_HOME,
            ),
        ] {
            let config = selected_config(
                PathBuf::from("/home/codewire"),
                &["codex", "openai", "anthropic", "ssh"],
                transport,
            );
            let environment = build_managed_process_env_from(
                &config,
                vec!["APPLICATION=declared".into()],
                &["REQUEST=explicit".into()],
                "",
                [
                    ("CODEX_HOME".into(), "/image/codex".into()),
                    ("OPENAI_API_KEY".into(), "image-openai".into()),
                    ("OPENAI_BASE_URL".into(), "https://image.openai".into()),
                    ("ANTHROPIC_API_KEY".into(), "image-anthropic".into()),
                    ("ANTHROPIC_AUTH_TOKEN".into(), "image-token".into()),
                    (
                        "ANTHROPIC_BASE_URL".into(),
                        "https://image.anthropic".into(),
                    ),
                    ("CLAUDE_CODE_OAUTH_TOKEN".into(), "image-oauth".into()),
                    ("GITHUB_TOKEN".into(), "unselected-image-value".into()),
                    ("SSH_AUTH_SOCK".into(), "/image/ssh-agent.sock".into()),
                    (MANAGED_CREDENTIAL_CLIENTS_ENV.into(), "v1:codex".into()),
                ],
                "/bin/sh",
            )
            .unwrap();
            let values = env_map(&environment.entries);
            assert_eq!(values["CODEX_HOME"], expected_codex_home);
            assert_eq!(values["OPENAI_API_KEY"], "codewire-managed");
            assert_eq!(
                values["OPENAI_BASE_URL"],
                "http://127.0.0.1:38081/_codewire/openai/v1"
            );
            // The API-key form: only its own variable; the image's values of
            // the other Anthropic names are removed, not emptied.
            assert!(!values.contains_key("ANTHROPIC_API_KEY"));
            assert_eq!(values["ANTHROPIC_AUTH_TOKEN"], "codewire-managed");
            assert_eq!(
                values["ANTHROPIC_BASE_URL"],
                "http://127.0.0.1:38081/_codewire/anthropic"
            );
            assert!(!values.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
            assert_eq!(values["GITHUB_TOKEN"], "unselected-image-value");
            assert_eq!(
                values["SSH_AUTH_SOCK"],
                match transport {
                    CredentialBridgeTransport::Local => codewire_access::SSH_NATIVE_AUTH_SOCK,
                    CredentialBridgeTransport::Hosted => codewire_access::SSH_PLATFORM_AUTH_SOCK,
                }
            );
            assert_eq!(values["APPLICATION"], "declared");
            assert_eq!(values["REQUEST"], "explicit");
            assert!(!values.contains_key(MANAGED_CREDENTIAL_CLIENTS_ENV));
        }
    }

    /// A proxy the image, the project or one command names never receives a
    /// managed route's loopback request: the exemption list every process
    /// gets ends with the loopback destinations, on both placements, whether
    /// or not a list was declared. A declared list keeps its own entries.
    #[test]
    fn a_declared_proxy_is_bypassed_for_loopback_on_both_placements() {
        const LOOPBACK: &str = "127.0.0.1,localhost,::1";
        for transport in [
            CredentialBridgeTransport::Local,
            CredentialBridgeTransport::Hosted,
        ] {
            for slots in [&["anthropic"][..], &["codex", "github", "ssh"]] {
                let config = selected_config(PathBuf::from("/home/codewire"), slots, transport);
                let build = |persisted: &[&str], extra: &[&str], inherited: &[(&str, &str)]| {
                    env_map(
                        &build_managed_process_env_from(
                            &config,
                            persisted.iter().map(|entry| (*entry).to_owned()).collect(),
                            &extra
                                .iter()
                                .map(|entry| (*entry).to_owned())
                                .collect::<Vec<_>>(),
                            "",
                            inherited
                                .iter()
                                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
                            "/bin/sh",
                        )
                        .unwrap()
                        .entries,
                    )
                };
                // Nothing declared: exactly the loopback destinations.
                let empty = build(&[], &[], &[]);
                assert_eq!(empty["NO_PROXY"], LOOPBACK);
                assert_eq!(empty["no_proxy"], LOOPBACK);

                // The proxy itself is the user's and stays as declared.
                let declared = build(
                    &[
                        "HTTPS_PROXY=http://proxy.example:3128",
                        "NO_PROXY=corp.example,10.0.0.0/8",
                    ],
                    &[],
                    &[
                        ("http_proxy", "http://image-proxy.example:3128"),
                        ("no_proxy", ".image.example"),
                    ],
                );
                assert_eq!(declared["HTTPS_PROXY"], "http://proxy.example:3128");
                assert_eq!(declared["http_proxy"], "http://image-proxy.example:3128");
                assert_eq!(
                    declared["NO_PROXY"],
                    format!("corp.example,10.0.0.0/8,{LOOPBACK}")
                );
                assert_eq!(declared["no_proxy"], format!(".image.example,{LOOPBACK}"));

                // One command's own list is extended too, and its entry is
                // the only one of that name.
                let environment = build_managed_process_env_from(
                    &config,
                    vec!["NO_PROXY=corp.example".into()],
                    &["NO_PROXY=command.example,localhost".into()],
                    "",
                    [("NO_PROXY".to_owned(), "image.example".to_owned())],
                    "/bin/sh",
                )
                .unwrap();
                assert_eq!(
                    environment
                        .entries
                        .iter()
                        .filter(|entry| entry.starts_with("NO_PROXY="))
                        .collect::<Vec<_>>(),
                    ["NO_PROXY=command.example,localhost,127.0.0.1,::1"]
                );
                // An application secret of either name is not applied over
                // the extended list: both are launch override names, beside
                // the gh names and the unreserved Git rewrite entries while
                // GitHub is selected (with the SSH key: two entries).
                let mut expected = BTreeSet::from(["NO_PROXY".to_owned(), "no_proxy".to_owned()]);
                if slots.contains(&"github") {
                    expected.extend(
                        [
                            "GH_CONFIG_DIR",
                            "GH_TOKEN",
                            "GIT_CONFIG_KEY_1",
                            "GIT_CONFIG_VALUE_1",
                        ]
                        .map(str::to_owned),
                    );
                }
                assert_eq!(environment.override_names, expected);
            }
            // SSH alone, or no selection, has no HTTP route: nothing is set
            // and a declared list is the workload's own. SSH's only launch
            // overrides are its Git rewrite of GitHub's `git://` form.
            let config = selected_config(PathBuf::from("/home/codewire"), &["ssh"], transport);
            let environment = env_map(
                &build_managed_process_env_from(
                    &config,
                    vec!["NO_PROXY=corp.example".into()],
                    &[],
                    "",
                    [],
                    "/bin/sh",
                )
                .unwrap()
                .entries,
            );
            assert_eq!(environment["NO_PROXY"], "corp.example");
            assert!(!environment.contains_key("no_proxy"));
            let overrides = build_managed_process_env_from(
                &config,
                vec!["NO_PROXY=corp.example".into()],
                &[],
                "",
                [],
                "/bin/sh",
            )
            .unwrap()
            .override_names;
            assert_eq!(
                overrides,
                BTreeSet::from(
                    ["GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"]
                        .map(str::to_owned)
                )
            );
        }
    }

    /// The `gh` names are projected without being reserved, so a declared
    /// value cannot be refused. On both placements the managed value wins
    /// over a declared environment entry and over an application secret of
    /// the same name; only an explicit per-command value outranks it.
    #[test]
    fn a_declared_gh_configuration_loses_to_the_managed_one_on_both_placements() {
        for (transport, directory) in [
            (
                CredentialBridgeTransport::Local,
                codewire_access::GH_NATIVE_CONFIG_DIR,
            ),
            (
                CredentialBridgeTransport::Hosted,
                codewire_access::GH_PLATFORM_CONFIG_DIR,
            ),
        ] {
            let config = selected_config(PathBuf::from("/home/codewire"), &["github"], transport);
            let build = |persisted: &[&str], extra: &[&str]| {
                build_managed_process_env_from(
                    &config,
                    persisted.iter().map(|entry| (*entry).to_owned()).collect(),
                    &extra
                        .iter()
                        .map(|entry| (*entry).to_owned())
                        .collect::<Vec<_>>(),
                    "",
                    [
                        ("GH_CONFIG_DIR".to_owned(), "/image/gh".to_owned()),
                        ("GH_TOKEN".to_owned(), "image-value".to_owned()),
                    ],
                    "/bin/sh",
                )
                .unwrap()
            };
            // The gh names, the Git rewrite entries GitHub projects without
            // reserving, and the proxy exemption list every HTTP client
            // selection fixes.
            let gh_names = BTreeSet::from(
                [
                    "GH_CONFIG_DIR",
                    "GH_TOKEN",
                    "GIT_CONFIG_KEY_1",
                    "GIT_CONFIG_KEY_2",
                    "GIT_CONFIG_KEY_3",
                    "GIT_CONFIG_VALUE_1",
                    "GIT_CONFIG_VALUE_2",
                    "GIT_CONFIG_VALUE_3",
                    "NO_PROXY",
                    "no_proxy",
                ]
                .map(str::to_owned),
            );

            // Nothing declared: the managed values, each exactly once.
            let plain = build(&[], &[]);
            let values = env_map(&plain.entries);
            assert_eq!(values["GH_CONFIG_DIR"], directory);
            assert_eq!(values["GH_TOKEN"], codewire_access::GH_TOKEN_PLACEHOLDER);
            assert_eq!(
                plain
                    .entries
                    .iter()
                    .filter(|entry| entry.starts_with("GH_"))
                    .count(),
                2
            );
            // An application secret of either name is not applied over them.
            assert_eq!(plain.override_names, gh_names);

            // A declared environment entry loses, and nothing else of the
            // declared environment is touched.
            let declared = build(
                &[
                    "GH_CONFIG_DIR=/home/codewire/.config/gh",
                    "GH_TOKEN=declared",
                    "APPLICATION=declared",
                ],
                &[],
            );
            let values = env_map(&declared.entries);
            assert_eq!(values["GH_CONFIG_DIR"], directory);
            assert_eq!(values["GH_TOKEN"], codewire_access::GH_TOKEN_PLACEHOLDER);
            assert_eq!(values["APPLICATION"], "declared");
            assert_eq!(
                declared
                    .entries
                    .iter()
                    .filter(|entry| entry.starts_with("GH_"))
                    .count(),
                2
            );
            assert_eq!(declared.override_names, gh_names);

            // An explicit value for this one command is the user's own.
            let explicit = build(
                &["GH_CONFIG_DIR=/home/codewire/.config/gh"],
                &["GH_CONFIG_DIR=/explicit/gh"],
            );
            let values = env_map(&explicit.entries);
            assert_eq!(values["GH_CONFIG_DIR"], "/explicit/gh");
            assert_eq!(values["GH_TOKEN"], codewire_access::GH_TOKEN_PLACEHOLDER);
            assert_eq!(explicit.override_names, gh_names);

            // The reserved Git names are still refused, never merged.
            assert_eq!(
                build_managed_process_env_from(
                    &config,
                    vec!["GIT_CONFIG_COUNT=2".into()],
                    &[],
                    "",
                    [],
                    "/bin/sh",
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        // Without GitHub the names are the workload's own on both placements.
        for transport in [
            CredentialBridgeTransport::Local,
            CredentialBridgeTransport::Hosted,
        ] {
            let config = selected_config(PathBuf::from("/home/codewire"), &["codex"], transport);
            let environment = build_managed_process_env_from(
                &config,
                vec!["GH_CONFIG_DIR=/home/codewire/.config/gh".into()],
                &[],
                "",
                [("GH_TOKEN".to_owned(), "image-value".to_owned())],
                "/bin/sh",
            )
            .unwrap();
            let values = env_map(&environment.entries);
            assert_eq!(values["GH_CONFIG_DIR"], "/home/codewire/.config/gh");
            assert_eq!(values["GH_TOKEN"], "image-value");
            assert_eq!(
                environment.override_names,
                BTreeSet::from(["NO_PROXY".to_owned(), "no_proxy".to_owned()])
            );
        }
    }

    /// Issue #2720: Git's GitHub URL rewrite reaches every session on both
    /// placements. Its names beyond the GitHub client's reserved three, and
    /// all of them for an SSH key alone, are not reserved: a declared or
    /// inherited value loses to the projected one instead of being refused.
    #[test]
    fn the_github_url_rewrite_wins_over_declared_git_entries_on_both_placements() {
        const MANAGED: &str = "url.http://127.0.0.1:38081/_codewire/github/.insteadOf";
        const SSH: &str = "url.git@github.com:.insteadOf";
        for transport in [
            CredentialBridgeTransport::Local,
            CredentialBridgeTransport::Hosted,
        ] {
            for (slots, persisted, expected) in [
                (
                    &["github"][..],
                    &["GIT_CONFIG_KEY_2=core.editor", "GIT_CONFIG_VALUE_3=vi"][..],
                    &[
                        ("GIT_CONFIG_COUNT", "4"),
                        ("GIT_CONFIG_KEY_0", MANAGED),
                        ("GIT_CONFIG_VALUE_0", "https://github.com/"),
                        ("GIT_CONFIG_KEY_1", MANAGED),
                        ("GIT_CONFIG_VALUE_1", "git://github.com/"),
                        ("GIT_CONFIG_KEY_2", MANAGED),
                        ("GIT_CONFIG_VALUE_2", "git@github.com:"),
                        ("GIT_CONFIG_KEY_3", MANAGED),
                        ("GIT_CONFIG_VALUE_3", "ssh://git@github.com/"),
                    ][..],
                ),
                // The key alone rewrites only `git://`. The image's entry 1
                // is beyond the projected count, so Git never reads it.
                (
                    &["ssh"],
                    &["GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.editor"],
                    &[
                        ("GIT_CONFIG_COUNT", "1"),
                        ("GIT_CONFIG_KEY_0", SSH),
                        ("GIT_CONFIG_VALUE_0", "git://github.com/"),
                        ("GIT_CONFIG_VALUE_1", "image-value"),
                    ],
                ),
                (
                    &["github", "ssh"],
                    &["GIT_CONFIG_KEY_1=core.editor"],
                    &[
                        ("GIT_CONFIG_COUNT", "2"),
                        ("GIT_CONFIG_KEY_0", MANAGED),
                        ("GIT_CONFIG_VALUE_0", "https://github.com/"),
                        ("GIT_CONFIG_KEY_1", MANAGED),
                        ("GIT_CONFIG_VALUE_1", "git://github.com/"),
                    ],
                ),
            ] {
                let config = selected_config(PathBuf::from("/home/codewire"), slots, transport);
                let environment = build_managed_process_env_from(
                    &config,
                    persisted.iter().map(|entry| (*entry).to_owned()).collect(),
                    &[],
                    "",
                    [("GIT_CONFIG_VALUE_1".to_owned(), "image-value".to_owned())],
                    "/bin/sh",
                )
                .unwrap();
                let git: BTreeMap<_, _> = env_map(&environment.entries)
                    .into_iter()
                    .filter(|(name, _)| name.starts_with("GIT_CONFIG_"))
                    .collect();
                assert_eq!(
                    git,
                    expected
                        .iter()
                        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                        .collect::<BTreeMap<_, _>>(),
                    "{slots:?}"
                );
                // Each projected name appears exactly once.
                assert_eq!(
                    environment
                        .entries
                        .iter()
                        .filter(|entry| entry.starts_with("GIT_CONFIG_"))
                        .count(),
                    expected.len(),
                    "{slots:?}"
                );
            }
        }
    }

    #[test]
    fn a_selected_claude_subscription_token_projects_the_claude_code_oauth_placeholder() {
        for transport in [
            CredentialBridgeTransport::Local,
            CredentialBridgeTransport::Hosted,
        ] {
            let mut config =
                selected_config(PathBuf::from("/home/codewire"), &["anthropic"], transport);
            config.managed_credential_clients = config
                .managed_credential_clients
                .with_anthropic_subscription_token()
                .unwrap();
            let environment = build_managed_process_env_from(
                &config,
                Vec::new(),
                &[],
                "",
                [
                    ("ANTHROPIC_API_KEY".into(), "image-anthropic".into()),
                    ("ANTHROPIC_AUTH_TOKEN".into(), "image-token".into()),
                    (
                        "ANTHROPIC_BASE_URL".into(),
                        "https://image.anthropic".into(),
                    ),
                    ("CLAUDE_CODE_OAUTH_TOKEN".into(), "image-oauth".into()),
                    (MANAGED_CREDENTIAL_CLIENTS_ENV.into(), "v2:24".into()),
                ],
                "/bin/sh",
            )
            .unwrap();
            let values = env_map(&environment.entries);
            // Claude Code's subscription mode reaches the managed route with
            // only the placeholder; the image's values of the other two
            // names are removed, never projected as empty strings.
            assert_eq!(values["CLAUDE_CODE_OAUTH_TOKEN"], "codewire-managed");
            assert!(!values.contains_key("ANTHROPIC_AUTH_TOKEN"));
            assert!(!values.contains_key("ANTHROPIC_API_KEY"));
            assert_eq!(
                values["ANTHROPIC_BASE_URL"],
                "http://127.0.0.1:38081/_codewire/anthropic"
            );
            assert!(!values.contains_key(MANAGED_CREDENTIAL_CLIENTS_ENV));
            assert!(!values.values().any(|value| value.starts_with("image-")));
        }
    }

    #[test]
    fn managed_routing_rejects_declared_and_explicit_collisions_before_merge() {
        let config = selected_config(
            PathBuf::from("/home/codewire"),
            &["codex", "openai"],
            CredentialBridgeTransport::Local,
        );
        for (persisted, extra) in [
            (vec!["CODEX_HOME=".into()], Vec::new()),
            (Vec::new(), vec!["OPENAI_API_KEY=".into()]),
            (
                vec!["APPLICATION=ordinary".into()],
                vec!["OPENAI_BASE_URL=https://explicit.invalid".into()],
            ),
        ] {
            let error = build_managed_process_env_from(
                &config,
                persisted,
                &extra,
                "",
                [("PATH".into(), "/usr/bin:/bin".into())],
                "/bin/sh",
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let allowed = build_managed_process_env_from(
            &config,
            vec!["ANTHROPIC_API_KEY=unselected-declared".into()],
            &["ANTHROPIC_BASE_URL=https://unselected.invalid".into()],
            "",
            [("PATH".into(), "/usr/bin:/bin".into())],
            "/bin/sh",
        )
        .unwrap();
        let allowed = env_map(&allowed.entries);
        assert_eq!(allowed["ANTHROPIC_API_KEY"], "unselected-declared");
        assert_eq!(allowed["ANTHROPIC_BASE_URL"], "https://unselected.invalid");

        let ssh = selected_config(
            PathBuf::from("/home/codewire"),
            &["ssh"],
            CredentialBridgeTransport::Local,
        );
        for (persisted, extra) in [
            (vec!["SSH_AUTH_SOCK=/declared.sock".into()], Vec::new()),
            (Vec::new(), vec!["SSH_AUTH_SOCK=/explicit.sock".into()]),
        ] {
            assert_eq!(
                build_managed_process_env_from(&ssh, persisted, &extra, "", Vec::new(), "/bin/sh")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }

        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().to_path_buf();
        fs::create_dir_all(home.join(".codewire")).unwrap();
        fs::write(
            home.join(".codewire/environment.json"),
            br#"{"CODEX_HOME":"persisted-user-value"}"#,
        )
        .unwrap();
        let config = selected_config(home, &["codex"], CredentialBridgeTransport::Local);
        assert_eq!(
            build_process_env(&config, &[], "").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        fs::write(config.home_root.join(".codewire/environment.json"), b"{}").unwrap();
        assert_eq!(
            build_process_env(&config, &["CODEX_HOME=".into()], "")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn no_managed_selection_preserves_provider_environment_and_needs_no_authority() {
        let config = test_config(PathBuf::from("/home/codewire"));
        let environment = build_managed_process_env_from(
            &config,
            Vec::new(),
            &[],
            "",
            [
                ("CODEX_HOME".into(), "/image/codex".into()),
                ("OPENAI_API_KEY".into(), "image-openai".into()),
                ("ANTHROPIC_AUTH_TOKEN".into(), "image-anthropic".into()),
                ("SSH_AUTH_SOCK".into(), "/image/ssh-agent.sock".into()),
            ],
            "/bin/sh",
        )
        .unwrap();
        let values = env_map(&environment.entries);
        assert_eq!(values["CODEX_HOME"], "/image/codex");
        assert_eq!(values["OPENAI_API_KEY"], "image-openai");
        assert_eq!(values["ANTHROPIC_AUTH_TOKEN"], "image-anthropic");
        assert_eq!(values["SSH_AUTH_SOCK"], "/image/ssh-agent.sock");

        let mut invalid = config;
        invalid.managed_credential_clients =
            codewire_access::ManagedCredentialClients::from_profile_slots(["codex"]).unwrap();
        let error =
            build_managed_process_env_from(&invalid, Vec::new(), &[], "", Vec::new(), "/bin/sh")
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn native_runc_protects_fixed_codex_home_without_a_profile_selection() {
        let mut native = test_config(PathBuf::from("/home/codewire"));
        native.process_execution =
            crate::execution::ProcessExecution::Runc(Box::new(crate::execution::RuncExecution {
                helper_path: "/init".into(),
                process_directory: "/run/codewire/processes".into(),
                container_id: "workspace".into(),
                process_wrapper: vec!["/init".into(), "workspace-exec".into()],
                default_shell: "/bin/sh".into(),
                base_environment: vec![format!(
                    "CODEX_HOME={}",
                    codewire_access::CODEX_NATIVE_HOME
                )],
                uid: 1000,
                gid: 1000,
                additional_gids: Vec::new(),
                network_namespace: "/run/codewire/netns/workspace".into(),
                workload_may_become_root: false,
                workload_root: "/generation/merged".into(),
            }));
        native.credential_bridge = Some(CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Local,
            environment_id: uuid::Uuid::from_u128(30),
            environment_generation: 8,
            ingress_socket: "/run/codewire/credentials.sock".into(),
            ingress_uid: 1000,
            ingress_gid: 1000,
        });

        let inherited = build_managed_process_env_from(
            &native,
            Vec::new(),
            &[],
            "",
            [(
                "CODEX_HOME".into(),
                codewire_access::CODEX_NATIVE_HOME.into(),
            )],
            "/bin/sh",
        )
        .unwrap();
        assert_eq!(
            env_map(&inherited.entries)["CODEX_HOME"],
            codewire_access::CODEX_NATIVE_HOME
        );
        for (persisted, explicit) in [
            (vec!["CODEX_HOME=/declared".into()], Vec::new()),
            (Vec::new(), vec!["CODEX_HOME=".into()]),
        ] {
            assert_eq!(
                build_managed_process_env_from(
                    &native,
                    persisted,
                    &explicit,
                    "",
                    [(
                        "CODEX_HOME".into(),
                        codewire_access::CODEX_NATIVE_HOME.into()
                    )],
                    "/bin/sh",
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput
            );
        }

        let mut platform = native;
        platform.process_execution = crate::execution::ProcessExecution::Native;
        platform.credential_bridge.as_mut().unwrap().transport = CredentialBridgeTransport::Hosted;
        let declared = build_managed_process_env_from(
            &platform,
            vec!["CODEX_HOME=/ordinary-platform-value".into()],
            &[],
            "",
            Vec::new(),
            "/bin/sh",
        )
        .unwrap();
        assert_eq!(
            env_map(&declared.entries)["CODEX_HOME"],
            "/ordinary-platform-value"
        );
    }

    #[test]
    fn command_provenance_excludes_image_and_project_defaults_but_preserves_empty_and_term() {
        // Persisted session.env remains the explicit inputs, not resolved app
        // values; rebuilding this pair on relaunch retains the same precedence.
        let extra = vec![
            "DATABASE_URL=first-explicit".into(),
            "DATABASE_URL=".into(),
            "TERM=explicit-terminal".into(),
            format!("{DAEMON_AUTH_TOKEN_ENV}=never-inherit"),
        ];
        for _launch in 0..2 {
            let entries = build_process_env_from(
                &test_config(PathBuf::from("/home/codewire")),
                vec![
                    "PROJECT_ONLY=declared".into(),
                    "DATABASE_URL=declared".into(),
                ],
                &extra,
                "requested-terminal",
                [
                    ("IMAGE_ONLY".into(), "default".into()),
                    ("DATABASE_URL".into(), "image".into()),
                ],
                "/bin/sh",
            );
            let names = command_override_names(&extra, "requested-terminal");
            assert_eq!(
                names,
                BTreeSet::from(["DATABASE_URL".into(), "TERM".into()])
            );
            let values = env_map(&entries);
            assert_eq!(values["DATABASE_URL"], "");
            assert_eq!(values["TERM"], "explicit-terminal");
            assert_eq!(values["PROJECT_ONLY"], "declared");
            assert_eq!(values["IMAGE_ONLY"], "default");
            assert!(!values.contains_key(DAEMON_AUTH_TOKEN_ENV));
        }
        assert_eq!(
            command_override_names(&[], "xterm"),
            BTreeSet::from(["TERM".into()])
        );
        assert!(command_override_names(&[], "").is_empty());
    }

    #[test]
    fn build_process_env_session_overrides_inherited_values() {
        let env = build_process_env_from(
            &test_config(PathBuf::from("/home/codewire")),
            Vec::new(),
            &[
                "HOME=/session-home".into(),
                "USER=session-user".into(),
                "EXTRA=value".into(),
            ],
            "xterm-256color",
            [
                ("HOME".into(), "/container-home".into()),
                ("USER".into(), "container-user".into()),
                ("SHELL".into(), String::new()),
                ("TERM".into(), "linux".into()),
                ("PATH".into(), "/usr/local/bin:/usr/bin".into()),
            ],
            "/bin/sh",
        );
        let values = env_map(&env);

        assert_eq!(
            values.get("HOME").map(String::as_str),
            Some("/session-home")
        );
        assert_eq!(values.get("USER").map(String::as_str), Some("session-user"));
        assert_eq!(values.get("SHELL").map(String::as_str), Some("/bin/sh"));
        assert_eq!(
            values.get("TERM").map(String::as_str),
            Some("xterm-256color")
        );
        assert_eq!(
            values.get("PATH").map(String::as_str),
            Some("/usr/local/bin:/usr/bin")
        );
        assert_eq!(values.get("EXTRA").map(String::as_str), Some("value"));
    }

    #[test]
    fn build_process_env_includes_persisted_workspace_environment() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().to_path_buf();
        fs::create_dir_all(home.join(".codewire")).expect("env dir");
        fs::write(
            home.join(".codewire/environment.json"),
            br#"{"FOO":"from-file","BAR":"from-file","USER":"persisted-user"}"#,
        )
        .expect("environment file");

        let config = test_config(home);
        let persisted = load_persisted_environment(&config);
        let env = build_process_env_from(
            &config,
            persisted,
            &["BAR=from-session".into(), "BAZ=from-session".into()],
            "xterm-256color",
            [
                ("HOME".into(), "/container-home".into()),
                ("USER".into(), "container-user".into()),
                ("SHELL".into(), String::new()),
                ("PATH".into(), "/usr/local/bin:/usr/bin".into()),
            ],
            "/bin/sh",
        );
        let values = env_map(&env);

        assert_eq!(values.get("FOO").map(String::as_str), Some("from-file"));
        assert_eq!(values.get("BAR").map(String::as_str), Some("from-session"));
        assert_eq!(values.get("BAZ").map(String::as_str), Some("from-session"));
        assert_eq!(
            values.get("USER").map(String::as_str),
            Some("persisted-user")
        );
    }

    #[test]
    fn build_process_env_never_projects_daemon_auth_token() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().to_path_buf();
        fs::create_dir_all(home.join(".codewire")).expect("env dir");
        fs::write(
            home.join(".codewire/environment.json"),
            br#"{"CODEWIRE_DAEMON_AUTH_TOKEN":"persisted-marker","CODEWIRE_MANAGED_CREDENTIAL_CLIENTS":"persisted-managed-marker","PERSISTED":"visible"}"#,
        )
        .expect("environment file");

        let config = test_config(home);
        let persisted = load_persisted_environment(&config);
        let env = build_process_env_from(
            &config,
            persisted,
            &[
                "CODEWIRE_DAEMON_AUTH_TOKEN=request-marker".into(),
                "CODEWIRE_MANAGED_CREDENTIAL_CLIENTS=request-managed-marker".into(),
                "REQUEST=visible".into(),
            ],
            "xterm-256color",
            [
                (DAEMON_AUTH_TOKEN_ENV.into(), "inherited-marker".into()),
                (
                    MANAGED_CREDENTIAL_CLIENTS_ENV.into(),
                    "inherited-managed-marker".into(),
                ),
                ("INHERITED".into(), "visible".into()),
            ],
            "/bin/sh",
        );
        let values = env_map(&env);

        assert!(!values.contains_key(DAEMON_AUTH_TOKEN_ENV));
        assert!(!values.contains_key(MANAGED_CREDENTIAL_CLIENTS_ENV));
        assert_eq!(values.get("PERSISTED").map(String::as_str), Some("visible"));
        assert_eq!(values.get("REQUEST").map(String::as_str), Some("visible"));
        assert_eq!(values.get("INHERITED").map(String::as_str), Some("visible"));
        let rendered = format!("{env:?}");
        for marker in [
            "persisted-marker",
            "persisted-managed-marker",
            "request-marker",
            "request-managed-marker",
            "inherited-marker",
            "inherited-managed-marker",
        ] {
            assert!(!rendered.contains(marker));
        }
    }

    #[test]
    fn build_process_env_never_projects_workspace_pod_uid() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().to_path_buf();
        fs::create_dir_all(home.join(".codewire")).expect("env dir");
        fs::write(
            home.join(".codewire/environment.json"),
            br#"{"CODEWIRE_POD_UID":"persisted-uid","PERSISTED":"ok"}"#,
        )
        .expect("environment file");

        let config = test_config(home);
        let env = build_process_env_in(
            &config,
            &["CODEWIRE_POD_UID=request-uid".into()],
            "",
            [
                (
                    codewire_daemon_proto::WORKSPACE_POD_UID_ENV.into(),
                    "333143fc-01f6-4a03-9585-657150b494b9".into(),
                ),
                ("PATH".into(), "/usr/bin:/bin".into()),
            ],
        )
        .unwrap();
        let values = env_map(&env.entries);
        assert!(
            !values.contains_key(codewire_daemon_proto::WORKSPACE_POD_UID_ENV),
            "CODEWIRE_POD_UID must never leak into guest shell environments"
        );
        assert_eq!(values.get("PERSISTED").map(String::as_str), Some("ok"));

        let projected = projected_sandbox_env_in(
            &config,
            [(
                codewire_daemon_proto::WORKSPACE_POD_UID_ENV.into(),
                "333143fc-01f6-4a03-9585-657150b494b9".into(),
            )],
        )
        .unwrap();
        assert!(!projected.contains_key(codewire_daemon_proto::WORKSPACE_POD_UID_ENV));
    }

    #[test]
    fn build_process_env_preserves_inherited_home_root_and_rejects_overrides() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().to_path_buf();
        fs::create_dir_all(home.join(".codewire")).expect("env dir");
        fs::write(
            home.join(".codewire/environment.json"),
            br#"{"CODEWIRE_HOME_ROOT":"/tmp/persisted-spoof","PERSISTED":"ok"}"#,
        )
        .expect("environment file");

        let config = test_config(home);
        let persisted = load_persisted_environment(&config);
        let env = build_process_env_from(
            &config,
            persisted,
            &[
                "CODEWIRE_HOME_ROOT=/tmp/request-spoof".into(),
                "REQUEST=ok".into(),
            ],
            "",
            [(HOME_ROOT_ENV.into(), "/home/user".into())],
            "/bin/sh",
        );
        let values = env_map(&env);

        assert_eq!(
            values.get(HOME_ROOT_ENV).map(String::as_str),
            Some("/home/user")
        );
        assert_eq!(values.get("PERSISTED").map(String::as_str), Some("ok"));
        assert_eq!(values.get("REQUEST").map(String::as_str), Some("ok"));
    }

    #[test]
    fn host_sessions_never_inherit_a_conversation_identity_from_their_daemon() {
        let inherited = || {
            [
                ("CW_ENVIRONMENT".into(), "stale-environment".into()),
                ("CW_SESSION_ID".into(), "session-stale".into()),
                ("INHERITED".into(), "visible".into()),
            ]
        };
        let mut host = test_config(PathBuf::from("/home/codewire"));
        host.host = Some(crate::HostConfig {
            state_root: PathBuf::from("/state/hosts/environment"),
        });
        let values = env_map(&build_process_env_from(
            &host,
            Vec::new(),
            &[],
            "",
            inherited(),
            "/bin/sh",
        ));
        for name in CONVERSATION_IDENTITY_ENV {
            assert!(!values.contains_key(name), "{name} was inherited");
        }
        assert_eq!(values.get("INHERITED").map(String::as_str), Some("visible"));
        // A value the launch names itself is the caller's, not inherited.
        let explicit = env_map(&build_process_env_from(
            &host,
            Vec::new(),
            &["CW_SESSION_ID=session-explicit".into()],
            "",
            inherited(),
            "/bin/sh",
        ));
        assert_eq!(
            explicit.get("CW_SESSION_ID").map(String::as_str),
            Some("session-explicit")
        );
        assert!(!explicit.contains_key("CW_ENVIRONMENT"));
        // Other placements keep their inherited environment unchanged.
        let guest = env_map(&build_process_env_from(
            &test_config(PathBuf::from("/home/codewire")),
            Vec::new(),
            &[],
            "",
            inherited(),
            "/bin/sh",
        ));
        assert_eq!(
            guest.get("CW_ENVIRONMENT").map(String::as_str),
            Some("stale-environment")
        );
        assert_eq!(
            guest.get("CW_SESSION_ID").map(String::as_str),
            Some("session-stale")
        );
    }

    /// The PATH a managed agent's client is resolved on is the one its
    /// session gets: the daemon's, a workspace environment's over it, or the
    /// default for a daemon started without one.
    #[test]
    fn the_session_path_is_the_one_a_session_gets() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().to_path_buf();
        let config = test_config(home.clone());
        let daemon = |path: &str| [("PATH".to_owned(), path.to_owned())];
        assert_eq!(
            session_path_in(&config, daemon("/daemon/bin:/usr/bin")),
            Some("/daemon/bin:/usr/bin".into())
        );
        assert_eq!(
            session_path_in(&config, daemon("")),
            Some(DEFAULT_PATH.into())
        );
        fs::create_dir_all(home.join(".codewire")).expect("env dir");
        fs::write(
            home.join(".codewire/environment.json"),
            br#"{"PATH":"/workspace/bin:/usr/bin"}"#,
        )
        .expect("environment file");
        assert_eq!(
            session_path_in(&config, daemon("/daemon/bin:/usr/bin")),
            Some("/workspace/bin:/usr/bin".into())
        );
    }

    #[test]
    fn build_process_env_supplies_path_for_environment_free_guest_daemon() {
        let env = build_process_env_from(
            &test_config(PathBuf::from("/home/codewire")),
            Vec::new(),
            &[],
            "xterm-256color",
            [
                ("HOME".into(), String::new()),
                ("USER".into(), String::new()),
                ("SHELL".into(), String::new()),
                ("PATH".into(), String::new()),
            ],
            "/bin/sh",
        );
        let values = env_map(&env);
        assert_eq!(values.get("PATH").map(String::as_str), Some(DEFAULT_PATH));
        assert_eq!(
            values.get("HOME").map(String::as_str),
            Some("/home/codewire")
        );
    }

    fn env_map(env: &[String]) -> BTreeMap<String, String> {
        env.iter()
            .filter_map(|entry| {
                let (key, value) = entry.split_once('=')?;
                Some((key.into(), value.into()))
            })
            .collect()
    }

    #[test]
    fn a_session_gets_the_bindings_server_over_the_image_and_project_values() {
        let servers = |config: &Config, persisted: &[&str], extra: &[&str]| {
            let image = [(
                SANDBOX_SERVER_URL_ENV.to_owned(),
                "https://image.invalid".to_owned(),
            )];
            let persisted = persisted
                .iter()
                .map(|value| format!("{SANDBOX_SERVER_URL_ENV}={value}"))
                .collect();
            let extra: Vec<String> = extra
                .iter()
                .map(|value| format!("{SANDBOX_SERVER_URL_ENV}={value}"))
                .collect();
            build_managed_process_env_from(config, persisted, &extra, "", image, "/bin/sh")
                .unwrap()
                .entries
                .into_iter()
                .filter_map(|entry| {
                    entry
                        .strip_prefix(&format!("{SANDBOX_SERVER_URL_ENV}="))
                        .map(str::to_owned)
                })
                .collect::<Vec<_>>()
        };
        let mut config = test_config(PathBuf::from("/home/codewire"));
        config.sandbox_server_url = Some("https://codewire.example".into());
        assert_eq!(
            servers(&config, &["https://project.invalid"], &[]),
            ["https://codewire.example"]
        );
        // The session's own request still wins, as for every variable.
        assert_eq!(
            servers(&config, &[], &["https://session.invalid"]),
            ["https://session.invalid"]
        );
        // Without a server from the binding, the daemon adds none.
        config.sandbox_server_url = None;
        assert_eq!(servers(&config, &[], &[]), ["https://image.invalid"]);
    }

    #[test]
    fn pty_env_defaults_term_when_unset_or_empty_and_preserves_explicit_and_non_pty() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().to_path_buf();
        fs::create_dir_all(home.join(".codewire")).expect("env dir");
        fs::write(
            home.join(".codewire/environment.json"),
            br#"{"TERM":"persisted-term","FOO":"from-file"}"#,
        )
        .expect("environment file");
        let config = test_config(home);
        let term_entries = |entries: &[String]| {
            entries
                .iter()
                .filter(|entry| entry.starts_with("TERM="))
                .cloned()
                .collect::<Vec<_>>()
        };

        // PTY with no TERM anywhere gets DEFAULT_PTY_TERM and protects TERM as an override.
        let unset = build_pty_process_env_in(&config, &[], "", Vec::new()).unwrap();
        assert_eq!(
            term_entries(&unset.entries),
            [format!("TERM={DEFAULT_PTY_TERM}")]
        );
        assert!(unset.override_names.contains("TERM"));
        assert_eq!(
            env_map(&unset.entries).get("FOO").map(String::as_str),
            Some("from-file")
        );

        // PTY with whitespace-only term or empty/inherited daemon TERM still defaults.
        for (term, inherited) in [
            ("   ", Vec::new()),
            ("", vec![("TERM".into(), String::new())]),
            ("", vec![("TERM".into(), "dumb".into())]),
        ] {
            let env = build_pty_process_env_in(&config, &[], term, inherited).unwrap();
            assert_eq!(
                term_entries(&env.entries),
                [format!("TERM={DEFAULT_PTY_TERM}")]
            );
            assert!(env.override_names.contains("TERM"));
        }

        // PTY with empty TERM in extra falls back to explicit term or DEFAULT_PTY_TERM.
        let extra_empty = build_pty_process_env_in(
            &config,
            &["FOO=explicit".into(), "TERM=".into()],
            "",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            term_entries(&extra_empty.entries),
            [format!("TERM={DEFAULT_PTY_TERM}")]
        );
        assert_eq!(
            env_map(&extra_empty.entries).get("FOO").map(String::as_str),
            Some("explicit")
        );
        assert!(extra_empty.override_names.contains("TERM"));

        let extra_empty_with_term =
            build_pty_process_env_in(&config, &["TERM=   ".into()], "vt100", Vec::new()).unwrap();
        assert_eq!(term_entries(&extra_empty_with_term.entries), ["TERM=vt100"]);

        // PTY preserves explicit client term and explicit non-empty extra TERM.
        let explicit_term =
            build_pty_process_env_in(&config, &[], "xterm-kitty", Vec::new()).unwrap();
        assert_eq!(term_entries(&explicit_term.entries), ["TERM=xterm-kitty"]);
        assert!(explicit_term.override_names.contains("TERM"));

        let explicit_extra =
            build_pty_process_env_in(&config, &["TERM=screen-256color".into()], "", Vec::new())
                .unwrap();
        assert_eq!(
            term_entries(&explicit_extra.entries),
            ["TERM=screen-256color"]
        );
        assert!(explicit_extra.override_names.contains("TERM"));

        let extra_beats_term = build_pty_process_env_in(
            &config,
            &["TERM=screen-256color".into()],
            "xterm-kitty",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            term_entries(&extra_beats_term.entries),
            ["TERM=screen-256color"]
        );

        // Non-PTY behavior is unchanged: empty term does not inject DEFAULT_PTY_TERM.
        let non_pty_config = test_config(PathBuf::from("/nonexistent-home-for-non-pty-test"));
        let non_pty_unset = build_process_env_in(&non_pty_config, &[], "", Vec::new()).unwrap();
        assert!(term_entries(&non_pty_unset.entries).is_empty());
        assert!(!non_pty_unset.override_names.contains("TERM"));

        let non_pty_empty_extra =
            build_process_env_in(&non_pty_config, &["TERM=".into()], "", Vec::new()).unwrap();
        assert_eq!(term_entries(&non_pty_empty_extra.entries), ["TERM="]);

        let non_pty_inherited =
            build_process_env_in(&non_pty_config, &[], "", [("TERM".into(), "linux".into())])
                .unwrap();
        assert_eq!(term_entries(&non_pty_inherited.entries), ["TERM=linux"]);
    }

    #[test]
    fn cache_env_is_projected_and_overridable_per_command() {
        let mut config = test_config(PathBuf::from("/nonexistent-home-for-cache-env-test"));
        config.cache_env = vec![
            ("CODEWIRE_CACHE_URL".into(), "http://127.0.0.1:41234".into()),
            (
                "SCCACHE_WEBDAV_ENDPOINT".into(),
                "http://127.0.0.1:41234/v1/webdav".into(),
            ),
            ("SCCACHE_WEBDAV_DISABLE_CREATE_DIR".into(), "true".into()),
            ("RUSTC_WRAPPER".into(), "sccache".into()),
            ("CARGO_INCREMENTAL".into(), "0".into()),
        ];

        // Projected into /codewire/run/env.sh & systemd --user surface.
        let projected = projected_sandbox_env_in(&config, Vec::new()).unwrap();
        assert_eq!(
            projected.get("CODEWIRE_CACHE_URL").map(String::as_str),
            Some("http://127.0.0.1:41234")
        );
        assert_eq!(
            projected.get("SCCACHE_WEBDAV_ENDPOINT").map(String::as_str),
            Some("http://127.0.0.1:41234/v1/webdav")
        );
        assert_eq!(
            projected.get("RUSTC_WRAPPER").map(String::as_str),
            Some("sccache")
        );

        // Injected into managed process sessions.
        let env = build_process_env_in(&config, &[], "", Vec::new()).unwrap();
        let map = env_map(&env.entries);
        assert_eq!(
            map.get("SCCACHE_WEBDAV_ENDPOINT").map(String::as_str),
            Some("http://127.0.0.1:41234/v1/webdav")
        );
        assert_eq!(map.get("CARGO_INCREMENTAL").map(String::as_str), Some("0"));

        // Explicit per-command override still wins.
        let overridden =
            build_process_env_in(&config, &["RUSTC_WRAPPER=".into()], "", Vec::new()).unwrap();
        let overridden_map = env_map(&overridden.entries);
        assert_eq!(
            overridden_map.get("RUSTC_WRAPPER").map(String::as_str),
            Some("")
        );
    }
}
