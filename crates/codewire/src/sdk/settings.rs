//! Where the Rust SDK finds its settings: code, then the process environment,
//! then the default server (`https://codewire.sh`).
//!
//! The resolution order and variables are specified in
//! `docs/dev/AUTH-POLICY.md`, "Signing in from the environment". Like the Go
//! SDK, the Rust SDK reads no `.env` file.

use std::collections::HashSet;
use std::fmt;
use std::sync::{Mutex, OnceLock, PoisonError};

use connectrpc::ErrorCode;

use crate::{
    CODEWIRE_API_URL_ENV, CODEWIRE_SERVER_URL_ENV, CODEWIRE_URL_ENV, ClientConfig, ClientError,
    DEFAULT_CODEWIRE_URL,
};

/// The API key variable the SDKs read (`cw_` key).
pub const CODEWIRE_API_KEY_ENV: &str = "CODEWIRE_API_KEY";
/// The user token variable the SDKs read (issued by `cw auth token`).
pub const CODEWIRE_JWT_TOKEN_ENV: &str = "CODEWIRE_JWT_TOKEN";
/// The canonical organization variable the SDKs read.
pub const CODEWIRE_ORGANIZATION_ID_ENV: &str = "CODEWIRE_ORGANIZATION_ID";
/// The older organization variable alias, still accepted after
/// `CODEWIRE_ORGANIZATION_ID`.
pub const CODEWIRE_ORG_ID_ENV: &str = "CODEWIRE_ORG_ID";

const ORGANIZATION_VARIABLES: [&str; 2] = [CODEWIRE_ORGANIZATION_ID_ENV, CODEWIRE_ORG_ID_ENV];
const SERVER_VARIABLES: [&str; 3] = [
    CODEWIRE_API_URL_ENV,
    CODEWIRE_SERVER_URL_ENV,
    CODEWIRE_URL_ENV,
];

/// Which kind of bearer credential authenticated a [`crate::Codewire`] client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    ApiKey,
    UserToken,
}

/// Code-level overrides for [`crate::Codewire::from_options`].
///
/// Empty strings count as unset. Credentials are never printed by [`fmt::Debug`].
#[derive(Clone, Default)]
pub struct CodewireOptions {
    api_key: Option<String>,
    jwt_token: Option<String>,
    organization_id: Option<String>,
    api_url: Option<String>,
    client_config: Option<ClientConfig>,
}

impl CodewireOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    pub fn jwt_token(mut self, jwt_token: impl Into<String>) -> Self {
        self.jwt_token = Some(jwt_token.into());
        self
    }

    pub fn organization_id(mut self, organization_id: impl Into<String>) -> Self {
        self.organization_id = Some(organization_id.into());
        self
    }

    pub fn api_url(mut self, api_url: impl Into<String>) -> Self {
        self.api_url = Some(api_url.into());
        self
    }

    /// Supply a pre-built [`ClientConfig`] (for example, with custom timeouts
    /// or a pinned deployment CA). Overrides `api_url` and server env vars.
    pub fn client_config(mut self, client_config: ClientConfig) -> Self {
        self.client_config = Some(client_config);
        self
    }
}

impl fmt::Debug for CodewireOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodewireOptions")
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("jwt_token", &self.jwt_token.as_ref().map(|_| "[REDACTED]"))
            .field("organization_id", &self.organization_id)
            .field("api_url", &self.api_url)
            .field("has_client_config", &self.client_config.is_some())
            .finish()
    }
}

pub(crate) struct ResolvedSettings {
    pub(crate) bearer: String,
    pub(crate) credential: CredentialKind,
    pub(crate) organization_id: String,
    pub(crate) config: ClientConfig,
    /// Warnings to report once per process; never contain a key or token.
    pub(crate) warnings: Vec<String>,
}

impl fmt::Debug for ResolvedSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolvedSettings")
            .field("bearer", &"[REDACTED]")
            .field("credential", &self.credential)
            .field("organization_id", &self.organization_id)
            .field("api_url", &self.config.server_url().as_str())
            .field("warnings", &self.warnings)
            .finish()
    }
}

struct Source {
    name: &'static str,
    api_key: Option<String>,
    jwt_token: Option<String>,
    organization_id: Option<String>,
    organization_variable: Option<&'static str>,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

fn first_non_empty(values: impl IntoIterator<Item = Option<String>>) -> Option<String> {
    values.into_iter().find_map(non_empty)
}

/// Resolves code options and environment variables according to
/// `docs/dev/AUTH-POLICY.md`, "Signing in from the environment".
pub(crate) fn resolve_settings(
    options: &CodewireOptions,
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<ResolvedSettings, ClientError> {
    let env_org_var = ORGANIZATION_VARIABLES
        .into_iter()
        .find(|variable| non_empty(getenv(variable)).is_some());
    let env_org = env_org_var.and_then(|variable| non_empty(getenv(variable)));

    let ordered = [
        Source {
            name: "code",
            api_key: non_empty(options.api_key.clone()),
            jwt_token: non_empty(options.jwt_token.clone()),
            organization_id: non_empty(options.organization_id.clone()),
            organization_variable: None,
        },
        Source {
            name: "the environment",
            api_key: non_empty(getenv(CODEWIRE_API_KEY_ENV)),
            jwt_token: non_empty(getenv(CODEWIRE_JWT_TOKEN_ENV)),
            organization_id: env_org,
            organization_variable: env_org_var,
        },
    ];

    let config = match &options.client_config {
        Some(config) => config.clone(),
        None => {
            let api_url = first_non_empty(
                std::iter::once(options.api_url.clone())
                    .chain(SERVER_VARIABLES.into_iter().map(&getenv)),
            )
            .unwrap_or_else(|| DEFAULT_CODEWIRE_URL.to_owned());
            ClientConfig::new(api_url)?
        }
    };

    let Some(chosen) = ordered
        .iter()
        .position(|source| source.api_key.is_some() || source.jwt_token.is_some())
    else {
        return Err(ClientError::new(
            ErrorCode::Unauthenticated,
            format!(
                "no credentials: set {CODEWIRE_API_KEY_ENV} or {CODEWIRE_JWT_TOKEN_ENV}, \
                 or pass api_key or jwt_token in CodewireOptions"
            ),
        ));
    };

    let credential_source = &ordered[chosen];
    let (chosen_variable, chosen_value) = match &credential_source.api_key {
        Some(api_key) => (CODEWIRE_API_KEY_ENV, api_key.as_str()),
        None => (
            CODEWIRE_JWT_TOKEN_ENV,
            credential_source.jwt_token.as_deref().unwrap_or_default(),
        ),
    };
    let mut warnings = Vec::new();
    for lower in &ordered[chosen + 1..] {
        for (variable, value) in [
            (CODEWIRE_API_KEY_ENV, lower.api_key.as_deref()),
            (CODEWIRE_JWT_TOKEN_ENV, lower.jwt_token.as_deref()),
        ] {
            if let Some(value) = value
                && !(variable == chosen_variable && value == chosen_value)
            {
                warnings.push(format!(
                    "codewire: ignored {variable} in {}: the credential comes from {}",
                    lower.name, credential_source.name
                ));
            }
        }
    }

    let mut organization_id = ordered[..=chosen]
        .iter()
        .find_map(|source| source.organization_id.clone())
        .unwrap_or_default();
    if organization_id.is_empty()
        && let Some(below) = ordered[chosen + 1..]
            .iter()
            .find(|source| source.organization_id.is_some())
    {
        organization_id = below.organization_id.clone().unwrap_or_default();
        if let Some(variable) = below.organization_variable {
            warnings.push(format!(
                "codewire: used {variable} in {}: the credential in {} sets no organization",
                below.name, credential_source.name
            ));
        }
    }

    if let Some(api_key) = &credential_source.api_key {
        return Ok(ResolvedSettings {
            bearer: api_key.clone(),
            credential: CredentialKind::ApiKey,
            organization_id,
            config,
            warnings,
        });
    }

    if organization_id.is_empty() {
        return Err(ClientError::new(
            ErrorCode::InvalidArgument,
            format!(
                "a user token needs an organization: set {CODEWIRE_ORGANIZATION_ID_ENV} \
                 or pass organization_id in CodewireOptions"
            ),
        ));
    }

    let jwt_token = credential_source
        .jwt_token
        .clone()
        .expect("chosen source sets either api_key or jwt_token");
    Ok(ResolvedSettings {
        bearer: jwt_token,
        credential: CredentialKind::UserToken,
        organization_id,
        config,
        warnings,
    })
}

/// Reports each settings warning once per process to stderr.
pub(crate) fn report_once(warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    static REPORTED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let mut seen = REPORTED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    for warning in warnings {
        if seen.insert(warning.clone()) {
            eprintln!("{warning}");
        }
    }
}
