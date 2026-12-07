//! Host-bound generic bearer (`header`) and HTTP Basic (`basic`) local
//! credentials (#5043; `docs/dev/SECRETS-AND-CREDENTIALS.md`, "Host-bound
//! credentials: generic bearer and basic (#5043)").
//!
//! Non-secret binding metadata (`hosts`, `presentation`, `headers`/`scheme`/
//! `prefix`/`env_var` or `username`) is stored as JSON in
//! `credentials.bound_binding`, fixed at creation. Token bytes stay in the
//! protected store and are validated against the binding at enrollment and
//! rotation.

use codewire_access::{
    AccessError, BoundCredentialBinding, BoundCredentialBindingError, CredentialAuthKind,
    ProviderId, ReservedHosts, StoredBoundCredentialBinding, StoredPresentation,
};
use codewire_protected_store::{ProtectedStore, ProtectedValue};
use rusqlite::Connection;
use tonic::Status;

use crate::control::v1;
use crate::{
    CredentialRecord, LocalCredentialAuthority, LocalCredentialError, NewCredential,
    database_error, unix_seconds,
};

mod runtime;
pub(crate) use runtime::LocalEpochBoundCredentials;
pub use runtime::{BoundCredentialLeaseAdmission, BoundCredentialLeaseRefusal};

/// Input for enrolling a new local host-bound credential (`header` or `basic`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewBoundCredential {
    pub display_name: String,
    pub binding: StoredBoundCredentialBinding,
    pub expires_at_unix: Option<u64>,
}

/// The `bound_binding` column added in schema 10 (`credentials` table).
/// Matches the PostgreSQL constraint in `0095_bound_credentials.sql`: every
/// `bound` credential carries its JSON binding and only `bound` `access_token`
/// credentials carry one.
pub(crate) const BOUND_BINDING_COLUMN_DEF: &str = "
    bound_binding TEXT NULL
      CHECK(
        (provider = 'bound') = (bound_binding IS NOT NULL)
        AND (
          bound_binding IS NULL
          OR (authentication_kind = 'access_token' AND length(bound_binding) <= 4096)
        )
      )";

/// Version 9 to 10: add `credentials.bound_binding` as one atomic step.
pub(crate) fn upgrade_bound_credentials_schema(
    connection: &Connection,
) -> Result<(), LocalCredentialError> {
    let transaction = crate::immediate(connection)?;
    transaction
        .execute_batch(&format!(
            "ALTER TABLE credentials ADD COLUMN {BOUND_BINDING_COLUMN_DEF};"
        ))
        .map_err(database_error)?;
    transaction
        .pragma_update(None, "user_version", crate::DATABASE_SCHEMA_VERSION)
        .map_err(database_error)?;
    transaction.commit().map_err(database_error)
}

/// Whether `credentials` has schema 10's `bound_binding` column.
pub(crate) fn has_bound_binding_column(
    connection: &Connection,
) -> Result<bool, LocalCredentialError> {
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('credentials') WHERE name = 'bound_binding'",
            [],
            |row| row.get(0),
        )
        .map_err(database_error)?;
    Ok(count == 1)
}

pub(crate) fn serialize_bound_binding(
    binding: Option<&StoredBoundCredentialBinding>,
) -> Result<Option<String>, LocalCredentialError> {
    binding
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| LocalCredentialError::CorruptMetadata)
}

pub(crate) fn parse_stored_bound_binding(
    raw: Option<String>,
) -> Result<Option<StoredBoundCredentialBinding>, LocalCredentialError> {
    raw.map(|json| serde_json::from_str(&json))
        .transpose()
        .map_err(|_| LocalCredentialError::CorruptMetadata)
}

pub(crate) fn validate_bound_expiry(
    expires_at_unix: Option<u64>,
) -> Result<(), LocalCredentialError> {
    if let Some(expiry) = expires_at_unix
        && (i64::try_from(expiry).is_err() || expiry <= unix_seconds()?)
    {
        return Err(AccessError::InvalidField {
            field: "credential expiry",
        }
        .into());
    }
    Ok(())
}

/// Normalize and validate wire RPC fields into a canonical
/// [`StoredBoundCredentialBinding`] and parsed [`BoundCredentialBinding`].
/// A local store has no deployment, so only built-in provider and non-public
/// hosts are reserved (`ReservedHosts::default()`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_wire_bound_binding(
    hosts: Vec<String>,
    presentation: String,
    headers: Vec<String>,
    scheme: Option<String>,
    username: Option<String>,
    env_var: Option<String>,
    prefix: Option<String>,
) -> Result<(StoredBoundCredentialBinding, BoundCredentialBinding), LocalCredentialError> {
    let cleaned_hosts: Vec<String> = hosts
        .into_iter()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();
    let trimmed_env_var = env_var
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let trimmed_prefix = prefix
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let cleaned_headers: Vec<String> = headers
        .into_iter()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();
    let trimmed_scheme = scheme
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let trimmed_username = username
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let stored_presentation = match presentation.trim().to_ascii_lowercase().as_str() {
        "" | "header" => {
            if trimmed_username.is_some() {
                return Err(BoundCredentialBindingError::UnsupportedPresentation.into());
            }
            let stored_scheme = match trimmed_scheme.as_deref() {
                None => Some("Bearer".to_owned()),
                Some(s) if s.eq_ignore_ascii_case("none") => None,
                Some(s) => Some(s.to_owned()),
            };
            StoredPresentation::Header {
                headers: if cleaned_headers.is_empty() {
                    vec!["Authorization".to_owned()]
                } else {
                    cleaned_headers
                },
                scheme: stored_scheme,
            }
        }
        "basic" => {
            if !cleaned_headers.is_empty() || trimmed_scheme.is_some() {
                return Err(BoundCredentialBindingError::UnsupportedPresentation.into());
            }
            StoredPresentation::Basic {
                username: trimmed_username.unwrap_or_else(|| "x-access-token".to_owned()),
            }
        }
        _ => return Err(BoundCredentialBindingError::UnsupportedPresentation.into()),
    };

    let candidate = StoredBoundCredentialBinding {
        hosts: cleaned_hosts,
        presentation: stored_presentation,
        env_var: trimmed_env_var,
        prefix: trimmed_prefix,
    };
    let parsed = candidate.parse(&ReservedHosts::default())?;
    let canonical = StoredBoundCredentialBinding::from(&parsed);
    Ok((canonical, parsed))
}

pub(crate) fn bound_binding_to_proto(
    binding: StoredBoundCredentialBinding,
) -> v1::BoundCredentialBinding {
    match binding.presentation {
        StoredPresentation::Header { headers, scheme } => v1::BoundCredentialBinding {
            hosts: binding.hosts,
            presentation: "header".to_owned(),
            headers,
            scheme,
            prefix: binding.prefix,
            username: None,
            env_var: binding.env_var,
        },
        StoredPresentation::Basic { username } => v1::BoundCredentialBinding {
            hosts: binding.hosts,
            presentation: "basic".to_owned(),
            headers: Vec::new(),
            scheme: None,
            prefix: binding.prefix,
            username: Some(username),
            env_var: None,
        },
        StoredPresentation::BasicUser => v1::BoundCredentialBinding {
            hosts: binding.hosts,
            presentation: "basic-user".to_owned(),
            headers: Vec::new(),
            scheme: None,
            prefix: binding.prefix,
            username: None,
            env_var: None,
        },
    }
}

pub(crate) fn bound_binding_from_proto(
    value: v1::BoundCredentialBinding,
) -> Result<StoredBoundCredentialBinding, Status> {
    let invalid = || Status::data_loss("local credential authority returned invalid metadata");
    let presentation = match value.presentation.as_str() {
        "header" => StoredPresentation::Header {
            headers: value.headers,
            scheme: value.scheme,
        },
        "basic" => StoredPresentation::Basic {
            username: value.username.ok_or_else(invalid)?,
        },
        _ => return Err(invalid()),
    };
    let stored = StoredBoundCredentialBinding {
        hosts: value.hosts,
        presentation,
        env_var: value.env_var,
        prefix: value.prefix,
    };
    stored
        .parse(&ReservedHosts::default())
        .map_err(|_| invalid())?;
    Ok(stored)
}

impl<S: ProtectedStore> LocalCredentialAuthority<S> {
    /// Enroll a new local host-bound credential (`header` or `basic`). Binding
    /// metadata is validated, canonicalized, and fixed at creation; token bytes
    /// are validated against the binding before touching the protected store.
    pub fn add_bound_credential(
        &self,
        input: NewBoundCredential,
        material: ProtectedValue,
    ) -> Result<CredentialRecord, LocalCredentialError> {
        validate_bound_expiry(input.expires_at_unix)?;
        let parsed = input.binding.parse(&ReservedHosts::default())?;
        parsed.validate_value(material.expose_secret())?;
        let canonical = StoredBoundCredentialBinding::from(&parsed);
        let new_credential = NewCredential {
            provider: ProviderId::parse("bound")?,
            authentication_kind: CredentialAuthKind::AccessToken,
            display_name: input.display_name,
            account_hint: None,
            expires_at_unix: input.expires_at_unix,
        };
        self.add_credential_inner(new_credential, material, None, Some(canonical), || Ok(()))
    }
}
