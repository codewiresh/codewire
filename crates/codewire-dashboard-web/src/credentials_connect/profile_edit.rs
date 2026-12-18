//! A profile edit: one fenced replacement of its entry set, and where it
//! applied. An edit that moves a slot to a different directly delivered
//! credential (a Claude or Codex ChatGPT sign-in) commits only with its
//! owner's confirmation of exactly the environments it reaches; without one
//! the service refuses it with that list (`docs/dev/SECRETS-AND-CREDENTIALS.md`,
//! "Profile edits reach running environments").

use std::collections::BTreeSet;

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    AccessProfileEntry, DirectDeliveryConfirmation, UpdateAccessProfileRequest,
};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;

use super::{canonical_entries, invalid_metadata, profile_client, validate_profile_ack};
use crate::environment_source_forms::exact_id;
use crate::error::codewire_error_info;
use crate::state::AppState;

const CONFIRMATION_REQUIRED: &str = "DIRECT_DELIVERY_CONFIRMATION_REQUIRED";
const ORG_EDIT_CONFIRMATION_REQUIRED: &str = "ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED";
/// As many as the page reads of any list (ten pages of 100).
const MAX_REACHED: usize = 1000;
const MAX_NAME_BYTES: usize = 256;

/// Why the profile service asked for explicit confirmation before committing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfirmationKind {
    DirectDelivery,
    OrganizationEdit,
}

/// One environment an edit reaches, as the refusal names it: its id, its
/// name, whether anyone but its creator can open it, and (for organization
/// profile edits) its owner and running state.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct ReachedEnvironment {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) shared: bool,
    #[serde(default)]
    pub(crate) owner_id: String,
    #[serde(default)]
    pub(crate) owner_email: String,
    #[serde(default)]
    pub(crate) running: bool,
}

impl ReachedEnvironment {
    /// Its name, or its id when it has none.
    pub(crate) fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

/// How many environments selecting the profile a committed edit reached:
/// running ones that follow it, running ones at their next restart, and
/// stopped ones when they start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EditReach {
    pub(crate) applied: u32,
    pub(crate) at_next_restart: u32,
    pub(crate) stopped: u32,
}

#[derive(Debug)]
pub(crate) enum ProfileEditError {
    /// The edit commits only when exactly these environments are confirmed.
    /// Nothing was written.
    ConfirmationRequired {
        kind: ConfirmationKind,
        environments: Vec<ReachedEnvironment>,
    },
    Connect(ConnectError),
}

impl From<ConnectError> for ProfileEditError {
    fn from(error: ConnectError) -> Self {
        Self::Connect(error)
    }
}

/// `confirmed` is the environments the owner confirmed, as a refusal listed
/// them, or `None` for an edit not yet refused.
pub(crate) async fn update_profile(
    state: &AppState,
    cookie: HeaderValue,
    profile_id: String,
    expected_revision: u64,
    entries: Vec<AccessProfileEntry>,
    confirmed: Option<Vec<String>>,
) -> Result<EditReach, ProfileEditError> {
    let expected_entries = canonical_entries(&entries)?;
    if expected_revision == 0 || expected_revision >= i64::MAX as u64 {
        return Err(invalid_metadata().into());
    }
    let next_revision = expected_revision
        .checked_add(1)
        .ok_or_else(invalid_metadata)?;
    let response = profile_client(state, cookie)
        .update_access_profile(UpdateAccessProfileRequest {
            access_profile_id: profile_id.clone(),
            expected_revision,
            entries,
            direct_delivery_confirmation: confirmed
                .map(|environment_ids| DirectDeliveryConfirmation {
                    environment_ids,
                    ..Default::default()
                })
                .into(),
            ..Default::default()
        })
        .await
        .map_err(refusal)?
        .into_owned();
    let profile = response
        .access_profile
        .into_option()
        .ok_or_else(invalid_metadata)?;
    validate_profile_ack(
        &profile,
        Some(&profile_id),
        None,
        next_revision,
        &expected_entries,
    )?;
    Ok(response
        .reach
        .into_option()
        .map_or_else(EditReach::default, |reach| EditReach {
            applied: reach.applied,
            at_next_restart: reach.at_next_restart,
            stopped: reach.stopped,
        }))
}

/// The environments to confirm when the service asks for a confirmation, an
/// invalid answer when its list is malformed, and the error itself otherwise.
fn refusal(error: ConnectError) -> ProfileEditError {
    if error.code != ErrorCode::FailedPrecondition {
        return error.into();
    }
    let (kind, listed) = match codewire_error_info(&error) {
        Ok(Some(info)) if info.reason == CONFIRMATION_REQUIRED => (
            ConfirmationKind::DirectDelivery,
            info.metadata.get("environments").cloned(),
        ),
        Ok(Some(info)) if info.reason == ORG_EDIT_CONFIRMATION_REQUIRED => (
            ConfirmationKind::OrganizationEdit,
            info.metadata.get("environments").cloned(),
        ),
        _ => return error.into(),
    };
    match listed.as_deref().and_then(reached_environments) {
        Some(environments) => ProfileEditError::ConfirmationRequired { kind, environments },
        None => invalid_metadata().into(),
    }
}

/// The refusal's list, or `None` unless every id is exact, every name/owner is
/// a short line of text, and no environment is listed twice.
fn reached_environments(listed: &str) -> Option<Vec<ReachedEnvironment>> {
    let reached: Vec<ReachedEnvironment> = serde_json::from_str(listed).ok()?;
    let valid = {
        let mut ids = BTreeSet::new();
        reached.len() <= MAX_REACHED
            && reached.iter().all(|environment| {
                exact_id(&environment.id).is_ok()
                    && environment.name.len() <= MAX_NAME_BYTES
                    && !environment.name.chars().any(char::is_control)
                    && environment.owner_id.len() <= MAX_NAME_BYTES
                    && !environment.owner_id.chars().any(char::is_control)
                    && environment.owner_email.len() <= MAX_NAME_BYTES
                    && !environment.owner_email.chars().any(char::is_control)
                    && ids.insert(environment.id.as_str())
            })
    };
    valid.then_some(reached)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";

    fn refused_with_reason(reason: &str, environments: &str) -> ConnectError {
        use base64::Engine as _;
        use buffa::Message as _;
        let mut info = codewire_proto::google::rpc::ErrorInfo {
            domain: "codewire.sh".into(),
            reason: reason.into(),
            ..Default::default()
        };
        info.metadata
            .insert("environments".into(), environments.into());
        let mut error = ConnectError::new(ErrorCode::FailedPrecondition, "synthetic refusal");
        error.details.push(connectrpc::ErrorDetail {
            type_url: "google.rpc.ErrorInfo".into(),
            value: Some(
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(info.encode_to_vec()),
            ),
            debug: None,
        });
        error
    }

    fn refused(environments: &str) -> ConnectError {
        refused_with_reason(CONFIRMATION_REQUIRED, environments)
    }

    #[test]
    fn the_refusal_names_each_environment_and_whether_others_can_open_it() {
        let listed = format!(
            r#"[{{"id":"{A}","name":"work","shared":true}},{{"id":"{B}","name":"","shared":false}}]"#
        );
        let ProfileEditError::ConfirmationRequired {
            kind: ConfirmationKind::DirectDelivery,
            environments: reached,
        } = refusal(refused(&listed))
        else {
            panic!("not a confirmation");
        };
        assert_eq!(
            reached,
            [
                ReachedEnvironment {
                    id: A.into(),
                    name: "work".into(),
                    shared: true,
                    owner_id: String::new(),
                    owner_email: String::new(),
                    running: false,
                },
                ReachedEnvironment {
                    id: B.into(),
                    name: String::new(),
                    shared: false,
                    owner_id: String::new(),
                    owner_email: String::new(),
                    running: false,
                },
            ]
        );
        assert_eq!(reached[1].label(), B);
        let ProfileEditError::ConfirmationRequired {
            kind: ConfirmationKind::DirectDelivery,
            environments: none,
        } = refusal(refused("[]"))
        else {
            panic!("not a confirmation");
        };
        assert!(none.is_empty());

        let org_listed = format!(
            r#"[{{"id":"{A}","name":"alice-box","shared":false,"owner_id":"u1","owner_email":"alice@example.test","running":true}}]"#
        );
        let ProfileEditError::ConfirmationRequired {
            kind: ConfirmationKind::OrganizationEdit,
            environments: org_reached,
        } = refusal(refused_with_reason(
            ORG_EDIT_CONFIRMATION_REQUIRED,
            &org_listed,
        ))
        else {
            panic!("not an organization edit confirmation");
        };
        assert_eq!(org_reached.len(), 1);
        assert_eq!(org_reached[0].owner_email, "alice@example.test");
        assert!(org_reached[0].running);
    }

    #[test]
    fn a_malformed_list_is_an_invalid_answer_and_other_errors_pass_through() {
        for listed in [
            "not json".to_owned(),
            r#"[{"id":"env-a","name":"work","shared":true}]"#.to_owned(),
            format!(r#"[{{"id":"{A}","name":"line\nbreak","shared":true}}]"#),
            format!(
                r#"[{{"id":"{A}","name":"a","shared":true}},{{"id":"{A}","name":"b","shared":false}}]"#
            ),
        ] {
            let ProfileEditError::Connect(error) = refusal(refused(&listed)) else {
                panic!("{listed} was confirmed");
            };
            assert_eq!(error.code, ErrorCode::Unavailable, "{listed}");
        }
        let mut other = refused("[]");
        other.code = ErrorCode::Aborted;
        assert!(matches!(
            refusal(other),
            ProfileEditError::Connect(error) if error.code == ErrorCode::Aborted
        ));
        let plain = ConnectError::new(ErrorCode::FailedPrecondition, "synthetic");
        assert!(matches!(
            refusal(plain),
            ProfileEditError::Connect(error) if error.code == ErrorCode::FailedPrecondition
        ));
    }
}
