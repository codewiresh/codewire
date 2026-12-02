//! The platform's refusal of a cloud create or start while an organization is
//! waiting for capacity activation (`ORG_NOT_ACTIVATED`,
//! docs/journeys/onboarding.md): who, why, what happens next, and that local
//! sandboxes stay free.

use std::fmt;

use crate::commands::progress::terminal_text;
use crate::credit_refusal::RefusedOrganization;

/// `google.rpc.ErrorInfo.reason` of the refusal on the wire.
pub(crate) const REASON: &str = "ORG_NOT_ACTIVATED";
/// The stable code `--output json` reports.
pub(crate) const CODE: &str = "waiting_for_activation";
/// What still runs while waiting for cloud activation.
const LOCAL_CREATE: &str = "cw create --local";

/// A cloud create or start refused because the organization is waiting for
/// cloud activation while capacity scales up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WaitingForActivation {
    organization: Option<RefusedOrganization>,
}

impl WaitingForActivation {
    pub(crate) fn new(organization: Option<RefusedOrganization>) -> Self {
        Self { organization }
    }

    /// A refusal from a call that does not know its organization.
    pub(crate) fn unnamed() -> Self {
        Self { organization: None }
    }

    fn headline(&self) -> String {
        let name = self
            .organization
            .as_ref()
            .map(|organization| terminal_text(&organization.name))
            .filter(|name| !name.is_empty())
            .or_else(|| {
                self.organization
                    .as_ref()
                    .map(|organization| terminal_text(&organization.slug))
                    .filter(|slug| !slug.is_empty())
            })
            .unwrap_or_else(|| "This organization".to_owned());
        format!("{name} is waiting for cloud activation while we scale up capacity.")
    }

    /// The `--output json` form: stable code, headline, organization, and local
    /// alternative.
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "error": {
                "code": CODE,
                "message": self.headline(),
                "organization": self.organization,
                "local_create": LOCAL_CREATE,
            }
        })
    }
}

impl fmt::Display for WaitingForActivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.headline())?;
        writeln!(f, "We'll email you the moment your account is activated.")?;
        write!(f, "Local sandboxes stay free: {LOCAL_CREATE}")
    }
}

impl std::error::Error for WaitingForActivation {}

/// Ends a command that failed on an activation refusal with the refusal alone,
/// and with `--output json` also prints its structured form on stdout.
pub(crate) fn report(result: anyhow::Result<()>, json: bool) -> anyhow::Result<()> {
    let Err(error) = result else {
        return Ok(());
    };
    let Some(refusal) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<WaitingForActivation>())
        .cloned()
    else {
        return Err(error);
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&refusal.json())?);
    }
    Err(refusal.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acme() -> RefusedOrganization {
        RefusedOrganization {
            id: "org-1".into(),
            name: "Acme".into(),
            slug: "acme".into(),
        }
    }

    #[test]
    fn names_the_organization_and_offers_local_sandboxes() {
        let refusal = WaitingForActivation::new(Some(acme()));
        assert_eq!(
            refusal.to_string(),
            "Acme is waiting for cloud activation while we scale up capacity.\n\
             We'll email you the moment your account is activated.\n\
             Local sandboxes stay free: cw create --local"
        );
        assert_eq!(
            refusal.json(),
            serde_json::json!({
                "error": {
                    "code": "waiting_for_activation",
                    "message": "Acme is waiting for cloud activation while we scale up capacity.",
                    "organization": {
                        "id": "org-1",
                        "name": "Acme",
                        "slug": "acme",
                    },
                    "local_create": "cw create --local",
                }
            })
        );
    }

    #[test]
    fn falls_back_cleanly_when_organization_is_unknown() {
        let refusal = WaitingForActivation::unnamed();
        assert_eq!(
            refusal.to_string(),
            "This organization is waiting for cloud activation while we scale up capacity.\n\
             We'll email you the moment your account is activated.\n\
             Local sandboxes stay free: cw create --local"
        );
    }
}
