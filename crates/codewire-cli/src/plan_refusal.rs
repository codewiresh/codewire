//! The platform's refusal of a cloud create, start, or resize when the
//! organization has no active billing plan (`PLAN_REQUIRED`, #7762): who, why,
//! where to choose a plan, and that local sandboxes stay free.

use std::fmt;

use crate::commands::progress::terminal_text;
use crate::credit_refusal::RefusedOrganization;

/// `google.rpc.ErrorInfo.reason` of the refusal on the wire.
pub(crate) const REASON: &str = "PLAN_REQUIRED";
/// The stable code `--output json` reports.
pub(crate) const CODE: &str = "plan_required";
/// What still runs without a cloud plan.
const LOCAL_CREATE: &str = "cw create --local";

/// Whether the organization has never selected a plan or its plan is inactive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PlanState {
    #[default]
    None,
    Inactive,
}

impl PlanState {
    pub(crate) fn from_metadata(value: Option<&str>) -> Self {
        match value {
            Some("inactive") => Self::Inactive,
            _ => Self::None,
        }
    }
}

/// A cloud create, start, or resize refused because the organization has no
/// active billing plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlanRequired {
    organization: Option<RefusedOrganization>,
    is_member: bool,
    plan_state: PlanState,
    plan_url: Option<String>,
    billing_url: Option<String>,
    trace_id: Option<String>,
}

impl PlanRequired {
    pub(crate) fn new(
        organization: Option<RefusedOrganization>,
        is_member: bool,
        plan_state: PlanState,
        server_url: &url::Url,
        trace_id: Option<String>,
    ) -> Self {
        let plan_url = organization
            .as_ref()
            .and_then(|org| org_path_url(server_url, &org.slug, "new"));
        let billing_url = organization
            .as_ref()
            .and_then(|org| org_path_url(server_url, &org.slug, "billing"));
        Self {
            organization,
            is_member,
            plan_state,
            plan_url,
            billing_url,
            trace_id,
        }
    }

    /// A refusal from a call that does not know its organization.
    pub(crate) fn unnamed(plan_state: PlanState, trace_id: Option<String>) -> Self {
        Self {
            organization: None,
            is_member: false,
            plan_state,
            plan_url: None,
            billing_url: None,
            trace_id,
        }
    }

    pub(crate) fn trace_id(&self) -> Option<&str> {
        self.trace_id.as_deref()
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
        match self.plan_state {
            PlanState::None => {
                format!("{name} hasn't selected a billing plan, so it can't run cloud sandboxes.")
            }
            PlanState::Inactive => {
                format!("{name}'s billing plan is inactive, so it can't run cloud sandboxes.")
            }
        }
    }

    /// The `--output json` form: stable code, headline, organization, plan and
    /// billing links, and the local alternative.
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "error": {
                "code": CODE,
                "message": self.headline(),
                "organization": self.organization,
                "plan_url": self.plan_url,
                "billing_url": self.billing_url,
                "local_create": LOCAL_CREATE,
            }
        })
    }
}

impl fmt::Display for PlanRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.headline())?;
        if self.is_member {
            match &self.billing_url {
                Some(url) => writeln!(
                    f,
                    "Ask an organization owner or admin to choose a plan: {url}"
                )?,
                None => writeln!(
                    f,
                    "Ask an organization owner or admin to choose a plan on Billing."
                )?,
            }
        } else {
            match &self.plan_url {
                Some(url) => writeln!(f, "Choose a plan to get started: {url}")?,
                None => writeln!(f, "Choose a plan to get started.")?,
            }
        }
        write!(f, "Local sandboxes stay free: {LOCAL_CREATE}")
    }
}

impl std::error::Error for PlanRequired {}

fn org_path_url(server_url: &url::Url, slug: &str, leaf: &str) -> Option<String> {
    let slug = slug.trim();
    if slug.is_empty() || slug.contains('/') {
        return None;
    }
    let mut url = server_url.clone();
    url.set_path(&format!("/{slug}/{leaf}/"));
    url.set_query(None);
    url.set_fragment(None);
    Some(url.into())
}

/// Ends a command that failed on a plan refusal with the refusal alone,
/// without the operation context around it, and with `--output json` also
/// prints its structured form on stdout. Every other result passes through.
pub(crate) fn report(result: anyhow::Result<()>, json: bool) -> anyhow::Result<()> {
    let Err(error) = result else {
        return Ok(());
    };
    let Some(refusal) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<PlanRequired>())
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
    use crate::output::{Charset, Style};

    fn acme() -> RefusedOrganization {
        RefusedOrganization {
            id: "org-1".into(),
            name: "Acme".into(),
            slug: "acme".into(),
        }
    }

    #[test]
    fn admin_or_owner_refusal_links_create_plan_picker_and_json_contract() {
        let refusal = PlanRequired::new(
            Some(acme()),
            false,
            PlanState::None,
            &url::Url::parse("https://codewire.test/api/?x=1").unwrap(),
            Some("0123456789abcdef0123456789abcdef".into()),
        );
        assert_eq!(
            refusal.to_string(),
            "Acme hasn't selected a billing plan, so it can't run cloud sandboxes.\n\
             Choose a plan to get started: https://codewire.test/acme/new/\n\
             Local sandboxes stay free: cw create --local"
        );
        assert_eq!(
            refusal.json(),
            serde_json::json!({
                "error": {
                    "code": "plan_required",
                    "message": "Acme hasn't selected a billing plan, so it can't run cloud sandboxes.",
                    "organization": {"id": "org-1", "name": "Acme", "slug": "acme"},
                    "plan_url": "https://codewire.test/acme/new/",
                    "billing_url": "https://codewire.test/acme/billing/",
                    "local_create": "cw create --local",
                }
            })
        );
    }

    #[test]
    fn member_refusal_directs_to_org_admin_and_billing_page() {
        let refusal = PlanRequired::new(
            Some(acme()),
            true,
            PlanState::Inactive,
            &url::Url::parse("https://codewire.test").unwrap(),
            None,
        );
        assert_eq!(
            refusal.to_string(),
            "Acme's billing plan is inactive, so it can't run cloud sandboxes.\n\
             Ask an organization owner or admin to choose a plan: https://codewire.test/acme/billing/\n\
             Local sandboxes stay free: cw create --local"
        );
    }

    #[test]
    fn renders_cleanly_across_terminal_piped_no_color_and_dumb_term() {
        let refusal = PlanRequired::new(
            Some(acme()),
            false,
            PlanState::None,
            &url::Url::parse("https://codewire.test").unwrap(),
            Some("abcdef0123456789abcdef0123456789".into()),
        );
        let err = report(
            Err(anyhow::Error::new(refusal).context("create environment")),
            false,
        )
        .unwrap_err();

        // Piped / NO_COLOR: no ANSI escape sequences, trace line present, operation prefix stripped.
        let piped = crate::error_report::render(&err, Style::new(false, Charset::Unicode));
        assert!(
            !piped.contains('\x1b'),
            "piped output must have no ANSI: {piped:?}"
        );
        assert!(!piped.contains("create environment"), "{piped}");
        assert!(
            piped.starts_with("✗ Acme hasn't selected a billing plan"),
            "{piped}"
        );
        assert!(
            piped.contains("trace abcdef0123456789abcdef0123456789"),
            "{piped}"
        );

        // TERM=dumb: ASCII glyph, no ANSI.
        let dumb = crate::error_report::render(&err, Style::new(false, Charset::Ascii));
        assert!(
            !dumb.contains('\x1b'),
            "TERM=dumb output must have no ANSI: {dumb:?}"
        );
        assert!(
            dumb.starts_with("x Acme hasn't selected a billing plan"),
            "{dumb}"
        );

        // Interactive colour terminal: ANSI colour on glyph and dim trace line.
        let tty = crate::error_report::render(&err, Style::new(true, Charset::Unicode));
        assert!(
            tty.contains('\x1b'),
            "TTY output should include colour escapes"
        );
        assert!(
            tty.contains("trace abcdef0123456789abcdef0123456789"),
            "{tty}"
        );
    }
}
