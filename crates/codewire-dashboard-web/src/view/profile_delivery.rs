//! A sign-in edit's confirmation dialog and the line that says where an edit
//! applied, in the owner's words, as the CLI's `sign_in_question` and
//! `edit_reach` say them (#6339).

use std::collections::BTreeMap;

use super::CredentialSettingsView;
use crate::credentials_connect::{ConfirmationKind, EditReach, ReachedEnvironment};

/// A refused profile edit, held for its confirmation: the edit exactly as it
/// was submitted and the environments the service listed. Continue sends
/// both back; none of it is a credential value.
pub(crate) struct ProfileDeliveryView {
    pub(crate) kind: ConfirmationKind,
    pub(crate) profile_id: String,
    pub(crate) expected_revision: u64,
    pub(crate) codex: String,
    pub(crate) openai: String,
    pub(crate) anthropic: String,
    pub(crate) gemini: Option<String>,
    pub(crate) amp: Option<String>,
    pub(crate) kimi: Option<String>,
    pub(crate) zai: Option<String>,
    pub(crate) antigravity: Option<String>,
    pub(crate) ssh: String,
    pub(crate) registries: Option<Vec<String>>,
    pub(crate) bound_tokens: Option<Vec<String>>,
    pub(crate) environments: Vec<ReachedEnvironment>,
}

impl ProfileDeliveryView {
    /// The profile's name as the page lists it, or its id once it is gone.
    pub(crate) fn profile_name<'a>(&'a self, page: &'a CredentialSettingsView) -> &'a str {
        page.profiles
            .iter()
            .find(|profile| profile.id == self.profile_id)
            .map_or(self.profile_id.as_str(), |profile| profile.name.as_str())
    }

    pub(crate) fn question(&self, name: &str) -> String {
        match self.kind {
            ConfirmationKind::DirectDelivery => sign_in_question(name, &self.environments),
            ConfirmationKind::OrganizationEdit => {
                organization_edit_question(name, &self.environments)
            }
        }
    }

    /// The list's heading, counting every listed environment.
    pub(crate) fn reach_heading(&self) -> String {
        match self.environments.len() {
            1 => "Reaches 1 environment".to_owned(),
            count => format!("Reaches {count} environments"),
        }
    }

    /// The listed environments' ids, as the dialog's form carries them back.
    pub(crate) fn environment_ids(&self) -> String {
        self.environments
            .iter()
            .map(|environment| environment.id.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The question before an edit puts a sign-in into the environments using
/// profile `name`, naming those others can open.
fn sign_in_question(name: &str, reached: &[ReachedEnvironment]) -> String {
    let shared: Vec<&str> = reached
        .iter()
        .filter(|environment| environment.shared)
        .map(ReachedEnvironment::label)
        .collect();
    let including = match shared.as_slice() {
        [] => String::new(),
        [one] => format!(", including {one}, which others can open"),
        [rest @ .., last] => format!(
            ", including {} and {last}, which others can open",
            rest.join(", ")
        ),
    };
    format!(
        "Anyone who can open an environment using profile {name:?} will be able to read this sign-in{including}. Continue?"
    )
}

/// The question before an organization profile edit commits, naming how many
/// running (and stopped) Sandboxes it reaches and whose they are (#6354).
pub(crate) fn organization_edit_question(name: &str, reached: &[ReachedEnvironment]) -> String {
    let running: Vec<&ReachedEnvironment> = reached.iter().filter(|env| env.running).collect();
    let stopped_count = reached.len().saturating_sub(running.len());
    let breakdown = |envs: &[&ReachedEnvironment]| -> String {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for env in envs {
            let owner = if !env.owner_email.is_empty() {
                env.owner_email.as_str()
            } else if !env.owner_id.is_empty() {
                env.owner_id.as_str()
            } else {
                "unknown"
            };
            *counts.entry(owner).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(owner, count)| format!("{count} of {owner}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let noun = |n: usize| if n == 1 { "Sandbox" } else { "Sandboxes" };
    if !running.is_empty() {
        let running_summary = format!(
            "Applies to {} running {}: {}",
            running.len(),
            noun(running.len()),
            breakdown(&running)
        );
        if stopped_count > 0 {
            format!(
                "{running_summary} (and {stopped_count} stopped {} on next start) using organization profile {name:?}. Continue?",
                noun(stopped_count)
            )
        } else {
            format!("{running_summary} using organization profile {name:?}. Continue?")
        }
    } else if stopped_count > 0 {
        let all: Vec<&ReachedEnvironment> = reached.iter().collect();
        format!(
            "Applies to {stopped_count} stopped {}: {} when they start using organization profile {name:?}. Continue?",
            noun(stopped_count),
            breakdown(&all)
        )
    } else {
        format!("Update organization profile {name:?}? Continue?")
    }
}

/// Where an edit applied, or nothing when no environment uses the profile.
pub(crate) fn edit_reach(reach: EditReach) -> Option<String> {
    let mut later = Vec::new();
    if reach.stopped > 0 {
        later.push(if reach.stopped == 1 {
            "1 stopped one gets it when it starts".to_owned()
        } else {
            format!("{} stopped ones get it when they start", reach.stopped)
        });
    }
    if reach.at_next_restart > 0 {
        later.push(if reach.at_next_restart == 1 {
            "1 at its next restart".to_owned()
        } else {
            format!("{} at their next restart", reach.at_next_restart)
        });
    }
    let later = later.join(", and ");
    match (reach.applied, later.is_empty()) {
        (0, true) => None,
        (0, false) => Some(format!("{}{}.", later[..1].to_uppercase(), &later[1..])),
        (applied, true) => Some(format!("Applied to {}.", running(applied))),
        (applied, false) => Some(format!(
            "Applied to {}. {}{}.",
            running(applied),
            later[..1].to_uppercase(),
            &later[1..]
        )),
    }
}

fn running(applied: u32) -> String {
    if applied == 1 {
        "1 running environment".to_owned()
    } else {
        format!("{applied} running environments")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment(name: &str, shared: bool) -> ReachedEnvironment {
        ReachedEnvironment {
            id: format!("id-of-{name}"),
            name: name.into(),
            shared,
            owner_id: String::new(),
            owner_email: String::new(),
            running: true,
        }
    }

    #[test]
    fn the_question_names_the_environments_others_can_open() {
        let ask = |reached: &[ReachedEnvironment]| sign_in_question("dev", reached);
        assert_eq!(
            ask(&[environment("work", true), environment("solo", false)]),
            "Anyone who can open an environment using profile \"dev\" will be able to read this sign-in, including work, which others can open. Continue?"
        );
        assert_eq!(
            ask(&[environment("solo", false)]),
            "Anyone who can open an environment using profile \"dev\" will be able to read this sign-in. Continue?"
        );
        assert_eq!(ask(&[]), ask(&[environment("solo", false)]));
        assert_eq!(
            ask(&[
                environment("a", true),
                environment("b", true),
                environment("", true),
            ]),
            "Anyone who can open an environment using profile \"dev\" will be able to read this sign-in, including a, b and id-of-, which others can open. Continue?"
        );
    }

    #[test]
    fn organization_edit_question_counts_running_and_stopped_sandboxes_by_owner() {
        let org_env = |name: &str, email: &str, running: bool| ReachedEnvironment {
            id: format!("id-of-{name}"),
            name: name.into(),
            shared: false,
            owner_id: format!("uid-{email}"),
            owner_email: email.into(),
            running,
        };
        assert_eq!(
            organization_edit_question(
                "team",
                &[
                    org_env("a1", "alice@example.test", true),
                    org_env("a2", "alice@example.test", true),
                    org_env("b1", "bob@example.test", true),
                ]
            ),
            "Applies to 3 running Sandboxes: 2 of alice@example.test, 1 of bob@example.test using organization profile \"team\". Continue?"
        );
        assert_eq!(
            organization_edit_question(
                "team",
                &[
                    org_env("a1", "alice@example.test", true),
                    org_env("b1", "bob@example.test", false),
                ]
            ),
            "Applies to 1 running Sandbox: 1 of alice@example.test (and 1 stopped Sandbox on next start) using organization profile \"team\". Continue?"
        );
        assert_eq!(
            organization_edit_question("team", &[org_env("b1", "bob@example.test", false)]),
            "Applies to 1 stopped Sandbox: 1 of bob@example.test when they start using organization profile \"team\". Continue?"
        );
    }

    #[test]
    fn the_list_heading_counts_every_environment() {
        let heading = |environments| {
            ProfileDeliveryView {
                kind: ConfirmationKind::DirectDelivery,
                profile_id: String::new(),
                expected_revision: 1,
                codex: String::new(),
                openai: String::new(),
                anthropic: String::new(),
                gemini: None,
                amp: None,
                kimi: None,
                zai: None,
                antigravity: None,
                ssh: String::new(),
                registries: None,
                bound_tokens: None,
                environments,
            }
            .reach_heading()
        };
        assert_eq!(
            heading(vec![environment("solo", false)]),
            "Reaches 1 environment"
        );
        assert_eq!(
            heading(vec![environment("work", true), environment("solo", false)]),
            "Reaches 2 environments"
        );
    }

    #[test]
    fn the_reach_line_says_where_the_edit_applied() {
        let reach = |applied, at_next_restart, stopped| {
            edit_reach(EditReach {
                applied,
                at_next_restart,
                stopped,
            })
        };
        assert_eq!(
            reach(3, 1, 2).as_deref(),
            Some(
                "Applied to 3 running environments. 2 stopped ones get it when they start, and 1 at its next restart."
            )
        );
        assert_eq!(
            reach(1, 0, 0).as_deref(),
            Some("Applied to 1 running environment.")
        );
        assert_eq!(
            reach(0, 2, 1).as_deref(),
            Some("1 stopped one gets it when it starts, and 2 at their next restart.")
        );
        assert_eq!(reach(0, 0, 0), None);
    }
}
