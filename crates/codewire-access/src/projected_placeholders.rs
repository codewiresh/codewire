//! The placeholders a hosted Sandbox projects on an intercepted epoch (#4001;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Hosted interception").
//!
//! The set is exactly a local guest's seed's: the `anthropic` slot's, which
//! its API-key and subscription-token forms take as a variable, and the
//! `github` slot's while GitHub's hosts are bound, which Git and `gh` take.
//! The sign-in form's and Codex's placeholders travel in their delivered
//! logins, and GitHub keeps its loopback route while its hosts are not
//! bound. The credential service derives the set
//! at an intercepted epoch's admission; orchestration's credential relay
//! carries it from the admission header into the daemon's Open; the daemon
//! projects it. Each reads it with [`ProjectedPlaceholders::from_entries`] or
//! [`ProjectedPlaceholders::from_header`], which accept a whole set or
//! nothing, so no hop forwards part of one.

use std::fmt;

use crate::{AccessError, CapabilitySlot, CredentialPlaceholder};

/// The slots whose placeholders a Sandbox projects, in wire order.
pub const PROJECTED_PLACEHOLDER_SLOTS: [&str; 11] = [
    "anthropic",
    "github",
    "gemini",
    "gmail",
    "slack",
    "messaging",
    "notion",
    "openai",
    "amp",
    "kimi",
    "zai",
];

/// One intercepted epoch's projected placeholders, at most one per slot of
/// [`PROJECTED_PLACEHOLDER_SLOTS`]. `Debug` names the slots, never a value.
#[derive(Clone, Default)]
pub struct ProjectedPlaceholders {
    anthropic: Option<CredentialPlaceholder>,
    bedrock_region: Option<&'static str>,
    github: Option<CredentialPlaceholder>,
    gemini: Option<CredentialPlaceholder>,
    gmail: Option<CredentialPlaceholder>,
    slack: Option<CredentialPlaceholder>,
    messaging: Option<CredentialPlaceholder>,
    notion: Option<CredentialPlaceholder>,
    openai: Option<CredentialPlaceholder>,
    amp: Option<CredentialPlaceholder>,
    kimi: Option<CredentialPlaceholder>,
    zai: Option<CredentialPlaceholder>,
}

impl ProjectedPlaceholders {
    /// The set of `(slot, placeholder)` entries: each slot projected, at most
    /// once, each placeholder in its exact wire form. Anything else refuses
    /// the whole set.
    pub fn from_entries<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, AccessError> {
        let invalid = AccessError::InvalidField {
            field: "projected credential placeholders",
        };
        let mut set = Self::default();
        for (slot, placeholder) in entries {
            if slot == "bedrock_region" {
                if set.bedrock_region.is_some() {
                    return Err(invalid);
                }
                let region =
                    crate::validate_bedrock_region(placeholder).map_err(|_| invalid.clone())?;
                set.bedrock_region = Some(region);
                continue;
            }
            let entry = if slot == CapabilitySlot::anthropic().as_str() {
                &mut set.anthropic
            } else if slot == CapabilitySlot::github().as_str() {
                &mut set.github
            } else if slot == CapabilitySlot::gemini().as_str() {
                &mut set.gemini
            } else if slot == CapabilitySlot::gmail().as_str() {
                &mut set.gmail
            } else if slot == CapabilitySlot::slack().as_str() {
                &mut set.slack
            } else if slot == CapabilitySlot::messaging().as_str() {
                &mut set.messaging
            } else if slot == CapabilitySlot::notion().as_str() {
                &mut set.notion
            } else if slot == CapabilitySlot::openai().as_str() {
                &mut set.openai
            } else if slot == CapabilitySlot::amp().as_str() {
                &mut set.amp
            } else if slot == CapabilitySlot::kimi().as_str() {
                &mut set.kimi
            } else if slot == CapabilitySlot::zai().as_str() {
                &mut set.zai
            } else {
                return Err(invalid);
            };
            if entry.is_some() {
                return Err(invalid);
            }
            *entry = Some(CredentialPlaceholder::parse(placeholder).map_err(|_| invalid.clone())?);
        }
        Ok(set)
    }

    /// The set from its admission header's one value: `slot=placeholder`
    /// entries separated by commas, or the empty value for none.
    pub fn from_header(value: &str) -> Result<Self, AccessError> {
        if value.is_empty() {
            return Ok(Self::default());
        }
        let entries = value
            .split(',')
            .map(|entry| entry.split_once('='))
            .collect::<Option<Vec<_>>>()
            .ok_or(AccessError::InvalidField {
                field: "projected credential placeholders",
            })?;
        Self::from_entries(entries)
    }

    /// The `anthropic` slot's placeholder, which the API-key and
    /// subscription-token forms take.
    pub fn with_anthropic(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.anthropic = Some(placeholder);
        self
    }

    pub fn anthropic(&self) -> Option<&CredentialPlaceholder> {
        self.anthropic.as_ref()
    }

    /// The validated AWS Bedrock region when the `anthropic` slot holds a
    /// Bedrock credential.
    pub fn with_bedrock_region(mut self, region: &'static str) -> Self {
        self.bedrock_region = Some(region);
        self
    }

    pub fn bedrock_region(&self) -> Option<&'static str> {
        self.bedrock_region
    }

    /// The `github` slot's placeholder, which Git and `gh` take while
    /// GitHub's hosts are bound.
    pub fn with_github(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.github = Some(placeholder);
        self
    }

    pub fn github(&self) -> Option<&CredentialPlaceholder> {
        self.github.as_ref()
    }

    /// The `gemini` slot's placeholder, projected as `GEMINI_API_KEY` behind
    /// the front door (#6555).
    pub fn with_gemini(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.gemini = Some(placeholder);
        self
    }

    pub fn gemini(&self) -> Option<&CredentialPlaceholder> {
        self.gemini.as_ref()
    }

    /// The `gmail` slot's placeholder, projected as `CODEWIRE_GMAIL_TOKEN`
    /// behind the front door (#6875).
    pub fn with_gmail(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.gmail = Some(placeholder);
        self
    }

    pub fn gmail(&self) -> Option<&CredentialPlaceholder> {
        self.gmail.as_ref()
    }

    /// The `slack` slot's placeholder, projected as `CODEWIRE_SLACK_TOKEN`
    /// behind the front door (#6875).
    pub fn with_slack(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.slack = Some(placeholder);
        self
    }

    pub fn slack(&self) -> Option<&CredentialPlaceholder> {
        self.slack.as_ref()
    }

    /// The `messaging` slot's placeholder, projected as
    /// `CODEWIRE_MESSAGING_TOKEN` behind the front door (#6875).
    pub fn with_messaging(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.messaging = Some(placeholder);
        self
    }

    pub fn messaging(&self) -> Option<&CredentialPlaceholder> {
        self.messaging.as_ref()
    }

    /// The `notion` slot's placeholder, projected as `CODEWIRE_NOTION_TOKEN`
    /// behind the front door (#6875).
    pub fn with_notion(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.notion = Some(placeholder);
        self
    }

    pub fn notion(&self) -> Option<&CredentialPlaceholder> {
        self.notion.as_ref()
    }

    /// The `openai` slot's placeholder, projected as `OPENAI_API_KEY` behind
    /// the front door (#4002).
    pub fn with_openai(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.openai = Some(placeholder);
        self
    }

    pub fn openai(&self) -> Option<&CredentialPlaceholder> {
        self.openai.as_ref()
    }

    /// The `amp` slot's placeholder, projected as `AMP_API_KEY` behind the
    /// front door.
    pub fn with_amp(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.amp = Some(placeholder);
        self
    }

    pub fn amp(&self) -> Option<&CredentialPlaceholder> {
        self.amp.as_ref()
    }

    /// The `kimi` slot's placeholder, projected as `MOONSHOT_API_KEY` and
    /// `KIMI_API_KEY` behind the front door.
    pub fn with_kimi(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.kimi = Some(placeholder);
        self
    }

    pub fn kimi(&self) -> Option<&CredentialPlaceholder> {
        self.kimi.as_ref()
    }

    /// The `zai` slot's placeholder, projected as `ZAI_API_KEY` and
    /// `ZHIPU_API_KEY` behind the front door.
    pub fn with_zai(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.zai = Some(placeholder);
        self
    }

    pub fn zai(&self) -> Option<&CredentialPlaceholder> {
        self.zai.as_ref()
    }

    pub fn is_empty(&self) -> bool {
        self.anthropic.is_none()
            && self.bedrock_region.is_none()
            && self.github.is_none()
            && self.gemini.is_none()
            && self.gmail.is_none()
            && self.slack.is_none()
            && self.messaging.is_none()
            && self.notion.is_none()
            && self.openai.is_none()
            && self.amp.is_none()
            && self.kimi.is_none()
            && self.zai.is_none()
    }

    /// Each `(slot, placeholder)`, in wire order.
    pub fn entries(&self) -> impl Iterator<Item = (&'static str, &CredentialPlaceholder)> {
        let [
            anthropic,
            github,
            gemini,
            gmail,
            slack,
            messaging,
            notion,
            openai,
            amp,
            kimi,
            zai,
        ] = PROJECTED_PLACEHOLDER_SLOTS;
        self.anthropic
            .iter()
            .map(move |placeholder| (anthropic, placeholder))
            .chain(
                self.github
                    .iter()
                    .map(move |placeholder| (github, placeholder)),
            )
            .chain(
                self.gemini
                    .iter()
                    .map(move |placeholder| (gemini, placeholder)),
            )
            .chain(
                self.gmail
                    .iter()
                    .map(move |placeholder| (gmail, placeholder)),
            )
            .chain(
                self.slack
                    .iter()
                    .map(move |placeholder| (slack, placeholder)),
            )
            .chain(
                self.messaging
                    .iter()
                    .map(move |placeholder| (messaging, placeholder)),
            )
            .chain(
                self.notion
                    .iter()
                    .map(move |placeholder| (notion, placeholder)),
            )
            .chain(
                self.openai
                    .iter()
                    .map(move |placeholder| (openai, placeholder)),
            )
            .chain(self.amp.iter().map(move |placeholder| (amp, placeholder)))
            .chain(self.kimi.iter().map(move |placeholder| (kimi, placeholder)))
            .chain(self.zai.iter().map(move |placeholder| (zai, placeholder)))
    }

    /// The admission header's one value; [`Self::from_header`] reads it back.
    pub fn header_value(&self) -> String {
        let mut parts: Vec<String> = self
            .entries()
            .map(|(slot, placeholder)| format!("{slot}={}", placeholder.as_str()))
            .collect();
        if let Some(region) = self.bedrock_region {
            parts.push(format!("bedrock_region={region}"));
        }
        parts.join(",")
    }

    /// Whether both sets hold the same placeholders, compared in constant
    /// time.
    pub fn ct_eq(&self, other: &Self) -> bool {
        same(&self.anthropic, &other.anthropic)
            & (self.bedrock_region == other.bedrock_region)
            & same(&self.github, &other.github)
            & same(&self.gemini, &other.gemini)
            & same(&self.gmail, &other.gmail)
            & same(&self.slack, &other.slack)
            & same(&self.messaging, &other.messaging)
            & same(&self.notion, &other.notion)
            & same(&self.openai, &other.openai)
            & same(&self.amp, &other.amp)
            & same(&self.kimi, &other.kimi)
            & same(&self.zai, &other.zai)
    }
}

fn same(left: &Option<CredentialPlaceholder>, right: &Option<CredentialPlaceholder>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => left.ct_eq(right),
        _ => false,
    }
}

impl fmt::Debug for ProjectedPlaceholders {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_list()
            .entries(self.entries().map(|(slot, _)| slot))
            .finish()
    }
}

#[cfg(test)]
mod tests;
