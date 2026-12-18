//! The arguments of `cw credentials profiles` and of the profile selected
//! with `--profile`, moved out of `mod.rs` unchanged.

use super::*;

#[derive(Debug)]
pub(crate) enum CredentialProfileCommand {
    List(CredentialListArgs),
    Get(CredentialProfileSelectorArgs),
    Set(CredentialProfileSetArgs),
    Use(CredentialProfileUseArgs),
    Unset(CredentialProfileSlotArgs),
    Revisions(CredentialProfileSelectorArgs),
    Delete(CredentialProfileDeleteArgs),
    Default(CredentialProfileDefaultArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum CredentialProfilesCommand {
    #[command(visible_alias = "ls", about = "List profiles")]
    List(CredentialListArgs),
    #[command(
        about = "Make a cloud profile your default",
        long_about = "Make a cloud profile your default. A cloud `cw create` uses it when you name no profile, the dashboard preselects it, and lists show it first. Your first profile becomes your default, and the default cannot be deleted: make another profile the default first."
    )]
    Default(CredentialProfileDefaultArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CredentialProfileDefaultArgs {
    #[arg(value_name = "PROFILE", help = "Profile name or id:<canonical-uuid>")]
    pub(crate) profile: String,
}

#[derive(Debug)]
pub(crate) struct CredentialProfileSelectorArgs {
    pub(crate) profile: String,
    pub(crate) revision: Option<u64>,
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialProfileSetArgs {
    #[arg(skip)]
    pub(crate) profile: String,
    #[arg(value_name = "PROVIDER", value_parser = ProfileSlotParser, help = SLOT_HELP)]
    pub(crate) slot: Option<String>,
    #[arg(value_name = "CREDENTIAL", help = SELECTOR_HELP)]
    pub(crate) credential: Option<String>,
    #[arg(
        short,
        long,
        help = "Put a sign-in into the environments that use the profile without asking; needed without a terminal"
    )]
    pub(crate) yes: bool,
}

impl CredentialProfileSetArgs {
    /// `profile`'s SSH slot set to the credential `id`, which never asks.
    pub(crate) fn ssh_key(profile: String, id: &str) -> Self {
        Self {
            profile,
            slot: Some("ssh".to_owned()),
            credential: Some(format!("id:{id}")),
            yes: false,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct CredentialProfileUseArgs {
    #[arg(skip)]
    pub(crate) profile: String,
    #[arg(value_name = "CREDENTIAL", help = SELECTOR_HELP)]
    pub(crate) credential: Option<String>,
    #[arg(
        short,
        long,
        help = "Put a sign-in into the environments that use the profile without asking; needed without a terminal"
    )]
    pub(crate) yes: bool,
    #[arg(
        short,
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialProfileSlotArgs {
    #[arg(skip)]
    pub(crate) profile: String,
    #[arg(value_name = "PROVIDER", value_parser = ProfileSlotParser, help = SLOT_HELP)]
    pub(crate) slot: String,
    #[arg(
        value_name = "CREDENTIAL",
        help = "Registry credential name to remove when unsetting registry"
    )]
    pub(crate) credential: Option<String>,
}

#[derive(Debug)]
pub(crate) struct CredentialProfileDeleteArgs {
    pub(crate) profile: String,
    pub(crate) yes: bool,
}
