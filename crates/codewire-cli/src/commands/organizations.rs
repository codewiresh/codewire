//! `cw org`: organizations, their members and invitations. `cw identity`,
//! the organization's sandbox identity, is [`identity`].

use super::*;

mod identity;
pub(crate) use identity::{IDENTITY_LONG_ABOUT, IdentityArgs, handle_identity_command};

#[derive(Debug, Subcommand)]
pub(crate) enum OrgCommand {
    #[command(visible_alias = "ls", about = "List organizations")]
    List(OrgListArgs),
    #[command(about = "Show the current organization")]
    Current,
    #[command(about = "Set the current organization")]
    Set(OrgSetArgs),
    #[command(about = "Create a new organization")]
    Create(OrgCreateArgs),
    #[command(about = "Delete an organization")]
    Delete(OrgDeleteArgs),
    #[command(about = "Invite a member to an organization")]
    Invite(OrgInviteArgs),
    #[command(about = "List your pending invitations")]
    Invitations(OrgInvitationsArgs),
    #[command(about = "Accept an invitation to an organization")]
    Accept(OrgAcceptArgs),
    #[command(about = "List an organization's members")]
    Members(OrgMembersArgs),
    #[command(about = "Leave an organization")]
    Leave(OrgLeaveArgs),
    #[command(about = "Manage an organization's members")]
    Member {
        #[command(subcommand)]
        command: OrgMemberCommand,
    },
    #[command(about = "Manage an organization's pending invitations")]
    Invitation {
        #[command(subcommand)]
        command: OrgInvitationCommand,
    },
    #[command(
        name = "request-access",
        about = "Request access to an opt-in organization capability (for example nested-kvm)"
    )]
    RequestAccess(OrgRequestAccessArgs),
}

#[derive(Debug, Args)]
pub(crate) struct OrgRequestAccessArgs {
    #[arg(
        value_name = "CAPABILITY",
        value_parser = ["nested-kvm"],
        help = "Capability to request access for (nested-kvm)"
    )]
    pub(super) capability: String,
    #[arg(
        long,
        value_name = "TEXT",
        help = "Use-case justification for enabling this capability"
    )]
    pub(super) reason: String,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug (default: the current organization)"
    )]
    pub(super) org: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Subcommand)]
pub(crate) enum OrgInvitationCommand {
    #[command(
        visible_alias = "ls",
        about = "List an organization's pending invitations"
    )]
    List(OrgInvitationListArgs),
    #[command(about = "Revoke a pending invitation")]
    Revoke(OrgInvitationRevokeArgs),
}

#[derive(Debug, Args)]
pub(crate) struct OrgInvitationListArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug (default: the current organization)"
    )]
    pub(super) org: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct OrgInvitationRevokeArgs {
    #[arg(
        value_name = "EMAIL_OR_ID",
        help = "The pending invitation's email address or ID, as `cw org invitation list` shows it"
    )]
    pub(super) target: String,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug (default: the current organization)"
    )]
    pub(super) org: Option<String>,
    #[arg(long, help = "Skip confirmation prompt")]
    pub(super) yes: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format; json needs --yes")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Subcommand)]
pub(crate) enum OrgMemberCommand {
    #[command(
        visible_alias = "remove",
        about = "Remove a member from an organization"
    )]
    Rm(OrgMemberRmArgs),
}

#[derive(Debug, Args)]
pub(crate) struct OrgInvitationsArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct OrgAcceptArgs {
    #[arg(
        value_name = "ORG",
        help = "The organization's slug, name or ID, as `cw org invitations` lists it"
    )]
    pub(super) org: String,
}

#[derive(Debug, Args)]
pub(crate) struct OrgLeaveArgs {
    #[arg(
        value_name = "ID_OR_SLUG",
        help = "The organization's ID or slug, as `cw org list` shows it"
    )]
    pub(super) org: String,
    #[arg(long, help = "Skip confirmation prompt")]
    pub(super) yes: bool,
}

#[derive(Debug, Args)]
pub(crate) struct OrgMembersArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug (default: the current organization)"
    )]
    pub(super) org: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct OrgMemberRmArgs {
    #[arg(value_name = "USER", help = "The member's user ID or email address")]
    pub(super) user: String,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug (default: the current organization)"
    )]
    pub(super) org: Option<String>,
    #[arg(long, help = "Skip confirmation prompt")]
    pub(super) yes: bool,
}

#[derive(Debug, Args)]
pub(crate) struct OrgListArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct OrgSetArgs {
    #[arg(value_name = "ID_OR_SLUG")]
    pub(super) id_or_slug: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct OrgCreateArgs {
    #[arg(
        value_name = "NAME",
        help = "Organization name; omit for an interactive walkthrough"
    )]
    pub(super) name: Option<String>,
    #[arg(long, help = "URL-safe slug (default: auto-generated from name)")]
    pub(super) slug: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct OrgDeleteArgs {
    #[arg(value_name = "ID_OR_SLUG")]
    pub(super) id_or_slug: String,
    #[arg(long, help = "Skip confirmation prompt")]
    pub(super) yes: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format; json needs --yes")]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct OrgInviteArgs {
    #[arg(
        value_name = "EMAIL",
        help = "Invitation recipient; omit for an interactive walkthrough"
    )]
    pub(super) email: Option<String>,
    #[arg(long, help = "Role to assign (owner, admin, member; default: member)")]
    pub(super) role: Option<String>,
    #[arg(long, value_name = "ID_OR_SLUG", help = "Organization ID or slug")]
    pub(super) org: Option<String>,
}

pub(crate) async fn handle_org_command(
    globals: &Globals,
    mut command: Option<OrgCommand>,
) -> anyhow::Result<()> {
    let guided = super::additions::org_metadata(&mut command)?;
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = match resolve_platform(globals, &paths, &env) {
        Ok(platform) => platform,
        // Signed out, listing has nothing to fail at: it says so and how to
        // sign in (#4592).
        Err(error)
            if super::inventory::signed_out(&error)
                && let Some(OrgCommand::List(args)) = &command =>
        {
            match args.output {
                OutputFormat::Json => println!("[]"),
                OutputFormat::Text => {
                    let caps =
                        crate::output::Capabilities::from_process(crate::output::OutputMode::Text);
                    match super::inventory::cloud_not_configured(&error).as_str() {
                        super::NOT_SIGNED_IN => {
                            print!("{}", super::format_not_signed_in(caps.stdout_style()));
                        }
                        // Inside a sandbox: what works there, not `cw login`.
                        sandbox => println!("{}.", super::sentence(sandbox)),
                    }
                }
            }
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let client = organization_client(&platform)?;

    match command.unwrap_or(OrgCommand::Set(OrgSetArgs { id_or_slug: None })) {
        OrgCommand::List(args) => {
            let orgs = client.list_orgs().await.context("list orgs")?;
            print_orgs(&orgs, platform.default_org.as_deref(), args.output)?;
        }
        OrgCommand::Current => {
            let orgs = client.list_orgs().await.context("list orgs")?;
            let org_id = current_org_id(&platform, &orgs)?;
            let org = orgs
                .iter()
                .find(|org| org.id == org_id)
                .ok_or_else(|| anyhow::anyhow!("current organization {org_id:?} not found"))?;
            print_org_current(org);
        }
        OrgCommand::Set(args) => set_org(&client, &platform, &paths, args).await?,
        OrgCommand::Create(args) => create_org(&client, args, guided).await?,
        OrgCommand::Delete(args) => delete_org(&client, &platform, &paths, args).await?,
        OrgCommand::Invite(args) => invite(&client, &platform, args, guided).await?,
        OrgCommand::Invitations(args) => {
            let invitations = client
                .list_my_invitations()
                .await
                .context("list invitations")?;
            print_pending_invitations(&invitations, args.output)?;
        }
        OrgCommand::Accept(args) => eprintln!("{}", accept(&client, &args.org).await?),
        OrgCommand::Members(args) => {
            let orgs = client.list_orgs().await.context("list orgs")?;
            let org_id = resolve_org_id(&platform, &orgs, args.org.as_deref())?;
            let members = client.list_members(&org_id).await.context("list members")?;
            print_members(&members, args.output)?;
        }
        OrgCommand::Leave(args) => leave(&client, &platform, &paths, args).await?,
        OrgCommand::Member {
            command: OrgMemberCommand::Rm(args),
        } => remove(&client, &platform, &paths, args).await?,
        OrgCommand::Invitation { command } => match command {
            OrgInvitationCommand::List(args) => {
                let orgs = client.list_orgs().await.context("list orgs")?;
                let org_id = resolve_org_id(&platform, &orgs, args.org.as_deref())?;
                let invitations = client
                    .list_pending_invitations(&org_id)
                    .await
                    .context("list invitations")?;
                print_org_invitations(&invitations, args.output)?;
            }
            OrgInvitationCommand::Revoke(args) => {
                revoke_invitation(&client, &platform, &paths, args).await?;
            }
        },
        OrgCommand::RequestAccess(args) => {
            let orgs = client.list_orgs().await.context("list orgs")?;
            let org_id = resolve_org_id(&platform, &orgs, args.org.as_deref())?;
            let request = client
                .request_nested_kvm_access(&org_id, &args.reason)
                .await
                .context("request nested KVM access")?;
            match args.output {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&request)?);
                }
                OutputFormat::Text => {
                    println!(
                        "Requested nested KVM access for {} ({}) — status: {} (request {}).",
                        request.org_name, request.org_slug, request.status, request.id
                    );
                }
            }
        }
    }

    Ok(())
}

async fn set_org(
    client: &OrganizationClient,
    platform: &config::ResolvedPlatformConfig,
    paths: &ResolvePaths,
    args: OrgSetArgs,
) -> anyhow::Result<()> {
    let orgs = client.list_orgs().await.context("list orgs")?;
    let selected = super::additions::org_choice(&orgs, args.id_or_slug.as_deref())?;
    let entry_dir = platform
        .config_dir
        .as_deref()
        .unwrap_or(&paths.platform_config_dir);
    let mut saved = config::load_platform_config(entry_dir)?;
    if !config::same_server_url(&saved.server_url, &platform.server_url) {
        anyhow::bail!(
            "cannot save current org for {}; saved config is for {}",
            platform.server_url,
            config::normalize_server_url(&saved.server_url)
        );
    }
    saved.default_org = selected.id.clone();
    config::save_platform_config(entry_dir, &saved).context("save config")?;
    eprintln!("Current org set to {} ({}).", selected.name, selected.slug);
    Ok(())
}

async fn create_org(
    client: &OrganizationClient,
    args: OrgCreateArgs,
    guided: bool,
) -> anyhow::Result<()> {
    let name = trimmed_required(
        args.name
            .as_deref()
            .context("organization name is required")?,
        "organization name",
    )?;
    let slug = args
        .slug
        .as_deref()
        .and_then(trimmed_str)
        .map(str::to_string)
        .unwrap_or_else(|| slugify(name));
    if guided {
        super::additions::review(
            "Create organization?",
            &[("Name", name.to_owned()), ("Slug", slug.clone())],
        )?;
    }
    let org = client
        .create_org(&CreateOrgRequest {
            name: name.to_string(),
            slug,
        })
        .await
        .context("create org")?;
    eprintln!("Created organization {:?} (slug: {}).", org.name, org.slug);
    Ok(())
}

async fn delete_org(
    client: &OrganizationClient,
    platform: &config::ResolvedPlatformConfig,
    paths: &ResolvePaths,
    args: OrgDeleteArgs,
) -> anyhow::Result<()> {
    let id_or_slug = trimmed_required(&args.id_or_slug, "organization id or slug")?;
    let orgs = client.list_orgs().await.context("list orgs")?;
    let org_id = resolve_org_id(platform, &orgs, Some(id_or_slug))?;
    let org_name = orgs
        .iter()
        .find(|org| org.id == org_id)
        .map(|org| org.name.as_str())
        .unwrap_or(id_or_slug);
    let json = matches!(args.output, OutputFormat::Json);
    anyhow::ensure!(
        !json || args.yes,
        "`--output json` never asks, so deleting {org_name:?} that way needs --yes"
    );
    if !json {
        eprintln!("{ORG_DELETE_IS_PERMANENT}");
    }
    if !args.yes {
        let kind =
            match super::servers::multi_server_target_label(platform, &paths.platform_config_dir) {
                Some(server) => format!("organization on {server}"),
                None => "organization".to_owned(),
            };
        confirm_delete(&kind, org_name)?;
    }
    let OrganizationDeletionStart::Accepted(operation) =
        client.delete_org(&org_id).await.context("delete org")?;
    if !json {
        eprintln!(
            "{}",
            organization_deletion_started_message(&operation.operation_id)
        );
    }
    let state = match client
        .wait_for_org_deletion(&org_id, &operation.operation_id)
        .await
        .context("observe organization deletion")?
    {
        OrganizationDeletionOutcome::Completed => {
            if !json {
                eprintln!("Organization deleted.");
            }
            "deleted"
        }
        OrganizationDeletionOutcome::Failed {
            operation_id,
            failure_code,
        } => {
            anyhow::bail!(
                "organization deletion {operation_id} failed ({failure_code}); the organization is retained for retry"
            );
        }
        OrganizationDeletionOutcome::PollingStopped { operation_id } => {
            if !json {
                eprintln!(
                    "{}",
                    organization_deletion_polling_stopped_message(&operation_id)
                );
            }
            "deleting"
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "organization_id": org_id,
                "operation_id": operation.operation_id,
                "state": state,
            }))?
        );
    }
    Ok(())
}

/// What `cw org delete` says before it asks (#4823; owner, 2026-11-15:
/// say that deletion is permanent, not what it costs).
const ORG_DELETE_IS_PERMANENT: &str = "Deleting this organization permanently removes it and all its resources. This can't be undone.";

async fn invite(
    client: &OrganizationClient,
    platform: &config::ResolvedPlatformConfig,
    args: OrgInviteArgs,
    guided: bool,
) -> anyhow::Result<()> {
    let email = trimmed_required(args.email.as_deref().context("email is required")?, "email")?;
    let role = trimmed_required(args.role.as_deref().unwrap_or("member"), "role")?;
    let orgs = client.list_orgs().await.context("list orgs")?;
    let org_id = if guided && args.org.is_none() {
        super::additions::org_choice(&orgs, None)?.id.clone()
    } else {
        resolve_org_id(platform, &orgs, args.org.as_deref())?
    };
    if guided {
        super::additions::review(
            "Send invitation?",
            &[
                ("Organization", org_id.clone()),
                ("Email", email.to_owned()),
                ("Role", role.to_owned()),
            ],
        )?;
    }
    let created = client
        .create_invitation(
            &org_id,
            &CreateInvitationRequest {
                email: email.to_string(),
                role: role.to_string(),
            },
        )
        .await
        .context("invite")?;
    eprintln!(
        "Created an invitation for {} as {}. Its one-time link:",
        created.invitation.email, created.invitation.role
    );
    let style =
        crate::output::Capabilities::from_process(crate::output::OutputMode::Text).stdout_style();
    println!("{}", style.hyperlink(&created.url));
    eprintln!(
        "{}",
        report_invitation_email(client, &org_id, &created).await
    );
    Ok(())
}

/// `cw org leave`: confirms, then removes the caller's own membership. The
/// server refuses the organization's last owner (#4519). Leaving the saved
/// default organization clears the default.
async fn leave(
    client: &OrganizationClient,
    platform: &config::ResolvedPlatformConfig,
    paths: &ResolvePaths,
    args: OrgLeaveArgs,
) -> anyhow::Result<()> {
    let user =
        current_platform_user(&codewire_client(platform)?, &platform.oauth_client()?).await?;
    let on_server = super::servers::multi_server_target_label(platform, &paths.platform_config_dir)
        .map(|server| format!(" on {server}"))
        .unwrap_or_default();
    let confirm = |org: &OrgWithRole| {
        Ok(args.yes
            || prompt_confirm_default_no(&format!(
                "Leave {}{on_server}? You lose access to its sandboxes, secrets and billing.",
                org.name
            ))?)
    };
    let Some(org) = leave_organization(client, &args.org, &user.id, confirm).await? else {
        eprintln!("Not left.");
        return Ok(());
    };
    let entry_dir = platform
        .config_dir
        .as_deref()
        .unwrap_or(&paths.platform_config_dir);
    if let Ok(mut saved) = config::load_platform_config(entry_dir)
        && config::same_server_url(&saved.server_url, &platform.server_url)
        && saved.default_org == org.id
    {
        saved.default_org.clear();
        config::save_platform_config(entry_dir, &saved).context("save config")?;
    }
    eprintln!("Left {} ({}).", org.name, org.slug);
    Ok(())
}

/// Leaves `org` (an ID or slug) as `user_id` once `confirm` agrees, and
/// returns the organization left, or `None` when declined.
async fn leave_organization(
    client: &OrganizationClient,
    org: &str,
    user_id: &str,
    confirm: impl FnOnce(&OrgWithRole) -> anyhow::Result<bool>,
) -> anyhow::Result<Option<OrgWithRole>> {
    let orgs = client.list_orgs().await.context("list orgs")?;
    let org = select_org(&orgs, Some(org))?.clone();
    if !confirm(&org)? {
        return Ok(None);
    }
    client
        .remove_member(&org.id, user_id)
        .await
        .context("leave")?;
    Ok(Some(org))
}

/// `cw org member rm`: confirms, then removes the member.
async fn remove(
    client: &OrganizationClient,
    platform: &config::ResolvedPlatformConfig,
    paths: &ResolvePaths,
    args: OrgMemberRmArgs,
) -> anyhow::Result<()> {
    let orgs = client.list_orgs().await.context("list orgs")?;
    let org_id = resolve_org_id(platform, &orgs, args.org.as_deref())?;
    let org_name = orgs
        .iter()
        .find(|org| org.id == org_id)
        .map_or(org_id.as_str(), |org| org.name.as_str());
    let target_org =
        match super::servers::multi_server_target_label(platform, &paths.platform_config_dir) {
            Some(server) => format!("{org_name} on {server}"),
            None => org_name.to_owned(),
        };
    let confirm = |member: &Member| {
        Ok(args.yes
            || prompt_confirm_default_no(&format!(
                "Remove {} ({}) from {target_org}?",
                member.email, member.role
            ))?)
    };
    if let Some(removed) = remove_member(client, &org_id, &args.user, confirm).await? {
        eprintln!("Removed {} from {org_name}.", removed.email);
    }
    Ok(())
}

/// `cw org invitation revoke`: confirms, then revokes a pending invitation.
async fn revoke_invitation(
    client: &OrganizationClient,
    platform: &config::ResolvedPlatformConfig,
    paths: &ResolvePaths,
    args: OrgInvitationRevokeArgs,
) -> anyhow::Result<()> {
    let target = trimmed_required(&args.target, "invitation email or ID")?;
    let orgs = client.list_orgs().await.context("list orgs")?;
    let org_id = resolve_org_id(platform, &orgs, args.org.as_deref())?;
    let org_name = orgs
        .iter()
        .find(|org| org.id == org_id)
        .map_or(org_id.as_str(), |org| org.name.as_str());
    let target_org =
        match super::servers::multi_server_target_label(platform, &paths.platform_config_dir) {
            Some(server) => format!("{org_name} on {server}"),
            None => org_name.to_owned(),
        };
    let json = matches!(args.output, OutputFormat::Json);
    let confirm = |invitation: &OrgInvitation| {
        let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
        confirm_invitation_revoke(
            invitation,
            &target_org,
            args.yes,
            json,
            terminal,
            prompt_confirm_default_no,
        )
    };
    let Some(revoked) = revoke_org_invitation(client, &org_id, target, confirm).await? else {
        eprintln!("Not revoked.");
        return Ok(());
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "id": revoked.id,
                "org_id": org_id,
                "email": revoked.email,
                "role": revoked.role,
                "status": "revoked",
            }))?
        );
    } else {
        eprintln!(
            "Revoked invitation for {} ({}) in {} ({}).",
            progress::terminal_text(&revoked.email),
            progress::terminal_text(&revoked.role),
            progress::terminal_text(org_name),
            progress::terminal_text(&revoked.id),
        );
    }
    Ok(())
}

fn confirm_invitation_revoke(
    invitation: &OrgInvitation,
    org_name: &str,
    yes: bool,
    json: bool,
    terminal: bool,
    ask: impl FnOnce(&str) -> anyhow::Result<bool>,
) -> anyhow::Result<bool> {
    match removal_confirmation(yes, json, terminal) {
        RemovalConfirmation::Proceed => Ok(true),
        RemovalConfirmation::Refuse => {
            let why = if json {
                "`cw org invitation revoke --output json` never asks"
            } else {
                "`cw org invitation revoke` asks first, and there is no terminal to ask at"
            };
            anyhow::bail!(
                "invitation for {} was not revoked: {why}; add `--yes` to revoke it",
                invitation.email
            );
        }
        RemovalConfirmation::Ask => ask(&format!(
            "Revoke pending invitation for {} ({}) in {}?",
            progress::terminal_text(&invitation.email),
            progress::terminal_text(&invitation.role),
            progress::terminal_text(org_name),
        )),
    }
}

/// Revokes the pending invitation `target` names (an invitation ID or an
/// email address ignoring case) once `confirm` agrees, and returns it; `None`
/// when declined.
async fn revoke_org_invitation(
    client: &OrganizationClient,
    org_id: &str,
    target: &str,
    confirm: impl FnOnce(&OrgInvitation) -> anyhow::Result<bool>,
) -> anyhow::Result<Option<OrgInvitation>> {
    let target = target.trim();
    let invitations = client
        .list_pending_invitations(org_id)
        .await
        .context("list invitations")?;
    let invitation = select_org_invitation(&invitations, target)?.clone();
    if !confirm(&invitation)? {
        return Ok(None);
    }
    client
        .revoke_invitation(org_id, &invitation.id)
        .await
        .context("revoke invitation")?;
    Ok(Some(invitation))
}

/// The one pending organization invitation `target` names: by ID exactly, or
/// by email ignoring case.
fn select_org_invitation<'a>(
    invitations: &'a [OrgInvitation],
    target: &str,
) -> anyhow::Result<&'a OrgInvitation> {
    let target = target.trim();
    let exact: Vec<_> = invitations
        .iter()
        .filter(|invitation| invitation.id == target)
        .collect();
    let matches = if exact.is_empty() {
        invitations
            .iter()
            .filter(|invitation| invitation.email.eq_ignore_ascii_case(target))
            .collect()
    } else {
        exact
    };
    match matches.as_slice() {
        [invitation] => Ok(invitation),
        [] => anyhow::bail!(
            "nothing to revoke: no pending invitation for {target:?} in this organization; `cw org invitation list` lists them"
        ),
        several => anyhow::bail!(
            "multiple pending invitations match {target:?}; name one by ID: {}",
            several
                .iter()
                .map(|invitation| invitation.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Accepts the caller's pending invitation to `org` (a slug, name or ID) by
/// its id, and says what happened.
async fn accept(client: &OrganizationClient, org: &str) -> anyhow::Result<String> {
    let invitations = client
        .list_my_invitations()
        .await
        .context("list invitations")?;
    let invitation = select_invitation(&invitations, org)?;
    match client
        .accept_invitation(&invitation.id)
        .await
        .context("accept invitation")?
    {
        Acceptance::Joined { .. } => Ok(format!(
            "Joined {} ({}) as {}.",
            invitation.org_name, invitation.org_slug, invitation.role
        )),
        Acceptance::EmailUnverified => anyhow::bail!(
            "your email address is not verified; verify it first (follow the link in Codewire's verification email), then run `cw org accept {org}` again"
        ),
    }
}

/// The one pending invitation `org` names: by slug or ID exactly, or by
/// organization name ignoring case.
fn select_invitation<'a>(
    invitations: &'a [PendingInvitation],
    org: &str,
) -> anyhow::Result<&'a PendingInvitation> {
    let org = org.trim();
    let exact: Vec<_> = invitations
        .iter()
        .filter(|invitation| invitation.org_slug == org || invitation.org_id == org)
        .collect();
    let matches = if exact.is_empty() {
        invitations
            .iter()
            .filter(|invitation| invitation.org_name.eq_ignore_ascii_case(org))
            .collect()
    } else {
        exact
    };
    match matches.as_slice() {
        [invitation] => Ok(invitation),
        [] if invitations.is_empty() => anyhow::bail!(
            "no pending invitation to {org:?}: you have no pending invitations. Invitations are listed only for a verified email address; if you expected one, verify your address, then run `cw org accept {org}` again"
        ),
        [] => anyhow::bail!(
            "no pending invitation to {org:?}. Your pending invitations:\n{}",
            format_pending_invitations_text(invitations).trim_end()
        ),
        several => anyhow::bail!(
            "the name {org:?} matches {} pending invitations; name one by slug: {}",
            several.len(),
            several
                .iter()
                .map(|invitation| invitation.org_slug.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn print_pending_invitations(
    invitations: &[PendingInvitation],
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(invitations)?),
        OutputFormat::Text => print!("{}", format_pending_invitations_text(invitations)),
    }
    Ok(())
}

fn format_pending_invitations_text(invitations: &[PendingInvitation]) -> String {
    if invitations.is_empty() {
        return "No pending invitations. Invitations are listed only for a verified email address.\n"
            .to_owned();
    }
    let mut output = format!(
        "{:<24} {:<24} {:<8} EXPIRES\n",
        "ORGANIZATION", "SLUG", "ROLE"
    );
    for invitation in invitations {
        output.push_str(&format!(
            "{:<24} {:<24} {:<8} {}\n",
            invitation.org_name, invitation.org_slug, invitation.role, invitation.expires_at
        ));
    }
    output
}

fn print_org_invitations(
    invitations: &[OrgInvitation],
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(invitations)?),
        OutputFormat::Text => print!("{}", format_org_invitations_text(invitations)),
    }
    Ok(())
}

fn format_org_invitations_text(invitations: &[OrgInvitation]) -> String {
    if invitations.is_empty() {
        return "No pending invitations. Invite someone with `cw org invite EMAIL`.\n".to_owned();
    }
    let rows: Vec<[String; 5]> = invitations
        .iter()
        .map(|invitation| {
            let inviter = invitation
                .inviter_name
                .as_deref()
                .map(progress::terminal_text)
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            let expires = if invitation.expires_at.is_empty() {
                "-".to_owned()
            } else {
                progress::terminal_text(&invitation.expires_at)
            };
            [
                progress::terminal_text(&invitation.email),
                progress::terminal_text(&invitation.role),
                inviter,
                expires,
                progress::terminal_text(&invitation.id),
            ]
        })
        .collect();
    let headers = ["EMAIL", "ROLE", "INVITER", "EXPIRES", "ID"];
    let widths: [usize; 4] = std::array::from_fn(|column| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .fold(headers[column].len(), usize::max)
    });
    let mut output = format!(
        "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}\n",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
    );
    for row in rows {
        output.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
        ));
    }
    output
}

fn print_members(members: &[Member], output: OutputFormat) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(members)?),
        OutputFormat::Text => print!("{}", format_members_text(members)),
    }
    Ok(())
}

fn format_members_text(members: &[Member]) -> String {
    let mut output = format!("{:<32} {:<24} {:<8} USER ID\n", "EMAIL", "NAME", "ROLE");
    for member in members {
        output.push_str(&format!(
            "{:<32} {:<24} {:<8} {}\n",
            member.email,
            member.name.as_deref().unwrap_or("-"),
            member.role,
            member.user_id
        ));
    }
    output
}

/// Removes the member `user` names (a user ID, or an email address ignoring
/// case) once `confirm` agrees, and returns them; `None` when declined. The
/// server decides who may be removed, and its refusal is the error.
async fn remove_member(
    client: &OrganizationClient,
    org_id: &str,
    user: &str,
    confirm: impl FnOnce(&Member) -> anyhow::Result<bool>,
) -> anyhow::Result<Option<Member>> {
    let user = user.trim();
    let members = client.list_members(org_id).await.context("list members")?;
    let member = members
        .into_iter()
        .find(|member| member.user_id == user || member.email.eq_ignore_ascii_case(user))
        .ok_or_else(|| {
            anyhow::anyhow!("no member {user:?} in this organization; `cw org members` lists them")
        })?;
    if !confirm(&member)? {
        eprintln!("Not removed.");
        return Ok(None);
    }
    client
        .remove_member(org_id, &member.user_id)
        .await
        .context("remove member")?;
    Ok(Some(member))
}

/// Waits briefly for a new invitation's email and says what became of it.
/// The one-time link is already printed and stays the fallback.
async fn report_invitation_email(
    client: &OrganizationClient,
    org_id: &str,
    created: &CreatedInvitation,
) -> String {
    let outcome = if created.email_queued {
        client
            .invitation_email(org_id, &created.invitation.id)
            .await
    } else {
        InvitationEmail::NotOffered
    };
    invitation_email_message(&created.invitation.email, &outcome)
}

fn invitation_email_message(email: &str, outcome: &InvitationEmail) -> String {
    const ONCE: &str = "the link is shown only once";
    match outcome {
        InvitationEmail::Sent => {
            format!("Invitation email sent to {email}. The link also works; {ONCE}.")
        }
        InvitationEmail::NotSent { reason } => {
            format!(
                "Email not sent: {reason}; share the link instead. {}.",
                capitalized(ONCE)
            )
        }
        InvitationEmail::Retrying { reason } => format!(
            "Email not sent yet: {reason}; it will be retried. Share the link if it does not arrive; {ONCE}."
        ),
        InvitationEmail::Queued => format!(
            "The invitation email to {email} is not sent yet; share the link if it does not arrive. {}.",
            capitalized(ONCE)
        ),
        InvitationEmail::NotOffered => format!("Share the link; {ONCE}."),
        InvitationEmail::Unknown { reason } => format!(
            "Could not check the invitation email ({reason}); share the link if it does not arrive. {}.",
            capitalized(ONCE)
        ),
    }
}

fn capitalized(text: &str) -> String {
    let mut characters = text.chars();
    characters
        .next()
        .map(|first| first.to_uppercase().chain(characters).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
