use super::*;

mod env_entries;
pub(crate) use env_entries::{parse_env_overrides, parse_env_settings};

/// The default workspace: the published pin at its public mirror, which local
/// environments pull anonymously and the platform resolves to Harbor.
pub(crate) const CANONICAL_WORKSPACE_IMAGE: &str = codewire_workspace_image::PUBLIC_IMAGE;

pub(crate) fn resolve_platform(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
) -> anyhow::Result<config::ResolvedPlatformConfig> {
    Ok(config::resolve_platform(
        config::PlatformResolveOptions {
            server_url: globals.server.clone(),
            org: globals.org.clone(),
        },
        paths,
        env,
    )?)
}

pub(crate) fn trimmed_required<'a>(value: &'a str, label: &str) -> anyhow::Result<&'a str> {
    let value = value.trim();
    if value.is_empty() {
        anyhow::bail!("the {label} must be non-empty");
    }
    Ok(value)
}

pub(crate) fn trimmed_optional(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let value = value.trim().to_string();
        (!value.is_empty()).then_some(value)
    })
}

/// Safe display prefix for a `cw_` API key (`cw_<8 chars>...`, or `cw_...` if
/// shorter so a short synthetic secret is never echoed back whole).
pub(crate) fn api_key_display_prefix(token: &str) -> Option<String> {
    let rest = token.strip_prefix("cw_")?;
    let prefix = rest.get(..8).filter(|prefix| rest.len() > prefix.len());
    Some(match prefix {
        Some(prefix) => format!("cw_{prefix}..."),
        None => "cw_...".to_owned(),
    })
}

/// Organization slug (or name) when the credential can see exactly one org.
pub(crate) fn single_org_display(orgs: &[OrgWithRole]) -> Option<String> {
    let [sole] = orgs else {
        return None;
    };
    trimmed_str(&sole.slug)
        .or_else(|| trimmed_str(&sole.name))
        .or_else(|| trimmed_str(&sole.id))
        .map(str::to_owned)
}

pub(crate) fn whoami_json_value(
    user: &PlatformUser,
    server_url: &str,
    server_alias: Option<&str>,
    org: Option<&str>,
    api_key_prefix: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    #[derive(serde::Serialize)]
    struct ApiKeyWhoamiJson<'a> {
        #[serde(flatten)]
        user: &'a PlatformUser,
        auth: &'static str,
        api_key_prefix: &'a str,
        server_url: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_alias: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        org: Option<&'a str>,
    }

    if let Some(prefix) = api_key_prefix.and_then(trimmed_str) {
        return Ok(serde_json::to_value(ApiKeyWhoamiJson {
            user,
            auth: "api_key",
            api_key_prefix: prefix,
            server_url,
            server_alias: server_alias.and_then(trimmed_str),
            org: org.and_then(trimmed_str),
        })?);
    }
    Ok(serde_json::to_value(user)?)
}

pub(crate) fn print_platform_user(
    user: &PlatformUser,
    platform: &config::ResolvedPlatformConfig,
    org: Option<&str>,
    api_key_prefix: Option<&str>,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            let value = whoami_json_value(
                user,
                &platform.server_url,
                platform.server_alias.as_deref(),
                org,
                api_key_prefix,
            )?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        OutputFormat::Text => {
            let server_display = match platform.server_alias.as_deref().and_then(trimmed_str) {
                Some(alias) => format!("{} ({alias})", platform.server_url),
                None => platform.server_url.clone(),
            };
            print!(
                "{}",
                format_whoami_text(
                    user,
                    &server_display,
                    org,
                    platform.deployment_ca(),
                    api_key_prefix,
                )
            );
        }
    }
    Ok(())
}

pub(crate) fn format_whoami_text(
    user: &PlatformUser,
    server_url: &str,
    default_org: Option<&str>,
    deployment_ca: Option<&codewire_client::DeploymentCa>,
    api_key_prefix: Option<&str>,
) -> String {
    let mut output = format!("{:<10} {} ({})\n", "User:", user.name, user.email);
    if let Some(prefix) = api_key_prefix.and_then(trimmed_str) {
        output.push_str(&format!("{:<10} API key ({prefix})\n", "Auth:"));
    }
    output.push_str(&format!("{:<10} {}\n", "Server:", server_url));
    // The CA `cw login --ca-file` pinned: the only CA trusted for this server.
    if let Some(ca) = deployment_ca {
        for (position, fingerprint) in ca.fingerprints().iter().enumerate() {
            let label = if position == 0 { "CA:" } else { "" };
            output.push_str(&format!("{label:<10} SHA-256 {fingerprint}\n"));
        }
    }
    if let Some(default_org) = default_org.and_then(trimmed_str) {
        output.push_str(&format!("{:<10} {}\n", "Org:", default_org));
    }
    output
}

pub(crate) fn time_ago_at(raw: &str, now: time::OffsetDateTime) -> String {
    let Some(parsed) = crate::time_util::parse_rfc3339_utc(raw.trim()) else {
        return raw.to_string();
    };
    let seconds = (now - parsed).whole_seconds();
    if seconds < 60 {
        format!("{seconds}s ago")
    } else if seconds < 60 * 60 {
        format!("{}m ago", seconds / 60)
    } else if seconds < 24 * 60 * 60 {
        format!("{}h ago", seconds / (60 * 60))
    } else {
        format!("{}d ago", seconds / (24 * 60 * 60))
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct OrgCostReport {
    pub(crate) org: OrgWithRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) billing: Option<BillingOverview>,
}

pub(crate) async fn collect_cost_reports(
    client: &ConsoleClient,
    orgs: &[OrgWithRole],
    org_filter: Option<&str>,
) -> anyhow::Result<Vec<OrgCostReport>> {
    let mut reports = Vec::new();
    for org in cost_orgs(orgs, org_filter)? {
        reports.push(OrgCostReport {
            org: org.clone(),
            billing: client.get_billing_overview(&org.id).await.ok(),
        });
    }
    Ok(reports)
}

/// The organizations `cw cost` reports on: every one, or the one `--org`
/// names. An `--org` that is none of yours is refused as not found, never
/// answered with an empty report.
pub(crate) fn cost_orgs<'a>(
    orgs: &'a [OrgWithRole],
    org_filter: Option<&str>,
) -> anyhow::Result<Vec<&'a OrgWithRole>> {
    let org_filter = org_filter.and_then(trimmed_str);
    let matched: Vec<_> = orgs
        .iter()
        .filter(|org| cost_org_matches(org, org_filter))
        .collect();
    if let Some(filter) = org_filter
        && matched.is_empty()
    {
        return Err(crate::error_report::with_next_step(
            organization_not_found(filter),
            "cw org list",
        ));
    }
    Ok(matched)
}

pub(crate) fn cost_org_matches(org: &OrgWithRole, org_filter: Option<&str>) -> bool {
    org_filter.is_none_or(|filter| org.slug == filter || org.id == filter)
}

pub(crate) fn print_cost_reports(
    reports: &[OrgCostReport],
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(reports)?),
        OutputFormat::Text if reports.is_empty() => {
            let caps = crate::output::Capabilities::from_process(crate::output::OutputMode::Text);
            print!("{}", format_no_organization(caps.stdout_style()));
        }
        OutputFormat::Text => print!("{}", format_cost_text(reports)),
    }
    Ok(())
}

pub(crate) fn format_cost_text(reports: &[OrgCostReport]) -> String {
    if reports.is_empty() {
        return format_no_organization(crate::output::Style::new(
            false,
            crate::output::Charset::Unicode,
        ));
    }
    let mut output = String::new();
    for report in reports {
        let org_slug = report.org.slug.as_str();
        let Some(overview) = report.billing.as_ref() else {
            output.push_str(&format!("# {org_slug} (billing unavailable)\n\n"));
            continue;
        };

        output.push_str(&format!("# {org_slug}\n\n"));
        if overview.allowance_granted_nano_usd > 0 {
            let remaining =
                (overview.allowance_granted_nano_usd - overview.allowance_drawn_nano_usd).max(0);
            let plan_label = if overview.plan_display_name.is_empty() {
                overview.plan.as_str()
            } else {
                overview.plan_display_name.as_str()
            };
            output.push_str(&format!(
                "  Plan: {plan_label} — Monthly allowance: {} remaining of {}\n\n",
                format_euros(remaining),
                format_euros(overview.allowance_granted_nano_usd),
            ));
        }
        output.push_str(&format!(
            "  {:<12} {:<12} {:<7} {}\n",
            "Balance", "This month", "CPU hrs", "Mem GB·hrs"
        ));
        output.push_str(&format!(
            "  {:<12} {:<12} {:<7.1} {:.1}\n",
            format_euros(overview.credit_balance_nano_eur),
            format_euros(overview.month_usage_nano_eur),
            overview.current_month_usage.cpu_hours,
            overview.current_month_usage.memory_gb_hours,
        ));
        output.push('\n');
        let running_disk_gb_hours =
            if overview.running_disk_gb_hours > 0.0 || overview.parked_disk_gb_hours > 0.0 {
                overview.running_disk_gb_hours
            } else {
                overview.current_month_usage.storage_gb_hours
            };
        let snapshot_rate = if overview.snapshot_storage_rate_nano_usd_per_gib_hour > 0 {
            overview.snapshot_storage_rate_nano_usd_per_gib_hour
        } else {
            overview.rates.snapshot_storage_per_gib_hour
        };
        let parked_cost_label = if overview.parked_disk_cost_nano_usd == 0 {
            format!("{} — free", format_euros(0))
        } else {
            format_euros(overview.parked_disk_cost_nano_usd)
        };
        let snapshot_cost_label = if overview.unmetered {
            format_euros(0)
        } else if overview.snapshot_free_tier_gib > 0 && snapshot_rate > 0 {
            format!(
                "{}; first {} GiB free, {}/GiB-hr",
                format_euros(overview.snapshot_storage_cost_nano_usd),
                overview.snapshot_free_tier_gib,
                format_euros(snapshot_rate),
            )
        } else if overview.snapshot_free_tier_gib > 0 {
            format!(
                "{}; first {} GiB free",
                format_euros(overview.snapshot_storage_cost_nano_usd),
                overview.snapshot_free_tier_gib,
            )
        } else {
            format_euros(overview.snapshot_storage_cost_nano_usd)
        };
        output.push_str("  Storage (this month):\n");
        output.push_str(&format!(
            "    {:<20} {:>7.1} GB·hrs  ({})\n",
            "Running disk:",
            running_disk_gb_hours,
            format_euros(overview.running_disk_cost_nano_usd),
        ));
        output.push_str(&format!(
            "    {:<20} {:>7.1} GB·hrs  ({})\n",
            "Stopped/paused disk:", overview.parked_disk_gb_hours, parked_cost_label,
        ));
        output.push_str(&format!(
            "    {:<20} {:>7.1} GB·hrs  ({})\n",
            "Snapshot storage:", overview.snapshot_storage_gb_hours, snapshot_cost_label,
        ));
        output.push('\n');
        if overview.unmetered {
            output.push_str("  Not charged for compute.\n\n");
            continue;
        }
        if snapshot_rate > 0 {
            output.push_str(&format!(
                "  Rates: {} per vCPU-hour, {} per GiB-hour of memory, {} per GiB-hour of disk, {} per GiB-hour of snapshot storage\n",
                format_euros(overview.rates.cpu_per_vcpu_hour),
                format_euros(overview.rates.memory_per_gib_hour),
                format_euros(overview.rates.disk_per_gib_hour),
                format_euros(snapshot_rate),
            ));
        } else {
            output.push_str(&format!(
                "  Rates: {} per vCPU-hour, {} per GiB-hour of memory, {} per GiB-hour of disk\n",
                format_euros(overview.rates.cpu_per_vcpu_hour),
                format_euros(overview.rates.memory_per_gib_hour),
                format_euros(overview.rates.disk_per_gib_hour),
            ));
        }
        output.push_str(&format!(
            "  Automatic top-up: {}\n",
            if overview.auto_top_up_enabled {
                format_euros(i64::from(overview.auto_top_up_cents) * 10_000_000)
            } else {
                "off".to_owned()
            }
        ));
        if let Some(since) = &overview.credit_exhausted_at {
            output.push_str(&format!(
                "  Credit ran out at {since}: creates and starts are refused, and running sandboxes stop 24 hours later.\n"
            ));
        }
        output.push('\n');
    }
    output
}

/// A nano-dollar amount in US dollars: two decimals, or up to six when the
/// amount has more (a rate per hour is a fraction of a cent), never rounded up.
pub(crate) fn format_euros(nano_eur: i64) -> String {
    let sign = if nano_eur < 0 { "-" } else { "" };
    let magnitude = nano_eur.unsigned_abs();
    let whole = magnitude / 1_000_000_000;
    let fraction = format!("{:09}", magnitude % 1_000_000_000);
    let fraction = fraction[..6].trim_end_matches('0');
    format!("{sign}${whole}.{fraction:0<2}")
}

/// An account's first states, in the same words everywhere they meet the
/// user: `cw ls`, `cw org list`, a cloud `cw create` and `cw login` (#4589,
/// #4592, #4530; `codewire-cli-design`, "Empty and first-run states").
pub(crate) const NOT_SIGNED_IN: &str = "not signed in";
pub(crate) const NOT_SIGNED_IN_NEXT: &str = "cw login";
pub(crate) const NO_ORGANIZATION: &str = "you're not in an organization yet";
pub(crate) const NO_ORGANIZATION_NEXT: &str = "cw org create NAME";
pub(crate) const NO_ORGANIZATION_INVITATIONS: &str = "cw org invitations";

/// `text` with its first letter capitalized, as a sentence starts.
pub(crate) fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The next step for an account state, by its words above.
pub(crate) fn account_next_step(state: &str) -> Option<String> {
    match state {
        NOT_SIGNED_IN => Some(NOT_SIGNED_IN_NEXT.to_owned()),
        NO_ORGANIZATION => Some(format!(
            "{NO_ORGANIZATION_NEXT}, or `{NO_ORGANIZATION_INVITATIONS}` to accept an invitation"
        )),
        _ => None,
    }
}

/// The commands for an account state, short enough for a note's parentheses.
pub(crate) fn account_hint(state: &str) -> Option<String> {
    match state {
        NOT_SIGNED_IN => Some(format!("`{NOT_SIGNED_IN_NEXT}`")),
        NO_ORGANIZATION => Some(format!(
            "`{NO_ORGANIZATION_NEXT}` or `{NO_ORGANIZATION_INVITATIONS}`"
        )),
        _ => None,
    }
}

/// The account belongs to no organization yet: an expected state, not a
/// failure, for anything that only reads (#4589).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoOrganization;

impl std::fmt::Display for NoOrganization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{NO_ORGANIZATION}; create one with `{NO_ORGANIZATION_NEXT}`, or accept an invitation with `{NO_ORGANIZATION_INVITATIONS}`"
        )
    }
}

impl std::error::Error for NoOrganization {}

/// Whether `error` is, at any depth, [`NoOrganization`].
pub(crate) fn is_no_organization(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<NoOrganization>().is_some())
}

pub(crate) fn print_orgs(
    orgs: &[OrgWithRole],
    current_org: Option<&str>,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(orgs)?),
        OutputFormat::Text if orgs.is_empty() => {
            let caps = crate::output::Capabilities::from_process(crate::output::OutputMode::Text);
            print!("{}", format_no_organization(caps.stdout_style()));
        }
        OutputFormat::Text => print!("{}", format_org_list_text(orgs, current_org)),
    }
    Ok(())
}

/// Signed out: the state, then what to run.
pub(crate) fn format_not_signed_in(style: crate::output::Style) -> String {
    format!(
        "{}.\n\n{} {NOT_SIGNED_IN_NEXT}\n",
        sentence(NOT_SIGNED_IN),
        style.status(crate::output::Status::Next)
    )
}

/// The empty `cw org list`: the state, then what to run.
pub(crate) fn format_no_organization(style: crate::output::Style) -> String {
    format!(
        "{}.\n\n{} {}\n",
        sentence(NO_ORGANIZATION),
        style.status(crate::output::Status::Next),
        account_next_step(NO_ORGANIZATION).unwrap_or_default()
    )
}

pub(crate) fn format_org_list_text(orgs: &[OrgWithRole], current_org: Option<&str>) -> String {
    if orgs.is_empty() {
        return format_no_organization(crate::output::Style::new(
            false,
            crate::output::Charset::Unicode,
        ));
    }

    let current_org = current_org.and_then(trimmed_str);
    let rows: Vec<(String, &str, &str, &str)> = orgs
        .iter()
        .map(|org| {
            let marker = if current_org.is_some_and(|current| current == org.id.trim()) {
                " *"
            } else {
                ""
            };
            (
                format!("{}{marker}", org.name),
                org.slug.as_str(),
                org.role.as_str(),
                org.id.as_str(),
            )
        })
        .collect();
    let name_width = rows
        .iter()
        .map(|(name, _, _, _)| name.chars().count())
        .max()
        .unwrap_or(0)
        .max(24);
    let slug_width = rows
        .iter()
        .map(|(_, slug, _, _)| slug.chars().count())
        .max()
        .unwrap_or(0)
        .max(24);
    let role_width = rows
        .iter()
        .map(|(_, _, role, _)| role.chars().count())
        .max()
        .unwrap_or(0)
        .max(8);
    let mut output = format!(
        "{:<name_width$} {:<slug_width$} {:<role_width$} ID\n",
        "NAME", "SLUG", "ROLE"
    );
    for (name, slug, role, id) in rows {
        output.push_str(&format!(
            "{name:<name_width$} {slug:<slug_width$} {role:<role_width$} {id}\n"
        ));
    }
    output
}

pub(crate) fn print_org_current(org: &OrgWithRole) {
    print!("{}", format_org_current_text(org));
}

pub(crate) fn format_org_current_text(org: &OrgWithRole) -> String {
    format!(
        "{:<10} {}\n{:<10} {}\n{:<10} {}\n{:<10} {}\n",
        "Name:", org.name, "Slug:", org.slug, "ID:", org.id, "Role:", org.role
    )
}

pub(crate) fn current_org_id(
    platform: &config::ResolvedPlatformConfig,
    orgs: &[OrgWithRole],
) -> anyhow::Result<String> {
    if let Some(configured_org) = configured_org(platform) {
        return orgs
            .iter()
            .find(|org| org.id == configured_org || org.slug == configured_org)
            .map(|org| org.id.clone())
            .ok_or_else(|| configured_org_unavailable(configured_org));
    }

    match orgs {
        [] => Err(no_organizations_found()),
        [org] => Ok(org.id.clone()),
        _ => Err(no_org_selected()),
    }
}

/// A login token's saved default. An API key ignores it: the key names its
/// organization.
pub(crate) fn configured_org(platform: &config::ResolvedPlatformConfig) -> Option<&str> {
    platform
        .used_config_token
        .then(|| platform.default_org.as_deref().and_then(trimmed_str))
        .flatten()
}

pub(crate) fn configured_org_unavailable(configured_org: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "configured organization {configured_org:?} is not available to the authenticated user (run 'cw org set <id-or-slug>')"
    )
}

pub(crate) fn no_organizations_found() -> anyhow::Error {
    anyhow::Error::new(NoOrganization)
}

pub(crate) fn no_org_selected() -> anyhow::Error {
    anyhow::anyhow!("no org selected (run 'cw org set <id-or-slug>')")
}

pub(crate) fn select_org<'a>(
    orgs: &'a [OrgWithRole],
    id_or_slug: Option<&str>,
) -> anyhow::Result<&'a OrgWithRole> {
    if orgs.is_empty() {
        return Err(no_organizations_found());
    }

    let Some(id_or_slug) = id_or_slug.and_then(trimmed_str) else {
        if let [org] = orgs {
            return Ok(org);
        }
        anyhow::bail!("multiple organizations found; pass an ID or slug");
    };

    orgs.iter()
        .find(|org| org.id == id_or_slug || org.slug == id_or_slug)
        .ok_or_else(|| organization_not_found(id_or_slug))
}

pub(crate) fn resolve_org_id(
    platform: &config::ResolvedPlatformConfig,
    orgs: &[OrgWithRole],
    id_or_slug: Option<&str>,
) -> anyhow::Result<String> {
    let Some(id_or_slug) = id_or_slug.and_then(trimmed_str) else {
        return current_org_id(platform, orgs);
    };

    if looks_like_org_id(id_or_slug) {
        return Ok(id_or_slug.to_string());
    }

    orgs.iter()
        .find(|org| org.id == id_or_slug || org.slug == id_or_slug)
        .map(|org| org.id.clone())
        .ok_or_else(|| organization_not_found(id_or_slug))
}

pub(crate) fn direct_org_id(
    platform: &config::ResolvedPlatformConfig,
    id_or_slug: Option<&str>,
) -> Option<String> {
    let candidate = id_or_slug
        .and_then(trimmed_str)
        .or_else(|| configured_org(platform))?;
    looks_like_org_id(candidate).then(|| candidate.to_string())
}

pub(crate) fn organization_not_found(id_or_slug: &str) -> anyhow::Error {
    anyhow::anyhow!("organization {id_or_slug:?} not found")
}

pub(crate) fn looks_like_org_id(value: &str) -> bool {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    is_hex_len(value, 32)
        || is_uuid_like(value)
        || lower
            .strip_prefix("org_")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(is_org_id_char))
}

pub(crate) fn is_uuid_like(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && [8, 13, 18, 23].iter().all(|&idx| bytes[idx] == b'-')
        && value
            .chars()
            .enumerate()
            .all(|(idx, ch)| [8, 13, 18, 23].contains(&idx) || ch.is_ascii_hexdigit())
}

pub(crate) fn is_hex_len(value: &str, len: usize) -> bool {
    value.len() == len && value.chars().all(|ch| ch.is_ascii_hexdigit())
}

pub(crate) fn is_org_id_char(ch: char) -> bool {
    ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-'
}

pub(crate) fn slugify(name: &str) -> String {
    let mut slug = String::new();
    let mut previous_dash = false;
    for ch in name.trim().chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            slug.push(ch);
            previous_dash = false;
        } else if !previous_dash {
            slug.push('-');
            previous_dash = true;
        }
    }
    let mut slug = slug.trim_matches('-').to_string();
    if slug.len() > 48 {
        slug.truncate(48);
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    slug
}

pub(crate) fn confirm_delete(resource_type: &str, name: &str) -> anyhow::Result<()> {
    eprint!(
        "Type {:?} to confirm deletion of {resource_type} {:?}: ",
        name, name
    );
    std::io::stderr()
        .flush()
        .context("flush confirmation prompt")?;
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("read confirmation")?;
    if input.trim() != name {
        anyhow::bail!("confirmation failed - aborting");
    }
    Ok(())
}

pub(crate) fn organization_deletion_started_message(operation_id: &str) -> String {
    format!("Organization deletion started (operation {operation_id}).")
}

pub(crate) fn organization_deletion_polling_stopped_message(operation_id: &str) -> String {
    format!(
        "Organization deletion {operation_id} is still in progress; polling stopped, but server work continues."
    )
}

pub(crate) fn prompt_confirm_default_no(label: &str) -> anyhow::Result<bool> {
    eprint!("{label} [y/N]: ");
    std::io::stderr()
        .flush()
        .context("flush confirmation prompt")?;
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("read confirmation")?;
    Ok(matches!(input.trim(), "Y" | "y" | "yes" | "Yes" | "YES"))
}

/// What `cw rm` does before removing an environment (#4595).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RemovalConfirmation {
    /// `--yes`: remove without asking.
    Proceed,
    /// At a terminal: name the environment and where it runs, and ask.
    Ask,
    /// No terminal, or `--output json`: nobody can answer, so refuse.
    Refuse,
}

pub(crate) fn removal_confirmation(yes: bool, json: bool, terminal: bool) -> RemovalConfirmation {
    match (yes, json, terminal) {
        (true, _, _) => RemovalConfirmation::Proceed,
        (false, false, true) => RemovalConfirmation::Ask,
        _ => RemovalConfirmation::Refuse,
    }
}

/// Asks before `cw rm` removes `name`, an environment `location` names
/// ("local VM", "cloud VM", "trusted host"), and what it holds. True to go on;
/// false when the user says no. Without a terminal or with `--output json`,
/// and without `--yes`, it fails at once and names `--yes` (#4595).
pub(crate) fn confirm_removal(
    name: &str,
    location: &str,
    yes: bool,
    output: OutputFormat,
) -> anyhow::Result<bool> {
    use std::io::IsTerminal as _;
    let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let json = matches!(output, OutputFormat::Json);
    match removal_confirmation(yes, json, terminal) {
        RemovalConfirmation::Proceed => Ok(true),
        RemovalConfirmation::Refuse => Err(anyhow::anyhow!(removal_refusal(name, json))),
        RemovalConfirmation::Ask => {
            let confirmed = prompt_confirm_default_no(&removal_question(name, location))?;
            if !confirmed {
                println!("{name} was not removed.");
            }
            Ok(confirmed)
        }
    }
}

/// A command that deletes many things at once: `cw rm --all`, `cw prune`, `cw nuke`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BulkDeletion {
    Rm,
    Prune,
    Nuke,
}

impl BulkDeletion {
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::Rm => ("rm", "removed"),
            Self::Prune => ("prune", "pruned"),
            Self::Nuke => ("nuke", "nuked"),
        }
    }
}

/// Asks `question` before `command` deletes, unless `yes`. Without a
/// terminal it fails at once and names `--yes`, as `cw rm` does, and never
/// reads an answer from piped input (codewire-cli-design, "Prompts").
pub(crate) fn confirm_bulk_deletion(
    command: BulkDeletion,
    question: &str,
    yes: bool,
) -> anyhow::Result<bool> {
    if yes {
        return Ok(true);
    }
    require_terminal_for(command)?;
    prompt_confirm_default_no(question)
}

/// As [`confirm_bulk_deletion`], with the typed confirmation `expected`.
pub(crate) fn confirm_bulk_deletion_typed(
    command: BulkDeletion,
    expected: &str,
    yes: bool,
) -> anyhow::Result<bool> {
    if yes {
        return Ok(true);
    }
    require_terminal_for(command)?;
    prompt_exact_confirmation(&format!("Type {expected:?} to confirm: "), expected)
}

fn require_terminal_for(command: BulkDeletion) -> anyhow::Result<()> {
    use std::io::IsTerminal as _;
    if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(bulk_refusal(command)))
    }
}

fn bulk_refusal(command: BulkDeletion) -> String {
    let (verb, done) = command.words();
    format!(
        "nothing was {done}: `cw {verb}` asks first, and there is no terminal to ask at; add `--yes` to {verb}"
    )
}

fn removal_question(name: &str, location: &str) -> String {
    format!("Remove {name} ({location}) and everything on its disk?")
}

fn removal_refusal(name: &str, json: bool) -> String {
    let why = if json {
        "`cw rm --output json` never asks"
    } else {
        "`cw rm` asks first, and there is no terminal to ask at"
    };
    format!("{name} was not removed: {why}; add `--yes` to remove it")
}

pub(crate) fn prompt_exact_confirmation(label: &str, expected: &str) -> anyhow::Result<bool> {
    eprint!("{label}");
    std::io::stderr()
        .flush()
        .context("flush confirmation prompt")?;
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("read confirmation")?;
    Ok(input.trim() == expected)
}

pub(crate) fn prompt_default(label: &str, default: &str) -> anyhow::Result<String> {
    eprint!("{label} [{default}]: ");
    std::io::stderr().flush().context("flush prompt")?;
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("read prompt")?;
    let input = input.trim();
    Ok(if input.is_empty() {
        default.to_string()
    } else {
        input.to_string()
    })
}

pub(crate) fn prompt_select_org(orgs: &[OrgWithRole]) -> anyhow::Result<&OrgWithRole> {
    super::additions::org_choice(orgs, None)
}

pub(crate) fn stdin_is_interactive() -> bool {
    std::io::stdin().is_terminal()
}

pub(crate) fn print_secret_project_list(
    projects: &[SecretProject],
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(projects)?),
        OutputFormat::Text => print!("{}", format_secret_project_list_text(projects)),
    }
    Ok(())
}

pub(crate) fn format_secret_project_list_text(projects: &[SecretProject]) -> String {
    if projects.is_empty() {
        return "No secret projects found.\n".to_string();
    }

    let mut output = format!("{:<24} {:<8} CREATED\n", "NAME", "SECRETS");
    for project in projects {
        output.push_str(&format!(
            "{:<24} {:<8} {}\n",
            project.name, project.secret_count, project.created_at
        ));
    }
    output
}

pub(crate) fn format_preset_list_text(presets: &[Preset]) -> String {
    if presets.is_empty() {
        return "No presets found.\n".to_string();
    }

    let image_width = presets
        .iter()
        .filter_map(|preset| trimmed_str(&preset.project_spec.image))
        .map(str::len)
        .chain([40])
        .max()
        .unwrap_or(40);
    let mut output = format!(
        "{:<24} {:<12} {:<image_width$} {:<8} CPU/MEM/DISK\n",
        "NAME", "LANGUAGE", "IMAGE", "OFFICIAL"
    );
    for preset in presets {
        let official = if preset.official { "yes" } else { "" };
        output.push_str(&format!(
            "{:<24} {:<12} {:<image_width$} {:<8} {}m/{}MB/{}GB\n",
            preset_label(preset),
            optional_label(preset.language.as_deref()),
            optional_label(trimmed_str(&preset.project_spec.image)),
            official,
            preset
                .project_spec
                .resources
                .cpu_millicores
                .map(|value| value.to_string())
                .unwrap_or_else(|| "--".to_string()),
            preset
                .project_spec
                .resources
                .memory_mib
                .map(|value| value.to_string())
                .unwrap_or_else(|| "--".to_string()),
            preset
                .project_spec
                .resources
                .disk_gib
                .map(|value| value.to_string())
                .unwrap_or_else(|| "--".to_string())
        ));
    }
    output
}

pub(crate) fn format_preset_info_text(preset: &Preset) -> String {
    let mut output = format!(
        "{:<10} {}\n{:<10} {}\n{:<10} {}\n{:<10} {}\n",
        "ID:",
        preset.id,
        "Name:",
        preset.name,
        "Slug:",
        optional_label(preset.slug.as_deref()),
        "Language:",
        optional_label(preset.language.as_deref())
    );
    if let Some(image) = trimmed_str(&preset.project_spec.image) {
        output.push_str(&format!("{:<10} {}\n", "Image:", image));
    }
    output.push_str(&format!(
        "{:<10} {}\n{:<10} {}\nCPU:      {}m\nMemory:   {}MB\nDisk:     {}GB\n",
        "Official:",
        preset.official,
        "Build:",
        preset.build_status,
        preset
            .project_spec
            .resources
            .cpu_millicores
            .map(|value| value.to_string())
            .unwrap_or_else(|| "--".to_string()),
        preset
            .project_spec
            .resources
            .memory_mib
            .map(|value| value.to_string())
            .unwrap_or_else(|| "--".to_string()),
        preset
            .project_spec
            .resources
            .disk_gib
            .map(|value| value.to_string())
            .unwrap_or_else(|| "--".to_string())
    ));
    output
}

pub(crate) fn preset_label(preset: &Preset) -> &str {
    preset.slug.as_deref().and_then(trimmed_str).unwrap_or("--")
}

pub(crate) fn optional_label(value: Option<&str>) -> &str {
    value.and_then(trimmed_str).unwrap_or("--")
}

pub(crate) fn find_preset<'a>(
    presets: &'a [Preset],
    org_id: &str,
    selector: &str,
) -> anyhow::Result<Option<&'a Preset>> {
    if let Some(id) = selector.strip_prefix("id:") {
        let id = trimmed_required(id, "preset id")?;
        return Ok(presets.iter().find(|preset| preset.id == id));
    }
    let slug = selector.strip_prefix("slug:").unwrap_or(selector);
    let slug = trimmed_required(slug, "preset slug")?;
    if slug.contains(':') {
        anyhow::bail!("preset selector must be a slug, slug:<slug>, or id:<id>");
    }

    let mut organization_matches = presets.iter().filter(|preset| {
        preset.org_id.as_deref() == Some(org_id) && preset.slug.as_deref() == Some(slug)
    });
    let organization_match = organization_matches.next();
    if organization_matches.next().is_some() {
        anyhow::bail!("organization preset slug {slug:?} is ambiguous");
    }
    if organization_match.is_some() {
        return Ok(organization_match);
    }

    let mut official_matches = presets.iter().filter(|preset| {
        preset.official && preset.org_id.is_none() && preset.slug.as_deref() == Some(slug)
    });
    let official_match = official_matches.next();
    if official_matches.next().is_some() {
        anyhow::bail!("official preset slug {slug:?} is ambiguous");
    }
    Ok(official_match)
}

pub(crate) fn positive_i32(value: Option<i32>) -> Option<i32> {
    value.filter(|value| *value > 0)
}

pub(crate) fn expand_image_ref(image: &str) -> String {
    if image == "workspace" {
        return CANONICAL_WORKSPACE_IMAGE.to_string();
    }
    let (without_digest, digest) = match image.split_once('@') {
        Some((before, after)) => (before, Some(after)),
        None => (image, None),
    };
    let (name, tag) = match without_digest.rfind(':') {
        Some(colon) if without_digest.rfind('/').is_none_or(|slash| colon > slash) => {
            (&without_digest[..colon], Some(&without_digest[colon + 1..]))
        }
        _ => (without_digest, None),
    };

    let mut reference = match name.split_once('/') {
        Some((first, _)) if first.contains('.') || first.contains(':') || first == "localhost" => {
            name.to_owned()
        }
        Some(_) => format!("docker.io/{name}"),
        None if matches!(name, "base" | "workspace") => format!("ghcr.io/codewiresh/{name}"),
        None => format!("docker.io/library/{name}"),
    };
    match (tag, digest) {
        (Some(tag), Some(digest)) => {
            reference.push(':');
            reference.push_str(tag);
            reference.push('@');
            reference.push_str(digest);
        }
        (None, Some(digest)) => {
            reference.push('@');
            reference.push_str(digest);
        }
        (Some(tag), None) => {
            reference.push(':');
            reference.push_str(tag);
        }
        (None, None) => {
            reference.push_str(":latest");
        }
    }
    reference
}

pub(crate) fn parse_go_duration_seconds(raw: &str) -> anyhow::Result<i32> {
    let raw = trimmed_required(raw, "duration")?;
    let mut rest = raw;
    let sign = if let Some(stripped) = rest.strip_prefix('-') {
        rest = stripped;
        -1.0
    } else if let Some(stripped) = rest.strip_prefix('+') {
        rest = stripped;
        1.0
    } else {
        1.0
    };
    if rest.is_empty() {
        anyhow::bail!("missing duration");
    }

    let mut total = 0.0_f64;
    let mut parsed_any = false;
    while !rest.is_empty() {
        let number_len = rest
            .char_indices()
            .take_while(|(_, ch)| ch.is_ascii_digit() || *ch == '.')
            .map(|(idx, ch)| idx + ch.len_utf8())
            .last()
            .unwrap_or(0);
        if number_len == 0 {
            anyhow::bail!("missing duration number");
        }
        let number: f64 = rest[..number_len].parse()?;
        rest = &rest[number_len..];
        let (multiplier, next) = if let Some(next) = rest.strip_prefix("ms") {
            (0.001, next)
        } else if let Some(next) = rest.strip_prefix("us") {
            (0.000_001, next)
        } else if let Some(next) = rest.strip_prefix("ns") {
            (0.000_000_001, next)
        } else if let Some(next) = rest.strip_prefix('h') {
            (3600.0, next)
        } else if let Some(next) = rest.strip_prefix('m') {
            (60.0, next)
        } else if let Some(next) = rest.strip_prefix('s') {
            (1.0, next)
        } else {
            anyhow::bail!("missing or invalid duration unit");
        };
        total += number * multiplier;
        rest = next;
        parsed_any = true;
    }

    if !parsed_any || !total.is_finite() {
        anyhow::bail!("invalid duration");
    }
    let seconds = (total * sign).trunc();
    if seconds < f64::from(i32::MIN) || seconds > f64::from(i32::MAX) {
        anyhow::bail!("duration out of range");
    }
    Ok(seconds as i32)
}

pub(crate) fn trimmed_str(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

pub(crate) fn save_redeemed_node_enrollment(
    data_dir: &std::path::Path,
    redeemed: &RedeemedNodeEnrollment,
) -> anyhow::Result<()> {
    config::save_node_registration(data_dir, &redeemed.network_id, &redeemed.node_name)?;
    Ok(())
}

pub(crate) fn nodes_have_multiple_networks(nodes: &[Node]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    for node in nodes {
        let network = node.network_id.trim();
        if network.is_empty() {
            continue;
        }
        seen.insert(network);
        if seen.len() > 1 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod account_state_tests {
    use super::*;

    #[test]
    fn an_account_in_no_organization_is_told_what_to_run_in_one_wording() {
        // #4592: `cw org list`, a cloud `cw create` and `cw ls` share it.
        assert_eq!(
            format_org_list_text(&[], None),
            "You're not in an organization yet.\n\n→ cw org create NAME, or `cw org invitations` to accept an invitation\n"
        );
        assert_eq!(
            format_no_organization(crate::output::Style::new(
                false,
                crate::output::Charset::Ascii
            )),
            "You're not in an organization yet.\n\n-> cw org create NAME, or `cw org invitations` to accept an invitation\n"
        );
        let error = no_organizations_found().context("create app");
        assert!(is_no_organization(&error));
        assert_eq!(
            format!("{:#}", no_organizations_found()),
            "you're not in an organization yet; create one with `cw org create NAME`, or accept an invitation with `cw org invitations`"
        );
        assert!(!is_no_organization(&anyhow::anyhow!(
            "no organizations found"
        )));
        assert_eq!(
            format_not_signed_in(crate::output::Style::new(
                false,
                crate::output::Charset::Unicode
            )),
            "Not signed in.\n\n→ cw login\n"
        );
    }
}

#[cfg(test)]
mod removal_tests {
    use super::*;

    #[test]
    fn rm_asks_at_a_terminal_and_refuses_without_one_unless_yes() {
        use RemovalConfirmation::*;
        // (yes, json, terminal)
        assert_eq!(removal_confirmation(false, false, true), Ask);
        assert_eq!(removal_confirmation(true, false, true), Proceed);
        assert_eq!(removal_confirmation(false, false, false), Refuse);
        assert_eq!(
            removal_confirmation(false, true, true),
            Refuse,
            "JSON never asks"
        );
        assert_eq!(removal_confirmation(true, true, false), Proceed);
        assert_eq!(
            removal_question("app", "local VM"),
            "Remove app (local VM) and everything on its disk?"
        );
        assert_eq!(
            removal_refusal("app", false),
            "app was not removed: `cw rm` asks first, and there is no terminal to ask at; add `--yes` to remove it"
        );
        assert_eq!(
            removal_refusal("app", true),
            "app was not removed: `cw rm --output json` never asks; add `--yes` to remove it"
        );
    }

    /// docs/dev/CLI-PARITY.md, L7: without a terminal, `prune` and `nuke`
    /// refuse at once and name `--yes`, and never read piped input. Test
    /// processes have no terminal on stdin.
    #[test]
    fn prune_and_nuke_without_a_terminal_refuse_and_name_yes() {
        use std::io::IsTerminal as _;
        if std::io::stdin().is_terminal() {
            return;
        }
        for (command, refused) in [
            (
                BulkDeletion::Prune,
                "nothing was pruned: `cw prune` asks first, and there is no terminal to ask at; add `--yes` to prune",
            ),
            (
                BulkDeletion::Nuke,
                "nothing was nuked: `cw nuke` asks first, and there is no terminal to ask at; add `--yes` to nuke",
            ),
        ] {
            let error =
                confirm_bulk_deletion(command, "Delete 2 environments?", false).unwrap_err();
            assert_eq!(error.to_string(), refused);
            let error =
                confirm_bulk_deletion_typed(command, "nuke 2 environments", false).unwrap_err();
            assert_eq!(error.to_string(), refused);
            assert!(confirm_bulk_deletion(command, "Delete 2 environments?", true).unwrap());
            assert!(confirm_bulk_deletion_typed(command, "nuke 2 environments", true).unwrap());
        }
    }
}
