//! `cw info`'s text and the labels it and the lists share.

use super::*;

mod restart;
pub(crate) use restart::UnplannedRestart;

/// `cw info`'s Type line, and the Host line of an environment on a host.
fn type_lines(environment: &Environment) -> String {
    let mut lines = format!("{:<14} {}\n", "Type:", env_type_label(environment));
    if let Some(host) = &environment.host {
        lines.push_str(&format!(
            "{:<14} {} ({})\n",
            "Host:",
            super::progress::terminal_text(&host.name),
            host.id
        ));
    }
    lines
}

pub(crate) fn format_env_info_text(environment: &Environment) -> String {
    let now = time::OffsetDateTime::now_utc();
    format_env_info_text_at(
        environment,
        now,
        crate::time_util::local_offset_at(now.unix_timestamp()),
    )
}

/// [`format_env_info_text`] with the time an unplanned restart's age is
/// measured from, and the offset its time is shown in.
pub(crate) fn format_env_info_text_at(
    environment: &Environment,
    now: time::OffsetDateTime,
    zone: time::UtcOffset,
) -> String {
    let mut output = String::new();
    output.push_str(&format!("{:<14} {}\n", "ID:", environment.id));
    output.push_str(&format!(
        "{:<14} {}\n",
        "Name:",
        environment
            .name
            .as_deref()
            .and_then(trimmed_str)
            .unwrap_or("--")
    ));
    output.push_str(&type_lines(environment));
    if let Some(region) = environment.region.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("{:<14} {region}\n", "Region:"));
    }
    output.push_str(&format!(
        "{:<14} {}\n",
        "State:",
        env_state_label(environment)
    ));
    if let Some(wait_stage) = environment.wait_stage.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("{:<14} {wait_stage}\n", "WaitStage:"));
    }
    if let Some(wait_reason) = environment.wait_reason.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("{:<14} {wait_reason}\n", "WaitReason:"));
    }
    output.push_str(&format!(
        "{:<14} {}\n",
        "DesiredState:",
        trimmed_str(&environment.desired_state).unwrap_or("--")
    ));
    output.push_str(&format!(
        "{:<14} {}\n",
        "PresetID:",
        trimmed_str(&environment.preset_id).unwrap_or("--")
    ));
    output.push_str(&format!(
        "{:<14} {}\n",
        "Labels:",
        super::super::labels::labels_text(&environment.labels)
    ));
    if let Some(network) = environment.network.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("{:<14} {}\n", "Network:", network));
    }
    if let Some(summary) = environment
        .tailscale
        .as_deref()
        .and_then(crate::commands::tailscale::env_info_tailscale_summary)
    {
        output.push_str(&format!("{:<14} {summary}\n", "Tailscale:"));
    }
    if let Some(policy) = &environment.network_policy {
        output.push_str(&format!("{:<14} {}\n", "NetworkPolicy:", policy.summary()));
        // An explicit `open` allows every TCP port since #3997.
        if let Some(widened) = super::policy_notice::open_widening_notice(&policy.reference) {
            output.push_str(&format!("{:<14} {widened}\n", "Notice:"));
        }
    }
    if let Some(egress) = egress_label(environment) {
        output.push_str(&format!("{:<14} {egress}\n", "Egress:"));
    }
    // Not enforced, refused, or nothing confirms it: say so in a sentence.
    if let Some(notice) = environment
        .network_policy
        .as_ref()
        .filter(|policy| {
            matches!(
                policy.enforcement.as_str(),
                "not_enforced" | "unconfirmed" | "failed_closed"
            )
        })
        .and_then(super::policy_notice::enforcement_notice)
    {
        output.push_str(&format!("{:<14} {notice}\n", "Notice:"));
    }
    if environment.dedicated_cpu {
        output.push_str(&format!(
            "CPU:           {}m (reserved)\n",
            environment.cpu_millicores
        ));
    } else {
        output.push_str(&format!("CPU:           {}m\n", environment.cpu_millicores));
    }
    output.push_str(&format!(
        "Isolation:     {}\n",
        trimmed_str(&environment.isolation_tier).unwrap_or("standard")
    ));
    output.push_str(&format!("Memory:        {}MB\n", environment.memory_mb));
    output.push_str(&format!("Disk:          {}GB\n", environment.disk_gb));
    if let Some(cache_scope) = environment.cache_scope.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("CacheScope:    {cache_scope}\n"));
    }
    output.push_str(&format!(
        "CreatedBy:     {}\n",
        trimmed_str(&environment.created_by).unwrap_or("--")
    ));
    output.push_str(&format!(
        "CreatedAt:     {}\n",
        trimmed_str(&environment.created_at).unwrap_or("--")
    ));
    if let Some(started_at) = environment.started_at.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("StartedAt:     {started_at}\n"));
    }
    if let Some(restarted) = restart::info_value(environment, now, zone) {
        output.push_str(&format!("Restarted:     {restarted}\n"));
    }
    if let Some(stopped_at) = environment.stopped_at.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("StoppedAt:     {stopped_at}\n"));
    }
    if let Some(hibernated_at) = environment.hibernated_at.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("HibernatedAt:  {hibernated_at}\n"));
    }
    if let Some(hibernate_reason) = environment
        .hibernate_reason
        .as_deref()
        .and_then(trimmed_str)
    {
        output.push_str(&format!("HibernateReason: {hibernate_reason}\n"));
    }
    if let Some(notice) = super::idle_hibernate::hibernated_notice(environment) {
        output.push_str(&format!("Notice:        {notice}\n"));
    }
    if let Some(fallback) = environment
        .hibernate_fallback_reason
        .as_deref()
        .and_then(trimmed_str)
    {
        output.push_str(&format!(
            "Notice:        {}\n",
            super::idle_hibernate::fallback_notice(fallback)
        ));
    }
    if let Some(stop_reason) = environment.stop_reason.as_deref() {
        output.push_str(&format!("StopReason:    {stop_reason}\n"));
    }
    if environment.stop_reason.as_deref() == Some("idle") && !environment.hibernated() {
        let name = environment
            .name
            .as_deref()
            .and_then(trimmed_str)
            .unwrap_or(&environment.id);
        output.push_str(&format!(
            "Notice:        {}\n",
            codewire_project::idle_stop_notice(name, environment.idle_stop_seconds)
        ));
    }
    if environment.stop_reason.as_deref() == Some("suspended") && !environment.hibernated() {
        output.push_str(
            "Notice:        Stopped because the organization or creator account was suspended. Files are kept.\n",
        );
    }
    // Only a cloud sandbox stops, suspends, or hibernates itself for being idle (#3384, #5529, #6647).
    if environment.environment_type == "sandbox" {
        let unenforced = super::idle_stop::unenforced_note(environment).is_some();
        output.push_str(&format!(
            "IdleStop:      {}{}\n",
            codewire_project::format_idle_stop(environment.idle_stop_seconds),
            if unenforced {
                " (not enforced on this server)"
            } else {
                ""
            }
        ));
        output.push_str(&super::idle_suspend::info_line(environment));
        output.push_str(&super::idle_hibernate::info_line(environment));
    }
    if let Some(shutdown_at) = environment.shutdown_at.as_deref().and_then(trimmed_str) {
        output.push_str(&format!("ShutdownAt:    {shutdown_at}\n"));
    }
    if let Some(ttl_seconds) = environment.ttl_seconds {
        output.push_str(&format!("TTL:           {ttl_seconds}s\n"));
    }
    if let Some(error_reason) = environment.error_reason.as_deref().and_then(trimmed_str) {
        // A runtime being replaced, or running again after a failure, is a
        // notice, not a current fault.
        let label = if matches!(
            environment.error_code.as_deref(),
            Some("sandbox_replacing" | "sandbox_restarted")
        ) {
            "Notice:        "
        } else {
            "ErrorReason:   "
        };
        output.push_str(&format!("{label}{error_reason}\n"));
    }
    output.push_str(&lifecycle::recoverable_line(environment));
    output.push_str(&format!(
        "TotalRunning:  {}s\n",
        environment.total_running_seconds
    ));
    if environment.protected {
        output.push_str(&format!("{:<14} yes\n", "Protected:"));
    }
    if let Some(deleting_at) = environment
        .deletion_grace_until
        .as_deref()
        .and_then(trimmed_str)
    {
        output.push_str(&format!("{:<14} {}\n", "DeletingAt:", deleting_at));
    }
    output
}

pub(crate) fn env_type_label(environment: &Environment) -> &str {
    trimmed_str(&environment.environment_type).unwrap_or("--")
}

pub(crate) fn env_state_label(environment: &Environment) -> &str {
    if environment
        .deletion_grace_until
        .as_deref()
        .and_then(trimmed_str)
        .is_some()
        && !matches!(environment.state.as_str(), "destroyed" | "destroying")
    {
        return "deleting";
    }
    if environment.failed_create() {
        return "failed";
    }
    if environment.suspended() {
        return "suspended";
    }
    if environment.hibernated() {
        return "hibernated";
    }
    trimmed_str(&environment.state).unwrap_or("--")
}

/// The hosted egress status in words; the codes are under `--output json`.
pub(crate) fn egress_label(environment: &Environment) -> Option<String> {
    let label = match environment.egress_enforcement.as_deref()? {
        "not_enforced" => "not enforced".to_owned(),
        "unconfirmed" => {
            if env_state_label(environment) == "running" {
                "unavailable (enforcement unconfirmed)".to_owned()
            } else {
                "unconfirmed".to_owned()
            }
        }
        "enforced" => "enforced".to_owned(),
        "enforcing" => "applying the selected policy".to_owned(),
        "failed_closed" => match environment.egress_failure.as_deref() {
            Some("self_check_failed") => "blocked: its egress self-check failed".to_owned(),
            Some("policy_digest_mismatch") => {
                "blocked: its policy could not be confirmed".to_owned()
            }
            Some("lockdown_not_applied") => {
                "blocked: the platform's egress lockdown is not in place".to_owned()
            }
            Some(code) => format!("blocked ({code})"),
            None => "blocked".to_owned(),
        },
        other => other.to_owned(),
    };
    Some(label)
}

pub(crate) fn env_created_label(environment: &Environment) -> &str {
    trimmed_str(&environment.created_at).unwrap_or("--")
}

/// `cw info` for a cloud environment.
pub(super) async fn platform_info(
    globals: &Globals,
    environment_client: &EnvironmentClient,
    org_id: &str,
    args: EnvInfoArgs,
) -> anyhow::Result<()> {
    let env_ref = args.environment.as_deref().unwrap_or("self");
    let environment_id = resolve_environment_id(environment_client, org_id, env_ref).await?;
    let environment = match environment_client
        .get_environment(org_id, &environment_id)
        .await
    {
        Ok(environment) => environment,
        Err(error)
            if error
                .chain()
                .find_map(|cause| cause.downcast_ref::<codewire_client::ClientError>())
                .is_some_and(|client_error| {
                    client_error.code() == codewire_client::ErrorCode::NotFound
                }) =>
        {
            return Err(super::super::lifecycle_output::no_cloud_environment(
                env_ref,
            ));
        }
        Err(error) => return Err(error).context("get environment"),
    };
    let sandbox_socket = crate::sandbox_api_client::discover_sandbox_api_socket(&OsEnv).is_some()
        && config::Env::var(&OsEnv, config::CODEWIRE_API_KEY_ENV).is_none();
    // Managed conversations are read only while it runs and isn't suspended (#2982).
    #[cfg(unix)]
    let attention = if !sandbox_socket && idle_suspend::awake(&environment) {
        Some(
            super::super::sessions::agents::managed_attention(
                globals,
                super::super::sessions::agents::AttentionEnvironment::Platform {
                    id: environment_id.clone(),
                    name: environment.name.clone(),
                },
            )
            .await,
        )
    } else {
        None
    };
    #[cfg(not(unix))]
    let attention: Option<()> = None;
    // Only text says what was refused; JSON reads `cw --cloud policy log`.
    let refused = match args.output {
        OutputFormat::Text if !sandbox_socket => {
            super::super::policy::refusal_info_line(
                globals,
                org_id,
                &environment_id,
                environment.name.as_deref().unwrap_or(env_ref),
            )
            .await
        }
        _ => None,
    };
    print_env_info(
        &environment,
        args.output,
        attention.as_ref(),
        refused.as_deref(),
    )?;
    Ok(())
}

/// `cw info` for a cloud environment and, while it runs, its managed
/// conversations that need attention (#2982). The JSON gains
/// `agents_attention` only when one does.
#[cfg(unix)]
pub(crate) fn print_env_info(
    environment: &Environment,
    output: OutputFormat,
    attention: Option<&super::super::sessions::agents::ManagedAttentionReport>,
    refused: Option<&str>,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            let mut value = serde_json::to_value(environment)?;
            if let Some(entries) =
                attention.and_then(super::super::sessions::agents::managed_attention_json)
            {
                value["agents_attention"] = entries;
            }
            println!("{}", serde_json::to_string_pretty(&value)?)
        }
        OutputFormat::Text => {
            let mut text = format_env_info_text(environment);
            if let Some(refused) = refused {
                text.push_str(refused);
            }
            for row in attention
                .map(super::super::sessions::agents::managed_attention_rows)
                .unwrap_or_default()
            {
                text.push_str(&format!("{:<14} {row}\n", "Attention:"));
            }
            print!("{text}")
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn print_env_info(
    environment: &Environment,
    output: OutputFormat,
    _attention: Option<&()>,
    refused: Option<&str>,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            let value = serde_json::to_value(environment)?;
            println!("{}", serde_json::to_string_pretty(&value)?)
        }
        OutputFormat::Text => {
            let mut text = format_env_info_text(environment);
            if let Some(refused) = refused {
                text.push_str(refused);
            }
            print!("{text}")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_env_info_text_shows_live_wait_stage_and_reason_when_present() {
        let mut env = Environment {
            id: "env_test".into(),
            environment_type: "sandbox".into(),
            state: "creating".into(),
            desired_state: "started".into(),
            wait_stage: Some("waiting_for_capacity".into()),
            wait_reason: Some("Waiting for compute capacity".into()),
            ..Default::default()
        };
        let text = format_env_info_text(&env);
        assert!(text.contains("State:         creating\n"), "{text}");
        assert!(
            text.contains("WaitStage:     waiting_for_capacity\n"),
            "{text}"
        );
        assert!(
            text.contains("WaitReason:    Waiting for compute capacity\n"),
            "{text}"
        );

        env.state = "running".into();
        env.wait_stage = None;
        env.wait_reason = None;
        let running_text = format_env_info_text(&env);
        assert!(!running_text.contains("WaitStage:"), "{running_text}");
        assert!(!running_text.contains("WaitReason:"), "{running_text}");
    }
}
