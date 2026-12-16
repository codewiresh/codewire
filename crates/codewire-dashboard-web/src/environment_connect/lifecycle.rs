//! Hosted Sandbox sleep lifecycle RPCs: suspend, resume and hibernate (#6818).

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    ForkEnvironmentRequest, HibernateEnvironmentRequest, ResumeEnvironmentRequest,
    SuspendEnvironmentRequest,
};
use connectrpc::ConnectError;

use super::environment_client;
use crate::state::AppState;

/// Creates a live forked `standard` Sandbox cloned directly from a running or
/// suspended `standard` Sandbox without leaving behind a named snapshot (#6819).
pub(crate) async fn fork_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    source_environment_id: String,
    name: Option<String>,
) -> Result<String, ConnectError> {
    let expected_org = org_id.clone();
    let response = environment_client(state, cookie)
        .fork_environment(ForkEnvironmentRequest {
            org_id,
            source_environment_id,
            name: name.filter(|value| !value.is_empty()),
            request_id: uuid::Uuid::new_v4().simple().to_string(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let environment = response
        .environment
        .into_option()
        .ok_or_else(|| ConnectError::internal("environment fork omitted its environment"))?;
    if crate::environment_source_forms::exact_id(&environment.id).is_err()
        || environment.org_id != expected_org
    {
        return Err(ConnectError::internal(
            "environment fork returned an invalid environment identity",
        ));
    }
    Ok(environment.id)
}

pub(crate) async fn suspend_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
) -> Result<(), ConnectError> {
    environment_client(state, cookie)
        .suspend_environment(SuspendEnvironmentRequest {
            org_id,
            environment_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn resume_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
) -> Result<String, ConnectError> {
    let response = environment_client(state, cookie)
        .resume_environment(ResumeEnvironmentRequest {
            org_id,
            environment_id,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.status)
}

pub(crate) async fn hibernate_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
) -> Result<(), ConnectError> {
    environment_client(state, cookie)
        .hibernate_environment(HibernateEnvironmentRequest {
            org_id,
            environment_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) fn stop_reason_name(raw: &str) -> &'static str {
    match raw {
        "idle" => "idle",
        "credit" => "credit",
        "suspended" => "suspended",
        "hibernate_user" => "hibernate_user",
        "hibernate_idle" => "hibernate_idle",
        "hibernate_maintenance" => "hibernate_maintenance",
        _ => "",
    }
}

pub(crate) fn is_hibernate_stop_reason(reason: &str) -> bool {
    matches!(
        reason,
        "hibernate_user" | "hibernate_idle" | "hibernate_maintenance"
    )
}

pub(crate) fn is_stopping_like(state: &str, desired_state: &str) -> bool {
    state == "stopping" || (state == "running" && desired_state == "stopped")
}

pub(crate) fn is_hibernating(row: &crate::view::EnvironmentRow) -> bool {
    is_stopping_like(row.state, row.desired_state) && is_hibernate_stop_reason(row.stop_reason)
}

pub(crate) fn is_stopping_transition(row: &crate::view::EnvironmentRow) -> bool {
    is_stopping_like(row.state, row.desired_state) && !is_hibernate_stop_reason(row.stop_reason)
}

pub(crate) fn is_waking(row: &crate::view::EnvironmentRow) -> bool {
    !row.hibernated_at.is_empty()
        && (row.state == "starting" || (row.state == "stopped" && row.desired_state == "started"))
}

pub(crate) fn state_label(row: &crate::view::EnvironmentRow) -> &'static str {
    if is_hibernating(row) {
        return "hibernating";
    }
    if row.hibernated {
        return "hibernated";
    }
    if is_stopping_transition(row) {
        return "stopping";
    }
    if row.suspended {
        return "suspended";
    }
    match row.state {
        "destroying" => "deleting…",
        "destroyed" => "deleted",
        "stopped" if row.stop_reason == "credit" => "stopped (credit)",
        state => state,
    }
}

pub(crate) fn sleep_overlay_mode(row: &crate::view::EnvironmentRow) -> &'static str {
    if row.deletion_started() {
        return "";
    }
    if is_hibernating(row) {
        return "hibernating";
    }
    if row.hibernated {
        return "hibernated";
    }
    if row.suspended {
        return "suspended";
    }
    ""
}

pub(crate) fn hibernated_meta(row: &crate::view::EnvironmentRow) -> String {
    let when = if row.hibernated_at.is_empty() {
        String::new()
    } else {
        format!(" {}", row.hibernated_at)
    };
    if row.hibernate_reason == "idle" && row.idle_hibernate_seconds > 0 {
        format!(
            "Hibernated after {} idle · Processes and files saved",
            codewire_project::idle_stop_words(row.idle_hibernate_seconds)
        )
    } else if row.hibernate_reason == "idle" {
        format!("Hibernated{when} after idle · Processes and files saved")
    } else if row.hibernate_reason == "maintenance" {
        format!("Hibernated{when} for node maintenance · Restores automatically")
    } else {
        format!("Hibernated{when} · Processes and files saved")
    }
}

pub(crate) fn stopped_meta(row: &crate::view::EnvironmentRow) -> String {
    let when = if row.last_event.is_empty() || row.last_event == "—" {
        String::new()
    } else {
        format!(" {}", row.last_event)
    };
    if row.stop_reason == "idle" && row.idle_stop_seconds > 0 {
        format!(
            "Stopped after {} idle · Files saved",
            codewire_project::idle_stop_words(row.idle_stop_seconds)
        )
    } else if row.stop_reason == "idle" {
        format!("Stopped{when} after idle · Files saved")
    } else if row.stop_reason == "credit" {
        format!("Stopped{when} because compute credit ran out · Files saved")
    } else if row.stop_reason == "suspended" {
        format!("Stopped{when} due to account suspension · Files saved")
    } else {
        format!("Stopped{when} · Files saved")
    }
}
