//! Single-message managed record reconciliation, atomic PostgreSQL settlement,
//! and reply-to-inbox delivery (`MeshPeerService`, #7478).

use std::time::{Duration, Instant};

use codewire_proto::codewire::v1 as proto;
use codewire_server_core::AppResult;
use codewire_server_core::auth::AuthUser;
use uuid::Uuid;

use super::host_managed::{
    is_host_placed_environment, notify_host_sender, read_single_host_managed_message_record,
};
use super::local_peers::notify_local_sender;
use super::messages::{MeshMessageRow, fetch_mesh_message_row};
use super::{
    ManagedRecordState, format_mesh_reply_notification, is_running_environment_state,
    is_terminal_state, managed_driver_id,
};
use crate::api::{ApiState, platform_agents};
use crate::workspace_binding::{MeshReplyNotifier, MeshReplyTarget};

const MANAGED_WATCH_FAST_POLL: Duration = Duration::from_millis(500);
const MANAGED_WATCH_STEADY_POLL: Duration = Duration::from_secs(2);
const MANAGED_WATCH_FAST_TICKS: u32 = 20;
const MANAGED_WATCH_MAX_DURATION: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ParsedManagedMessageRecord {
    pub(super) state: Option<ManagedRecordState>,
    pub(super) reply_text: String,
    pub(super) error_reason: String,
}

/// Decodes one `MessageRecord` from `platform_agents::read(..., Message)`'s
/// `{"record": MessageRecord, "session": ...}` JSON payload.
pub(super) fn parse_single_managed_record(
    record_json: &[u8],
) -> Option<ParsedManagedMessageRecord> {
    let val = serde_json::from_slice::<serde_json::Value>(record_json).ok()?;
    let record = val.get("record").unwrap_or(&val);
    if !record.is_object() {
        return None;
    }
    let state = record
        .get("state")
        .and_then(serde_json::Value::as_str)
        .and_then(ManagedRecordState::parse);
    let reply_text = record
        .get("result")
        .or_else(|| record.get("reply_text"))
        .or_else(|| record.get("reply"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let error_reason = record
        .get("error")
        .or_else(|| record.get("error_reason"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    Some(ParsedManagedMessageRecord {
        state,
        reply_text,
        error_reason,
    })
}

/// Reads ONLY the single `message_id` record from the target daemon's private
/// message journal (single-message read isolation).
pub(super) async fn read_single_managed_message_record(
    state: &ApiState,
    user: &AuthUser,
    row: &MeshMessageRow,
) -> Option<ParsedManagedMessageRecord> {
    if row.to_peer_is_host {
        return read_single_host_managed_message_record(state, user, row).await;
    }
    let info = platform_agents::info(
        state,
        user,
        &proto::GetEnvironmentAgentInfoRequest {
            org_id: row.org_id.clone(),
            environment_id: row.to_peer_id.clone(),
            ..Default::default()
        },
    )
    .await
    .ok()?;
    let scope = info.scope.into_option()?;
    let listed = platform_agents::list(
        state,
        user,
        &proto::ListEnvironmentAgentsRequest {
            org_id: row.org_id.clone(),
            environment_id: row.to_peer_id.clone(),
            expected_scope: Some(scope.clone()).into(),
            ..Default::default()
        },
    )
    .await
    .ok()?;
    let session = listed
        .sessions
        .iter()
        .find(|s| s.session_id == row.to_session_id)?;
    let read_resp = platform_agents::read(
        state,
        user,
        &proto::ReadEnvironmentAgentRequest {
            org_id: row.org_id.clone(),
            environment_id: row.to_peer_id.clone(),
            expected_scope: Some(scope).into(),
            session_id: session.session_id.clone(),
            driver_id: managed_driver_id(&session.session_id),
            expected_launch_generation: session.launch_generation,
            kind: proto::EnvironmentAgentRecordKind::Message.into(),
            message_id: row.message_id.clone(),
            ..Default::default()
        },
    )
    .await
    .ok()?;
    parse_single_managed_record(&read_resp.record_json)
}

/// Atomically settles `(message_id, to_peer_id)` in `mesh_agent_messages` using
/// the same `reply_delivered_at` row lock and `pg_notify` channel as
/// `PgBindingStore::settle_mesh_message`, guaranteeing at-most-once sender
/// inbox notification across concurrent watchers and `DeliverMeshReply`.
pub(super) async fn settle_mesh_message_in_pool(
    pool: &sqlx::PgPool,
    message_id: &str,
    to_peer_id: &str,
    terminal_state: ManagedRecordState,
) -> AppResult<Option<MeshReplyTarget>> {
    if !terminal_state.is_terminal() {
        return Ok(None);
    }
    let mut tx = pool.begin().await?;
    #[derive(sqlx::FromRow)]
    struct SettlementRow {
        org_id: String,
        from_peer_id: String,
        from_peer_creator_user_id: String,
        to_peer_id: String,
        to_peer_name: String,
        to_session_id: String,
        notify_sender_session: String,
        already_delivered: bool,
    }
    let row: Option<SettlementRow> = sqlx::query_as(
        r#"SELECT m.org_id,
                  COALESCE(m.from_peer_id, '') AS from_peer_id,
                  COALESCE(ef.created_by, m.from_user_id) AS from_peer_creator_user_id,
                  m.to_peer_id,
                  COALESCE(NULLIF(m.to_peer_name, ''), ma_to.node_name, et.name, m.to_peer_id) AS to_peer_name,
                  m.to_session_id,
                  m.notify_sender_session,
                  (m.reply_delivered_at IS NOT NULL) AS already_delivered
             FROM mesh_agent_messages m
             LEFT JOIN environments ef ON ef.id = m.from_peer_id
             JOIN environments et ON et.id = m.to_peer_id
             LEFT JOIN environment_mesh_attachments ma_to ON ma_to.environment_id = m.to_peer_id
            WHERE m.message_id = $1
              AND m.to_peer_id = $2
            FOR UPDATE OF m"#,
    )
    .bind(message_id)
    .bind(to_peer_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if !row.already_delivered {
        sqlx::query(
            r#"UPDATE mesh_agent_messages
                  SET state = $3,
                      settled_at = COALESCE(settled_at, NOW()),
                      reply_delivered_at = CASE
                          WHEN from_peer_id IS NOT NULL THEN NOW()
                          ELSE reply_delivered_at
                      END
                WHERE message_id = $1
                  AND to_peer_id = $2"#,
        )
        .bind(message_id)
        .bind(to_peer_id)
        .bind(terminal_state.as_db_str())
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT pg_notify('mesh_agent_messages', $1)")
            .bind(message_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(Some(MeshReplyTarget {
        message_id: message_id.to_owned(),
        org_id: row.org_id,
        from_peer_id: row.from_peer_id,
        from_peer_creator_user_id: row.from_peer_creator_user_id,
        to_peer_id: row.to_peer_id,
        to_peer_name: row.to_peer_name,
        to_session_id: row.to_session_id,
        notify_sender_session: (!row.notify_sender_session.is_empty())
            .then_some(row.notify_sender_session),
        already_delivered: row.already_delivered,
    }))
}

pub(super) async fn settle_and_notify_managed_reply(
    state: &ApiState,
    message_id: &str,
    to_peer_id: &str,
    terminal_state: ManagedRecordState,
    reply_text: &str,
    error_reason: &str,
) {
    let Ok(Some(target)) =
        settle_mesh_message_in_pool(&state.pool, message_id, to_peer_id, terminal_state).await
    else {
        return;
    };
    if !target.already_delivered && target.notify_sender_session.is_some() {
        let notifier = OrchestrationMeshReplyNotifier::new(state.clone());
        // Sender inbox delivery is bounded so a slow/stopped sender never wedges settlement.
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            notifier.notify_sender(
                &target,
                terminal_state.as_db_str(),
                reply_text,
                error_reason,
            ),
        )
        .await;
    }
}

/// Reconciles a `"managed"` `mesh_agent_messages` row against the target
/// daemon's single `MessageRecord`, settling and notifying the sender inbox
/// once if the turn has finished, and returns `(reply_text, error_reason)`.
pub(super) async fn reconcile_managed_mesh_message(
    state: &ApiState,
    user: &AuthUser,
    row: &mut MeshMessageRow,
) -> (String, String) {
    let Some(parsed) = read_single_managed_message_record(state, user, row).await else {
        return (String::new(), String::new());
    };
    let needs_local_delivery = row.reply_delivered_at.is_none()
        && row.from_peer_id.is_none()
        && !row.notify_sender_session.is_empty();
    if !is_terminal_state(&row.state) || needs_local_delivery {
        match parsed.state {
            Some(ManagedRecordState::Running)
                if ManagedRecordState::parse(&row.state) == Some(ManagedRecordState::Accepted) =>
            {
                // Best-effort transition from accepted -> running while the turn executes.
                let _ = sqlx::query(
                    "UPDATE mesh_agent_messages SET state = 'running' \
                     WHERE message_id = $1 AND state = 'accepted'",
                )
                .bind(&row.message_id)
                .execute(&state.pool)
                .await;
                row.state = ManagedRecordState::Running.as_db_str().to_owned();
            }
            Some(terminal) if terminal.is_terminal() => {
                settle_and_notify_managed_reply(
                    state,
                    &row.message_id,
                    &row.to_peer_id,
                    terminal,
                    &parsed.reply_text,
                    &parsed.error_reason,
                )
                .await;
                if let Ok(Some(updated)) =
                    fetch_mesh_message_row(&state.pool, &row.message_id).await
                {
                    *row = updated;
                } else {
                    row.state = terminal.as_db_str().to_owned();
                    row.settled_at = Some(time::OffsetDateTime::now_utc());
                }
            }
            _ => {}
        }
    }
    (parsed.reply_text, parsed.error_reason)
}

/// Spawns a bounded background watcher for a newly dispatched `"managed"` Mesh
/// message so fire-and-forget `cw msg` settles `mesh_agent_messages` and
/// delivers the settled reply into `notify_sender_session`'s inbox without
/// requiring the caller to block in `cw wait --message`.
pub(super) fn spawn_managed_settlement_watcher(
    state: ApiState,
    caller_user: AuthUser,
    message_id: String,
    to_peer_id: String,
) {
    drop(tokio::spawn(async move {
        let deadline = Instant::now() + MANAGED_WATCH_MAX_DURATION;
        let mut ticks: u32 = 0;
        while Instant::now() < deadline {
            let delay = if ticks < MANAGED_WATCH_FAST_TICKS {
                MANAGED_WATCH_FAST_POLL
            } else {
                MANAGED_WATCH_STEADY_POLL
            };
            ticks = ticks.saturating_add(1);
            tokio::time::sleep(delay).await;

            let Ok(Some(mut row)) = fetch_mesh_message_row(&state.pool, &message_id).await else {
                break;
            };
            let settled_and_delivered = is_terminal_state(&row.state)
                && (row.reply_delivered_at.is_some()
                    || row.from_peer_id.is_some()
                    || row.notify_sender_session.is_empty());
            if settled_and_delivered {
                break;
            }
            let _ = reconcile_managed_mesh_message(&state, &caller_user, &mut row).await;
            let settled_after = is_terminal_state(&row.state)
                && (row.reply_delivered_at.is_some()
                    || row.from_peer_id.is_some()
                    || row.notify_sender_session.is_empty());
            if settled_after {
                break;
            }

            let target_state: Option<String> = sqlx::query_scalar(
                "SELECT state FROM environments WHERE id = $1 AND destroyed_at IS NULL",
            )
            .bind(&to_peer_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
            if !target_state
                .as_deref()
                .is_some_and(is_running_environment_state)
            {
                settle_and_notify_managed_reply(
                    &state,
                    &message_id,
                    &to_peer_id,
                    ManagedRecordState::Unknown,
                    "",
                    "target peer stopped before managed turn settled",
                )
                .await;
                break;
            }
        }
    }));
}

/// Delivers settled Mesh replies back into the originating peer's
/// `notify_sender_session` inbox when settled by the turn watcher or
/// `DeliverMeshReply` on `:8087`.
pub struct OrchestrationMeshReplyNotifier {
    state: ApiState,
}

impl OrchestrationMeshReplyNotifier {
    pub fn new(state: ApiState) -> Self {
        Self { state }
    }
}

#[async_trait::async_trait]
impl MeshReplyNotifier for OrchestrationMeshReplyNotifier {
    async fn notify_sender(
        &self,
        target: &MeshReplyTarget,
        terminal_state: &str,
        reply_text: &str,
        error_reason: &str,
    ) {
        let Some(notify_session) = target.notify_sender_session.as_deref() else {
            return;
        };
        if let Some(from_local_peer_id) = self
            .state
            .local_mesh_peers
            .local_sender_for_message(&target.message_id)
        {
            let claimed = sqlx::query(
                "UPDATE mesh_agent_messages SET reply_delivered_at = NOW() \
                 WHERE message_id = $1 AND reply_delivered_at IS NULL",
            )
            .bind(&target.message_id)
            .execute(&self.state.pool)
            .await
            .map(|res| res.rows_affected() == 1)
            .unwrap_or(false);
            if !claimed {
                return;
            }
            notify_local_sender(
                &self.state,
                &from_local_peer_id,
                target,
                terminal_state,
                reply_text,
                error_reason,
            )
            .await;
            return;
        }
        if target.from_peer_id.is_empty() {
            return;
        }
        let user = AuthUser {
            user_id: target.from_peer_creator_user_id.clone(),
            org_id: Some(target.org_id.clone()),
            is_admin: false,
            via_api_key: true,
        };
        let framed =
            format_mesh_reply_notification(target, terminal_state, reply_text, error_reason);
        if is_host_placed_environment(&self.state.pool, &target.org_id, &target.from_peer_id)
            .await
            .unwrap_or(false)
        {
            if let Err(err) =
                notify_host_sender(&self.state, &user, target, notify_session, &framed).await
            {
                tracing::warn!(
                    message_id = %target.message_id,
                    from_peer_id = %target.from_peer_id,
                    error = %err,
                    "failed to deliver Mesh reply notification to BYOM host sender inbox"
                );
            }
            return;
        }
        let Ok(info) = platform_agents::info(
            &self.state,
            &user,
            &proto::GetEnvironmentAgentInfoRequest {
                org_id: target.org_id.clone(),
                environment_id: target.from_peer_id.clone(),
                ..Default::default()
            },
        )
        .await
        else {
            return;
        };
        let Some(scope) = info.scope.into_option() else {
            return;
        };
        let Ok(listed) = platform_agents::list(
            &self.state,
            &user,
            &proto::ListEnvironmentAgentsRequest {
                org_id: target.org_id.clone(),
                environment_id: target.from_peer_id.clone(),
                expected_scope: Some(scope.clone()).into(),
                ..Default::default()
            },
        )
        .await
        else {
            return;
        };
        let Some(session) = listed
            .sessions
            .iter()
            .find(|s| s.session_id == notify_session || s.name == notify_session)
        else {
            return;
        };
        let req = proto::MutateEnvironmentAgentRequest {
            org_id: target.org_id.clone(),
            environment_id: target.from_peer_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            expected_scope: Some(scope).into(),
            operation: Some(proto::mutate_environment_agent_request::Operation::Control(
                Box::new(proto::EnvironmentAgentControl {
                    action: proto::EnvironmentAgentAction::Message.into(),
                    session_id: session.session_id.clone(),
                    driver_id: managed_driver_id(&session.session_id),
                    expected_launch_generation: session.launch_generation,
                    text: framed,
                    ..Default::default()
                }),
            )),
            ..Default::default()
        };
        if let Err(err) = platform_agents::mutate(self.state.clone(), user, req).await {
            tracing::warn!(
                message_id = %target.message_id,
                from_peer_id = %target.from_peer_id,
                error = %err,
                "failed to deliver Mesh reply notification to sender inbox"
            );
        }
    }
}
