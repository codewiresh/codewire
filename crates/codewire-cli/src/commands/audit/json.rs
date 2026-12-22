//! `cw audit --output json`: the read's answer as SPEC.md "Sandbox audit
//! log" gives it and `docs/design/previews/cw-audit.txt` shows it. Each event
//! has `id`, `kind`, `action`, `first`, `last` (`null` while a session is
//! open), `count` and `actor`, and the fields of its kind beside them.

use buffa_types::Timestamp;
use chrono::DateTime;
use codewire_proto::codewire::v1::__buffa::oneof::{audit_actor, audit_event::Detail};
use codewire_proto::codewire::v1::{
    AuditEvent, AuditPlatformReason, AuditRole, AuditSize, AuditSurface, ListAuditEventsResponse,
    audit_credentials, audit_lifecycle, audit_policy_change,
};
use serde_json::{Map, Value, json};

pub(super) fn answer(answer: &ListAuditEventsResponse) -> Value {
    let environment = answer.environment.as_option().map_or(
        Value::Null,
        |environment| json!({"id": environment.id, "name": environment.name}),
    );
    let policy = answer.policy.as_option().map_or(
        Value::Null,
        |policy| json!({"name": policy.name, "revision": policy.revision}),
    );
    json!({
        "environment": environment,
        "policy": policy,
        "events": answer.events.iter().map(event).collect::<Vec<_>>(),
        "next_cursor": (!answer.next_cursor.is_empty()).then_some(&answer.next_cursor),
    })
}

fn time(timestamp: Option<&Timestamp>) -> Value {
    timestamp
        .and_then(|timestamp| DateTime::from_timestamp(timestamp.seconds, 0))
        .map_or(Value::Null, |time| {
            Value::String(time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        })
}

/// The proto name of an enum value, lower case, after its prefix:
/// `AUDIT_PLATFORM_REASON_RUNTIME_REPLACED` reads `runtime_replaced`.
fn name(debug: impl std::fmt::Debug, prefix: &str) -> String {
    format!("{debug:?}")
        .trim_start_matches(prefix)
        .to_ascii_lowercase()
}

fn event(event: &AuditEvent) -> Value {
    let mut fields = Map::new();
    fields.insert("id".into(), json!(event.id));
    fields.insert(
        "kind".into(),
        json!(codewire_audit_text::kind_name(
            event.kind.as_known().unwrap_or_default()
        )),
    );
    let (action, detail) = detail(event.detail.as_ref());
    fields.insert("action".into(), json!(action));
    fields.insert("first".into(), time(event.first.as_option()));
    fields.insert("last".into(), time(event.last.as_option()));
    fields.insert("count".into(), json!(event.count));
    fields.insert("actor".into(), actor(event));
    fields.extend(detail);
    Value::Object(fields)
}

fn actor(event: &AuditEvent) -> Value {
    match event
        .actor
        .as_option()
        .and_then(|actor| actor.actor.as_ref())
    {
        Some(audit_actor::Actor::User(user)) => json!({
            "type": "user",
            "id": user.id,
            "email": user.email,
            "role": name(user.role.as_known().unwrap_or(AuditRole::AUDIT_ROLE_UNSPECIFIED), "AUDIT_ROLE_"),
        }),
        Some(audit_actor::Actor::ApiKey(key)) => {
            json!({"type": "api_key", "id": key.id, "name": key.name})
        }
        Some(audit_actor::Actor::Sandbox(_)) => json!({"type": "sandbox"}),
        Some(audit_actor::Actor::Platform(_)) | None => json!({"type": "platform"}),
    }
}

fn size(size: Option<&AuditSize>) -> Value {
    size.map_or(
        Value::Null,
        |size| json!({"vcpu": size.vcpu, "memory_mib": size.memory_mib}),
    )
}

/// The event's action and the fields of its kind.
fn detail(detail: Option<&Detail>) -> (String, Map<String, Value>) {
    let mut fields = Map::new();
    let action = match detail {
        Some(Detail::Access(access)) => {
            fields.insert("client_ip".into(), json!(access.client_ip));
            name(
                access
                    .surface
                    .as_known()
                    .unwrap_or(AuditSurface::AUDIT_SURFACE_UNSPECIFIED),
                "AUDIT_SURFACE_",
            )
        }
        Some(Detail::Lifecycle(lifecycle)) => {
            let reason = lifecycle
                .reason
                .as_known()
                .filter(|reason| *reason != AuditPlatformReason::AUDIT_PLATFORM_REASON_UNSPECIFIED);
            if let Some(reason) = reason {
                fields.insert(
                    "reason".into(),
                    json!(name(reason, "AUDIT_PLATFORM_REASON_")),
                );
            }
            let action = lifecycle
                .action
                .as_known()
                .unwrap_or(audit_lifecycle::Action::ACTION_UNSPECIFIED);
            match action {
                audit_lifecycle::Action::ACTION_CREATED => {
                    fields.insert("preset".into(), json!(lifecycle.preset));
                    fields.insert("from_snapshot".into(), json!(lifecycle.from_snapshot));
                    if !lifecycle.forked_from_environment.is_empty() {
                        fields.insert(
                            "forked_from_environment".into(),
                            json!(lifecycle.forked_from_environment),
                        );
                    }
                }
                audit_lifecycle::Action::ACTION_STOPPED if lifecycle.idle_stop_seconds > 0 => {
                    fields.insert(
                        "idle_stop_seconds".into(),
                        json!(lifecycle.idle_stop_seconds),
                    );
                }
                audit_lifecycle::Action::ACTION_RESIZED => {
                    fields.insert("from".into(), size(lifecycle.from.as_option()));
                    fields.insert("to".into(), size(lifecycle.to.as_option()));
                }
                audit_lifecycle::Action::ACTION_SNAPSHOT_TAKEN => {
                    fields.insert("snapshot".into(), json!(lifecycle.snapshot));
                }
                audit_lifecycle::Action::ACTION_CHECKPOINT_TAKEN => {
                    fields.insert("checkpoint".into(), json!(lifecycle.checkpoint));
                }
                audit_lifecycle::Action::ACTION_RESTORED => {
                    fields.insert("checkpoint".into(), json!(lifecycle.checkpoint));
                    if let Some(restored_live) = lifecycle.restored_live {
                        fields.insert("restored_live".into(), json!(restored_live));
                    }
                }
                _ => {}
            }
            name(action, "ACTION_")
        }
        Some(Detail::Policy(policy)) => {
            let action = policy
                .action
                .as_known()
                .unwrap_or(audit_policy_change::Action::ACTION_UNSPECIFIED);
            match action {
                audit_policy_change::Action::ACTION_SELECTED => {
                    fields.insert("from".into(), json!(policy.from));
                    fields.insert("to".into(), json!(policy.to));
                }
                audit_policy_change::Action::ACTION_EDITED => {
                    fields.insert("policy".into(), json!(policy.policy));
                    fields.insert("from_revision".into(), json!(policy.from_revision));
                    fields.insert("to_revision".into(), json!(policy.to_revision));
                    fields.insert("added".into(), json!(policy.added));
                    fields.insert("removed".into(), json!(policy.removed));
                }
                audit_policy_change::Action::ACTION_ENFORCING => {
                    fields.insert("policy".into(), json!(policy.policy));
                    fields.insert("revision".into(), json!(policy.revision));
                }
                audit_policy_change::Action::ACTION_FAILED_CLOSED => {
                    fields.insert("failure_code".into(), json!(policy.failure_code));
                }
                audit_policy_change::Action::ACTION_UNSPECIFIED => {}
            }
            name(action, "ACTION_")
        }
        Some(Detail::Refused(refusal)) => {
            let text = |value: &str| (!value.is_empty()).then(|| value.to_owned());
            fields.insert("destination".into(), json!(text(&refusal.destination)));
            fields.insert("withheld".into(), json!(refusal.withheld));
            fields.insert("address".into(), json!(text(&refusal.address)));
            fields.insert("port".into(), json!(refusal.port));
            fields.insert(
                "protocol".into(),
                json!(name(
                    refusal.protocol.as_known().unwrap_or_default(),
                    "AUDIT_PROTOCOL_"
                )),
            );
            fields.insert("reason".into(), json!(refusal.reason));
            fields.insert("source".into(), json!(refusal.source));
            fields.insert("policy".into(), json!(text(&refusal.policy)));
            fields.insert(
                "revision".into(),
                json!((!refusal.policy.is_empty()).then_some(refusal.revision)),
            );
            fields.insert(
                "allowed_since_revision".into(),
                json!(refusal.allowed_since_revision),
            );
            "refused".to_owned()
        }
        Some(Detail::RefusedOverflow(overflow)) => {
            fields.insert("subjects".into(), json!(overflow.subjects));
            fields.insert("at_least".into(), json!(overflow.at_least));
            "overflow".to_owned()
        }
        Some(Detail::RefusedDropped(_)) => "dropped".to_owned(),
        Some(Detail::Credentials(credentials)) => {
            let action = credentials
                .action
                .as_known()
                .unwrap_or(audit_credentials::Action::ACTION_UNSPECIFIED);
            fields.insert("provider".into(), json!(credentials.provider));
            fields.insert("name".into(), json!(credentials.name));
            if action == audit_credentials::Action::ACTION_USED {
                fields.insert("host".into(), json!(credentials.host));
                fields.insert("withheld".into(), json!(credentials.withheld));
            }
            name(action, "ACTION_")
        }
        None => "unknown".to_owned(),
    };
    (action, fields)
}
