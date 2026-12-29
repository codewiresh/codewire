//! One Sandbox audit event in words (SPEC.md "Sandbox audit log", #6189):
//! the sentence and details `cw audit` prints and the dashboard's Audit log
//! page shows, so the two never word an event differently. The exact text is
//! `docs/design/previews/cw-audit.txt`.
//!
//! Times are left to the caller as [`Piece::Time`]: `cw` prints the local
//! time, and the page lets the browser show it in the viewer's time zone.

#![forbid(unsafe_code)]

use codewire_egress_policy::BuiltinPolicy;
use codewire_egress_policy::lease::RefusalReason;
use codewire_proto::codewire::v1::__buffa::oneof::{audit_actor, audit_event};
use codewire_proto::codewire::v1::{
    AuditAccess, AuditActor, AuditCredentials, AuditEvent, AuditEventKind, AuditLifecycle,
    AuditPlatformReason, AuditPolicyChange, AuditProtocol, AuditRefusal, AuditRefusalOverflow,
    AuditRole, AuditSize, AuditSurface, audit_credentials, audit_lifecycle, audit_policy_change,
};

/// What `cw` writes for a name that failed the host check.
pub const WITHHELD: &str = "(a name cw won't show)";

/// A run of words, a name or address set as code, or a time as Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    Text(String),
    Code(String),
    Time(i64),
}

impl Piece {
    fn text(text: impl Into<String>) -> Self {
        Self::Text(text.into())
    }
}

/// The policy and revision a refusal was refused under, and the target a
/// rule in it could allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub policy: String,
    pub revision: u32,
    /// `pypi.org:443`, `[2001:db8::1]:443` or `203.0.113.0`: what `cw
    /// --cloud policy allow` takes. `None` when no rule can allow it.
    pub target: Option<String>,
}

/// The one step that would allow a refusal, as `cw --local policy log` gives
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Add the target to the Sandbox's own policy.
    Allow { policy: String, target: String },
    /// The Sandbox selects `locked`, which can't be edited: a new policy from
    /// it that allows the target.
    CreateFromLocked { target: String },
}

/// One event, ready to print or show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// `access`, `lifecycle`, `policy`, `refused` or `credentials`.
    pub kind: &'static str,
    pub sentence: Vec<Piece>,
    /// Each one is printed after a `·`.
    pub details: Vec<Vec<Piece>>,
    /// Set for a refusal.
    pub refusal: Option<Refusal>,
    /// `Allowed since rev N`: the selected policy allows it now.
    pub allowed_since: Option<u32>,
}

impl Line {
    /// The step that would allow this refusal under the Sandbox's selected
    /// policy at its current revision: only a refusal under that revision,
    /// never one already allowed, and none under `open` or `web`.
    pub fn step(&self, selected: Option<(&str, u32)>) -> Option<Step> {
        let refusal = self.refusal.as_ref()?;
        let target = refusal.target.clone()?;
        let (policy, revision) = selected?;
        if self.allowed_since.is_some() || refusal.policy != policy {
            return None;
        }
        match BuiltinPolicy::from_name(policy) {
            Some(BuiltinPolicy::Locked) => Some(Step::CreateFromLocked { target }),
            Some(_) => None,
            None if refusal.revision == revision => Some(Step::Allow {
                policy: policy.to_owned(),
                target,
            }),
            None => None,
        }
    }

    /// The line as plain text, with `time` formatting each time.
    pub fn plain(&self, time: impl Fn(i64) -> String) -> String {
        let pieces = |pieces: &[Piece]| -> String {
            pieces
                .iter()
                .map(|piece| match piece {
                    Piece::Text(text) | Piece::Code(text) => text.clone(),
                    Piece::Time(seconds) => time(*seconds),
                })
                .collect()
        };
        let mut parts = vec![pieces(&self.sentence)];
        parts.extend(self.details.iter().map(|detail| pieces(detail)));
        if let Some(revision) = self.allowed_since {
            parts.push(allowed_since(revision));
        }
        parts.join(" · ")
    }
}

/// `Allowed since rev 2`.
pub fn allowed_since(revision: u32) -> String {
    format!("Allowed since rev {revision}")
}

/// The newest refusal's step, as the `→` line under `cw audit`: events come
/// newest first.
pub fn next_step(lines: &[Line], selected: Option<(&str, u32)>) -> Option<Step> {
    lines.iter().find_map(|line| line.step(selected))
}

/// The kind's name as `--kind` takes it.
pub fn kind_name(kind: AuditEventKind) -> &'static str {
    match kind {
        AuditEventKind::AUDIT_EVENT_KIND_ACCESS => "access",
        AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE => "lifecycle",
        AuditEventKind::AUDIT_EVENT_KIND_POLICY => "policy",
        AuditEventKind::AUDIT_EVENT_KIND_REFUSED => "refused",
        AuditEventKind::AUDIT_EVENT_KIND_CREDENTIALS => "credentials",
        AuditEventKind::AUDIT_EVENT_KIND_UNSPECIFIED => "other",
    }
}

/// One event in words. An event this build doesn't know, from a newer
/// server, still gets a line rather than none.
pub fn render(event: &AuditEvent) -> Line {
    let actor = actor(event.actor.as_option());
    let first = event.first.as_option().map(|time| time.seconds);
    let last = event.last.as_option().map(|time| time.seconds);
    let mut line = Line {
        kind: kind_name(event.kind.as_known().unwrap_or_default()),
        sentence: Vec::new(),
        details: Vec::new(),
        refusal: None,
        allowed_since: None,
    };
    match &event.detail {
        Some(audit_event::Detail::Access(access)) => {
            access_line(&mut line, access, &actor, event.count, first, last);
        }
        Some(audit_event::Detail::Lifecycle(lifecycle)) => {
            lifecycle_line(&mut line, lifecycle, &actor)
        }
        Some(audit_event::Detail::Policy(change)) => policy_line(&mut line, change, &actor),
        Some(audit_event::Detail::Refused(refusal)) => {
            refused_line(&mut line, refusal, event.count, first, last);
        }
        Some(audit_event::Detail::RefusedOverflow(overflow)) => {
            overflow_line(&mut line, overflow, event.count, first, last);
        }
        Some(audit_event::Detail::RefusedDropped(_)) => {
            dropped_line(&mut line, event.count, first, last);
        }
        Some(audit_event::Detail::Credentials(credentials)) => {
            credentials_line(&mut line, credentials, &actor, event.count, first);
        }
        None => line.sentence = vec![Piece::text(format!("Something happened, by {actor}"))],
    }
    line
}

/// `ana@example.com`, `lee@example.com (admin)`, `API key ci-runner`, `the
/// platform` or `the Sandbox`. A member's role goes unsaid.
fn actor(actor: Option<&AuditActor>) -> String {
    match actor.and_then(|actor| actor.actor.as_ref()) {
        Some(audit_actor::Actor::User(user)) => match user.role.as_known() {
            Some(AuditRole::AUDIT_ROLE_OWNER) => format!("{} (owner)", user.email),
            Some(AuditRole::AUDIT_ROLE_ADMIN) => format!("{} (admin)", user.email),
            Some(AuditRole::AUDIT_ROLE_STAFF) => format!("{} (Codewire staff)", user.email),
            _ => user.email.clone(),
        },
        Some(audit_actor::Actor::ApiKey(key)) => format!("API key {}", key.name),
        Some(audit_actor::Actor::Platform(_)) => "the platform".to_owned(),
        Some(audit_actor::Actor::Sandbox(_)) => "the Sandbox".to_owned(),
        None => "someone".to_owned(),
    }
}

/// `14:02–14:31`, or `open since 14:02` while the session is open.
fn span(first: Option<i64>, last: Option<i64>) -> Vec<Piece> {
    match (first, last) {
        (Some(first), Some(last)) => vec![Piece::Time(first), Piece::text("–"), Piece::Time(last)],
        (Some(first), None) => vec![Piece::text("open since "), Piece::Time(first)],
        (None, _) => Vec::new(),
    }
}

fn access_line(
    line: &mut Line,
    access: &AuditAccess,
    actor: &str,
    count: u64,
    first: Option<i64>,
    last: Option<i64>,
) {
    let surface = access.surface.as_known().unwrap_or_default();
    let (name, folds) = match surface {
        AuditSurface::AUDIT_SURFACE_TERMINAL => ("Terminal", false),
        AuditSurface::AUDIT_SURFACE_SSH => ("SSH session", false),
        AuditSurface::AUDIT_SURFACE_DESKTOP => ("Desktop", false),
        AuditSurface::AUDIT_SURFACE_EXEC => ("Exec", true),
        AuditSurface::AUDIT_SURFACE_PREVIEW => ("Preview", true),
        AuditSurface::AUDIT_SURFACE_BROWSER => ("Browser", false),
        AuditSurface::AUDIT_SURFACE_UNSPECIFIED => ("Session", false),
    };
    let opened = if folds { "" } else { " opened" };
    let from = if access.client_ip.is_empty() {
        String::new()
    } else {
        format!(" from {}", access.client_ip)
    };
    line.sentence = vec![Piece::text(format!("{name}{opened} by {actor}{from}"))];
    if folds {
        let noun = if count == 1 { "session" } else { "sessions" };
        line.details
            .push(vec![Piece::text(format!("{count} {noun}"))]);
    }
    let span = span(first, last);
    if !span.is_empty() {
        line.details.push(span);
    }
}

/// Why the platform acted, after its colon.
fn platform_reason(reason: AuditPlatformReason, idle_stop_seconds: u32) -> Option<String> {
    Some(match reason {
        AuditPlatformReason::AUDIT_PLATFORM_REASON_UNSPECIFIED => return None,
        AuditPlatformReason::AUDIT_PLATFORM_REASON_IDLE => match i32::try_from(idle_stop_seconds) {
            Ok(seconds) if seconds > 0 => {
                format!("idle for {}", codewire_project::idle_stop_words(seconds))
            }
            _ => "idle".to_owned(),
        },
        AuditPlatformReason::AUDIT_PLATFORM_REASON_OUT_OF_CREDIT => {
            "its organization ran out of credit".to_owned()
        }
        AuditPlatformReason::AUDIT_PLATFORM_REASON_SUSPENDED => {
            "its organization was suspended".to_owned()
        }
        AuditPlatformReason::AUDIT_PLATFORM_REASON_SYSTEMD_REFUSED => {
            "its systemd checks refused it".to_owned()
        }
        AuditPlatformReason::AUDIT_PLATFORM_REASON_POD_FAILED => "its Pod failed".to_owned(),
        AuditPlatformReason::AUDIT_PLATFORM_REASON_RUNTIME_REPLACED => {
            "its runtime was replaced".to_owned()
        }
        AuditPlatformReason::AUDIT_PLATFORM_REASON_NODE_LOST => "its node was lost".to_owned(),
        AuditPlatformReason::AUDIT_PLATFORM_REASON_CONFIGURATION_CHANGED => {
            "its configuration changed".to_owned()
        }
        AuditPlatformReason::AUDIT_PLATFORM_REASON_SOURCES_CHANGED => {
            "its sources changed".to_owned()
        }
        AuditPlatformReason::AUDIT_PLATFORM_REASON_EXPIRED => {
            "its auto-delete time came".to_owned()
        }
        AuditPlatformReason::AUDIT_PLATFORM_REASON_BUDGET_EXCEEDED => {
            "it reached its spend ceiling".to_owned()
        }
    })
}

/// `4 vCPU · 8 GiB RAM`.
fn size(size: Option<&AuditSize>) -> String {
    let Some(size) = size else {
        return "unknown".to_owned();
    };
    let memory = if size.memory_mib % 1024 == 0 {
        format!("{} GiB", size.memory_mib / 1024)
    } else {
        format!("{} MiB", size.memory_mib)
    };
    format!("{} vCPU · {memory} RAM", size.vcpu)
}

fn lifecycle_line(line: &mut Line, lifecycle: &AuditLifecycle, actor: &str) {
    use audit_lifecycle::Action;
    let action = lifecycle.action.as_known().unwrap_or_default();
    let reason = platform_reason(
        lifecycle.reason.as_known().unwrap_or_default(),
        lifecycle.idle_stop_seconds,
    );
    let done = |verb: &str| match &reason {
        Some(reason) => format!("{verb} by {actor}: {reason}"),
        None => format!("{verb} by {actor}"),
    };
    let sentence = match action {
        Action::ACTION_CREATED => {
            if !lifecycle.preset.is_empty() {
                line.details
                    .push(vec![Piece::text(format!("preset {}", lifecycle.preset))]);
            }
            if !lifecycle.from_snapshot.is_empty() {
                line.details.push(vec![Piece::text(format!(
                    "from snapshot {}",
                    lifecycle.from_snapshot
                ))]);
            }
            if !lifecycle.forked_from_environment.is_empty() {
                line.details.push(vec![Piece::text(format!(
                    "forked from {}",
                    lifecycle.forked_from_environment
                ))]);
            }
            done("Created")
        }
        Action::ACTION_STARTED => done("Started"),
        Action::ACTION_STOPPED => done("Stopped"),
        Action::ACTION_RESTARTED => done("Restarted"),
        Action::ACTION_RESIZED => format!(
            "Resized by {actor}: {} → {}",
            size(lifecycle.from.as_option()),
            size(lifecycle.to.as_option())
        ),
        Action::ACTION_SNAPSHOT_TAKEN => {
            if !lifecycle.snapshot.is_empty() {
                line.details
                    .push(vec![Piece::text(lifecycle.snapshot.clone())]);
            }
            done("Snapshot taken")
        }
        Action::ACTION_CHECKPOINT_TAKEN => {
            if !lifecycle.checkpoint.is_empty() {
                line.details
                    .push(vec![Piece::text(lifecycle.checkpoint.clone())]);
            }
            done("Checkpoint taken")
        }
        Action::ACTION_RESTORED => {
            if !lifecycle.checkpoint.is_empty() {
                line.details
                    .push(vec![Piece::text(lifecycle.checkpoint.clone())]);
            }
            match lifecycle.restored_live {
                Some(true) => line.details.push(vec![Piece::text("live")]),
                Some(false) => line.details.push(vec![Piece::text("cold boot")]),
                None => {}
            }
            done("Restored from checkpoint")
        }
        Action::ACTION_DELETED => done("Deleted"),
        Action::ACTION_UNSPECIFIED => done("Changed"),
    };
    line.sentence = vec![Piece::text(sentence)];
}

/// What a `failure_code` means, in the words `cw info` uses for it.
fn failure_words(code: &str) -> String {
    match code {
        "lockdown_not_applied" => "lockdown not applied".to_owned(),
        "self_check_failed" => "its egress self-check failed".to_owned(),
        "policy_digest_mismatch" => "the policy in force isn't the selected one".to_owned(),
        other => other.replace('_', " "),
    }
}

fn policy_line(line: &mut Line, change: &AuditPolicyChange, actor: &str) {
    use audit_policy_change::Action;
    let sentence = match change.action.as_known().unwrap_or_default() {
        Action::ACTION_SELECTED if change.from.is_empty() => {
            format!("Policy set to {} by {actor}", change.to)
        }
        Action::ACTION_SELECTED => {
            format!(
                "Policy changed from {} to {} by {actor}",
                change.from, change.to
            )
        }
        Action::ACTION_EDITED => {
            if !change.added.is_empty() {
                line.details.push(vec![Piece::text(format!(
                    "allows {}",
                    change.added.join(", ")
                ))]);
            }
            if !change.removed.is_empty() {
                line.details.push(vec![Piece::text(format!(
                    "no longer allows {}",
                    change.removed.join(", ")
                ))]);
            }
            format!(
                "{} edited by {actor}: rev {} → rev {}",
                change.policy, change.from_revision, change.to_revision
            )
        }
        Action::ACTION_ENFORCING => {
            line.details.push(vec![Piece::text(format!("by {actor}"))]);
            format!("Enforcing {} rev {}", change.policy, change.revision)
        }
        Action::ACTION_FAILED_CLOSED => {
            line.details.push(vec![Piece::text(format!("by {actor}"))]);
            line.details
                .push(vec![Piece::text("no outbound traffic until enforcing")]);
            format!(
                "Egress failed closed: {}",
                failure_words(&change.failure_code)
            )
        }
        Action::ACTION_UNSPECIFIED => format!("Policy changed by {actor}"),
    };
    line.sentence = vec![Piece::text(sentence)];
}

fn protocol_name(protocol: AuditProtocol) -> &'static str {
    match protocol {
        AuditProtocol::AUDIT_PROTOCOL_DNS => "dns",
        AuditProtocol::AUDIT_PROTOCOL_TCP => "tcp",
        AuditProtocol::AUDIT_PROTOCOL_UDP => "udp",
        AuditProtocol::AUDIT_PROTOCOL_UNSPECIFIED => "other",
    }
}

/// The reasons a rule in the policy decides; the others no rule changes.
fn rule_decides(reason: Option<RefusalReason>) -> bool {
    matches!(
        reason,
        Some(
            RefusalReason::NameNotAllowed
                | RefusalReason::PortNotAllowed
                | RefusalReason::AddressNotAllowed
        )
    )
}

fn refused_line(
    line: &mut Line,
    refusal: &AuditRefusal,
    count: u64,
    first: Option<i64>,
    last: Option<i64>,
) {
    let reason = RefusalReason::ALL
        .into_iter()
        .find(|reason| reason.code() == refusal.reason);
    let destination = if refusal.destination.is_empty() {
        refusal.address.as_str()
    } else {
        refusal.destination.as_str()
    };
    let shown = (!refusal.withheld && !destination.is_empty()).then(|| match refusal.port {
        None => destination.to_owned(),
        Some(port) if destination.contains(':') => format!("[{destination}]:{port}"),
        Some(port) => format!("{destination}:{port}"),
    });
    let protocol = protocol_name(refusal.protocol.as_known().unwrap_or_default());
    line.sentence = match &shown {
        Some(shown) => vec![
            Piece::text("Refused "),
            Piece::Code(shown.clone()),
            Piece::text(format!(" ({protocol})")),
        ],
        None => vec![Piece::text(format!("Refused {WITHHELD} ({protocol})"))],
    };
    let words = reason.map_or_else(
        || refusal.reason.replace('_', " "),
        |reason| reason.description().to_owned(),
    );
    let under = match (
        rule_decides(reason),
        refusal.policy.as_str(),
        refusal.revision,
    ) {
        (false, _, _) | (true, "", _) => String::new(),
        (true, policy, 0) => format!(" by {policy}"),
        (true, policy, revision) => format!(" by {policy} rev {revision}"),
    };
    line.details
        .push(vec![Piece::text(format!("{words}{under}"))]);
    line.details.push(vec![Piece::text(format!("{count}×"))]);
    if count > 1 {
        line.details.push(span(first, last));
    }
    line.allowed_since = refusal.allowed_since_revision;
    line.refusal = Some(Refusal {
        policy: refusal.policy.clone(),
        revision: refusal.revision,
        target: shown.filter(|_| rule_decides(reason)),
    });
}

/// An hour's refusals past its 1,000 destinations, folded into one event:
/// counted, never shown one by one, and never offered a step.
fn overflow_line(
    line: &mut Line,
    overflow: &AuditRefusalOverflow,
    count: u64,
    first: Option<i64>,
    last: Option<i64>,
) {
    let requests = if count == 1 { "request" } else { "requests" };
    let destinations = if overflow.subjects == 1 {
        "other destination"
    } else {
        "other destinations"
    };
    let at_least = if overflow.at_least { "at least " } else { "" };
    line.sentence = vec![Piece::text(format!(
        "Refused {count} more {requests} to {at_least}{} {destinations}",
        overflow.subjects
    ))];
    let span = span(first, last);
    if !span.is_empty() {
        line.details.push(span);
    }
}

/// Refusal reports dropped by the egress worker or broker before reaching
/// orchestration: counted, never shown one by one, and never offered a step.
fn dropped_line(line: &mut Line, count: u64, first: Option<i64>, last: Option<i64>) {
    let requests = if count == 1 { "request" } else { "requests" };
    line.sentence = vec![Piece::text(format!(
        "Refused {count} {requests} not recorded"
    ))];
    if first != last {
        let span = span(first, last);
        if !span.is_empty() {
            line.details.push(span);
        }
    }
}

/// A provider as people write it.
fn provider_name(provider: &str) -> String {
    match provider {
        "github" => "GitHub".to_owned(),
        "openai" => "OpenAI".to_owned(),
        "anthropic" => "Anthropic".to_owned(),
        "codex" => "Codex".to_owned(),
        "claude" => "Claude".to_owned(),
        other => other.to_owned(),
    }
}

fn credentials_line(
    line: &mut Line,
    credentials: &AuditCredentials,
    actor: &str,
    count: u64,
    first: Option<i64>,
) {
    use audit_credentials::Action;
    let provider = provider_name(&credentials.provider);
    line.sentence = match credentials.action.as_known().unwrap_or_default() {
        Action::ACTION_USED => {
            let mut used = vec![Piece::text(format!("{provider} used for "))];
            if credentials.withheld || credentials.host.is_empty() {
                used.push(Piece::text(WITHHELD));
            } else {
                used.push(Piece::Code(credentials.host.clone()));
            }
            if let Some(first) = first {
                line.details.push(vec![
                    Piece::text(format!("{count}× in the hour ")),
                    Piece::Time(first),
                ]);
            }
            used
        }
        action => {
            let verb = match action {
                Action::ACTION_ATTACHED => "attached",
                Action::ACTION_DETACHED => "detached",
                _ => "changed",
            };
            if !credentials.name.is_empty() && credentials.name != credentials.provider {
                line.details
                    .push(vec![Piece::text(credentials.name.clone())]);
            }
            vec![Piece::text(format!(
                "{provider} credential {verb} by {actor}"
            ))]
        }
    };
}

#[cfg(test)]
mod tests;
