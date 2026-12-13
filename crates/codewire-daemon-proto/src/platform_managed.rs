//! Closed framing for the original-channel platform managed service. No lookup,
//! credentials, process execution, local state or public authorization lives here.
use crate::daemon::v1;
use prost::Message;
use sha2::{Digest, Sha256};

pub const CAPABILITY: &str = "platform_managed_session.v1";
pub const PROTOCOL: u32 = 1;
pub const REQUEST_BYTES: usize = 512 * 1024;
pub const RECORD_BYTES: usize = 5 * 1024 * 1024;
pub const FRAME_BYTES: usize = 256 * 1024;
pub const TEXT_BYTES: usize = 64 * 1024;
pub const SUPPORT_BYTES: u64 = 256 * 1024 * 1024;
pub const PROVIDER_BYTES: u64 = 512 * 1024 * 1024;
pub const ATTACHMENT_DIR: &str = "/home/codewire/.cache/codewire/agent-attachments";
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 4;
pub const MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_ATTACHMENT_NAME_BYTES: usize = 128;

pub fn attachment_extension(media_type: &str) -> Option<&'static str> {
    match media_type {
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/webp" => Some("webp"),
        "image/gif" => Some("gif"),
        _ => None,
    }
}

pub fn attachment_media_type_for_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "png" => Some("image/png"),
        "jpg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}

pub fn sniff_image_media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

pub fn valid_attachment_filename(filename: &str, media_type: &str) -> bool {
    let Some(expected_ext) = attachment_extension(media_type) else {
        return false;
    };
    let Some((stem, ext)) = filename.rsplit_once('.') else {
        return false;
    };
    ext == expected_ext && valid_uuid(stem)
}

pub fn valid_attachment_name(name: &str) -> bool {
    name.len() <= MAX_ATTACHMENT_NAME_BYTES
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.chars().any(char::is_control)
}

pub fn valid_attachment_path(path: &str, media_type: &str) -> bool {
    let Some(filename) = path
        .strip_prefix(ATTACHMENT_DIR)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    valid_attachment_filename(filename, media_type)
}

pub fn valid_attachment(attachment: &v1::PlatformManagedAttachment) -> bool {
    valid_attachment_path(&attachment.path, &attachment.media_type)
        && valid_attachment_name(&attachment.name)
}

fn valid_attachments(items: &[v1::PlatformManagedAttachment]) -> bool {
    items.len() <= MAX_ATTACHMENTS_PER_MESSAGE && items.iter().all(valid_attachment)
}

fn message_text(s: &str, attachments: &[v1::PlatformManagedAttachment]) -> bool {
    if attachments.is_empty() {
        text(s)
    } else {
        s.len() <= TEXT_BYTES && !s.contains('\0')
    }
}

pub fn valid_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        && s.bytes().any(|b| matches!(b, b'1'..=b'9' | b'a'..=b'f'))
}
pub fn valid_session(s: &str) -> bool {
    s.strip_prefix("session-").is_some_and(valid_uuid)
}
pub fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}
fn hash(b: &[u8]) -> bool {
    b.len() == 32 && b.iter().any(|b| *b != 0)
}
fn token(s: &str, bound: usize) -> bool {
    !s.is_empty() && s.len() <= bound && s.trim() == s && !s.chars().any(char::is_control)
}
fn text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= TEXT_BYTES && !s.contains('\0')
}
pub fn validate_scope(s: &v1::PlatformManagedScope) -> Result<(), &'static str> {
    if valid_uuid(&s.environment_id)
        && token(&s.org_id, 256)
        && valid_uuid(&s.pod_uid)
        && s.binding_generation > 0
        && hash(&s.projection_selection_sha256)
        && hash(&s.support_image_sha256)
        && (4..=SUPPORT_BYTES).contains(&s.support_image_size)
    {
        Ok(())
    } else {
        Err("invalid platform scope")
    }
}
pub fn validate_info(r: &v1::PlatformManagedInfoRequest) -> Result<(), &'static str> {
    if valid_uuid(&r.environment_id)
        && r.binding_generation > 0
        && hash(&r.projection_selection_sha256)
    {
        Ok(())
    } else {
        Err("invalid platform info")
    }
}
/// The marker on an earlier daemon's refusal of platform managed info when the
/// Sandbox's image carried other agent clients than that daemon pinned. A
/// daemon now runs the client the workspace's shell runs and never sends it;
/// callers still decode it from a daemon of an earlier release.
pub const STALE_IMAGE_MARKER: &str = "platform managed image clients: ";

/// One agent whose image client differed from an earlier daemon's pin: the
/// version the image carried (`None` when it had none) and the pinned version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleImageClient {
    pub agent: v1::PlatformManagedAgent,
    pub installed: Option<String>,
    pub pinned: String,
}

fn agent_name(agent: v1::PlatformManagedAgent) -> Option<&'static str> {
    match agent {
        v1::PlatformManagedAgent::Codex => Some("codex"),
        v1::PlatformManagedAgent::Claude => Some("claude"),
        v1::PlatformManagedAgent::Agy => Some("agy"),
        v1::PlatformManagedAgent::Pi => Some("pi"),
        _ => None,
    }
}

/// A version an image or a pin may name: short, and only version characters.
pub fn valid_client_version(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// A managed client's version as the client itself names it, such as
/// `2.1.292` or `0.160.0`: it starts with a digit. No version is pinned; the
/// daemon reports the version of the client the workspace's shell runs.
pub fn valid_provider_version(value: &str) -> bool {
    value.starts_with(|c: char| c.is_ascii_digit()) && valid_client_version(value)
}

/// The refusal message: the marker, then `agent=installed/pinned` per agent,
/// with `none` for a client the image lacks. `None` for an invalid entry.
pub fn stale_image_message(stale: &[StaleImageClient]) -> Option<String> {
    let mut parts = Vec::with_capacity(stale.len());
    for client in stale {
        let name = agent_name(client.agent)?;
        let installed = client.installed.as_deref().unwrap_or("none");
        if !valid_client_version(installed) || !valid_client_version(&client.pinned) {
            return None;
        }
        parts.push(format!("{name}={installed}/{}", client.pinned));
    }
    (!parts.is_empty()).then(|| format!("{STALE_IMAGE_MARKER}{}", parts.join(" ")))
}

/// Decodes a daemon's refusal strictly: the marker, then one or two known
/// agents, each once, each with valid versions. Anything else is `None`, so a
/// caller never repeats arbitrary daemon text.
pub fn stale_image_clients(message: &str) -> Option<Vec<StaleImageClient>> {
    let rest = message.strip_prefix(STALE_IMAGE_MARKER)?;
    let mut clients: Vec<StaleImageClient> = Vec::new();
    for part in rest.split(' ') {
        let (name, versions) = part.split_once('=')?;
        let (installed, pinned) = versions.split_once('/')?;
        let agent = match name {
            "codex" => v1::PlatformManagedAgent::Codex,
            "claude" => v1::PlatformManagedAgent::Claude,
            "agy" => v1::PlatformManagedAgent::Agy,
            "pi" => v1::PlatformManagedAgent::Pi,
            _ => return None,
        };
        if clients.iter().any(|client| client.agent == agent)
            || !valid_client_version(installed)
            || !valid_client_version(pinned)
        {
            return None;
        }
        clients.push(StaleImageClient {
            agent,
            installed: (installed != "none").then(|| installed.to_owned()),
            pinned: pinned.to_owned(),
        });
    }
    (!clients.is_empty()).then_some(clients)
}

pub fn validate_mutation(r: &v1::PlatformManagedMutationRequest) -> Result<(), &'static str> {
    use v1::platform_managed_mutation_request::Operation;
    if !valid_uuid(&r.request_id) || r.encoded_len() > REQUEST_BYTES {
        return Err("invalid platform mutation");
    }
    validate_scope(r.scope.as_ref().ok_or("missing platform scope")?)?;
    match r.operation.as_ref().ok_or("missing platform operation")? {
        Operation::Launch(l) => {
            let a = v1::PlatformManagedAgent::try_from(l.agent)
                .map_err(|_| "invalid platform agent")?;
            let parent = if l.parent_session_id.is_empty() {
                l.expected_parent_launch_generation == 0
            } else {
                valid_session(&l.parent_session_id) && l.expected_parent_launch_generation > 0
            };
            let prompt_ok = if l.attachments.is_empty() {
                l.prompt.as_ref().is_none_or(|p| text(p))
            } else {
                l.prompt
                    .as_ref()
                    .is_some_and(|p| message_text(p, &l.attachments))
            };
            if agent_name(a).is_none()
                || !valid_provider_version(&l.expected_provider_version)
                || !hash(&l.expected_provider_sha256)
                || !(4..=PROVIDER_BYTES).contains(&l.expected_provider_size)
                || !token(&l.model, 128)
                || l.effort.as_ref().is_some_and(|e| !token(e, 128))
                || !crate::valid_session_name(&l.name)
                || !parent
                || !valid_attachments(&l.attachments)
                || !prompt_ok
                || l.working_dir.len() > 4096
                || l.working_dir.contains('\0')
                || l.working_dir.chars().any(char::is_control)
                || (!l.working_dir.is_empty()
                    && !std::path::Path::new(&l.working_dir).is_absolute())
            {
                return Err("invalid platform launch");
            }
        }
        Operation::Control(c) => {
            use v1::PlatformManagedAction as A;
            let resume = c.action == A::Resume as i32;
            let resume_fields = if resume {
                let scope = r.scope.as_ref().ok_or("missing platform scope")?;
                let agent = v1::PlatformManagedAgent::try_from(c.agent)
                    .map_err(|_| "invalid platform agent")?;
                valid_uuid(&c.predecessor_pod_uid)
                    && c.predecessor_pod_uid != scope.pod_uid
                    && agent_name(agent).is_some()
                    && valid_provider_version(&c.expected_provider_version)
                    && hash(&c.expected_provider_sha256)
                    && (4..=PROVIDER_BYTES).contains(&c.expected_provider_size)
            } else {
                c.predecessor_pod_uid.is_empty()
                    && c.agent == 0
                    && c.expected_provider_sha256.is_empty()
                    && c.expected_provider_size == 0
                    && c.expected_provider_version.is_empty()
            };
            if !resume_fields {
                return Err("invalid platform resume");
            }
            if !valid_uuid(&c.driver_id)
                || c.session_id != format!("session-{}", c.driver_id)
                || c.expected_launch_generation == 0
                || c.reply_to.as_ref().is_some_and(|s| !valid_uuid(s))
                || c.expected_active_message_id
                    .as_ref()
                    .is_some_and(|s| !valid_uuid(s))
                || c.expected_turn_id.as_ref().is_some_and(|s| !token(s, 128))
                || c.cleanup_of_request_id.as_ref().is_some_and(|id| {
                    !valid_uuid(id) || id == &r.request_id || c.action != A::Stop as i32
                })
            {
                return Err("invalid platform control");
            }
            let valid = match A::try_from(c.action) {
                Ok(A::Message) => {
                    valid_attachments(&c.attachments)
                        && message_text(&c.text, &c.attachments)
                        && c.expected_turn_id.is_none()
                        && c.expected_active_message_id.is_none()
                }
                Ok(A::Steer) => {
                    valid_attachments(&c.attachments)
                        && message_text(&c.text, &c.attachments)
                        && c.expected_turn_id.is_some()
                        && c.expected_active_message_id.is_some()
                }
                Ok(A::Interrupt) => {
                    c.text.is_empty()
                        && c.attachments.is_empty()
                        && c.reply_to.is_none()
                        && c.expected_active_message_id.is_some()
                }
                Ok(A::Stop | A::Restart | A::Resume | A::Continue) => {
                    c.text.is_empty()
                        && c.attachments.is_empty()
                        && c.reply_to.is_none()
                        && c.expected_turn_id.is_none()
                        && c.expected_active_message_id.is_none()
                }
                Ok(A::CancelQueued | A::Fork) => {
                    token(&c.text, 128)
                        && c.attachments.is_empty()
                        && c.reply_to.is_none()
                        && c.expected_turn_id.is_none()
                        && c.expected_active_message_id.is_none()
                }
                _ => false,
            };
            if !valid {
                return Err("invalid platform action");
            }
        }
    }
    Ok(())
}
pub fn platform_managed_request_fingerprint(
    r: &v1::PlatformManagedMutationRequest,
) -> Result<String, &'static str> {
    validate_mutation(r)?;
    let mut h = Sha256::new();
    h.update(b"codewire.platform-managed-mutation.v1\0");
    h.update(r.encode_to_vec());
    Ok(format!("{:x}", h.finalize()))
}
/// Deterministic initial prompt identity, disjoint from the launch request.
/// RFC9562 version8/variant10 from the first16 SHA256 bytes over the fixed
/// domain plus canonical ASCII request UUID; no v5 feature or random replay.
pub fn platform_managed_initial_prompt_id(request_id: &str) -> Result<String, &'static str> {
    derive_platform_managed_uuid(b"codewire.platform-managed-initial-prompt.v1\0", request_id)
}

/// Deterministic forked conversation driver ID derived from a Pi Durable
/// `Fork` control request UUID, disjoint from both the fork request and any
/// initial prompt identity.
pub fn platform_managed_fork_driver_id(request_id: &str) -> Result<String, &'static str> {
    derive_platform_managed_uuid(b"codewire.platform-managed-fork-driver.v1\0", request_id)
}

fn derive_platform_managed_uuid(domain: &[u8], request_id: &str) -> Result<String, &'static str> {
    if !valid_uuid(request_id) {
        return Err("invalid platform request");
    }
    let mut h = Sha256::new();
    h.update(domain);
    h.update(request_id.as_bytes());
    let digest = h.finalize();
    let mut id: [u8; 16] = digest[..16]
        .try_into()
        .map_err(|_| "invalid derived identity")?;
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[0],
        id[1],
        id[2],
        id[3],
        id[4],
        id[5],
        id[6],
        id[7],
        id[8],
        id[9],
        id[10],
        id[11],
        id[12],
        id[13],
        id[14],
        id[15]
    ))
}
pub fn validate_read(r: &v1::PlatformManagedReadRequest) -> Result<(), &'static str> {
    validate_scope(r.scope.as_ref().ok_or("missing platform scope")?)?;
    if !valid_uuid(&r.driver_id)
        || r.session_id != format!("session-{}", r.driver_id)
        || r.expected_launch_generation == 0
        || r.limit > 100
        || (!r.message_id.is_empty() && !valid_uuid(&r.message_id))
    {
        Err("invalid platform read")
    } else {
        Ok(())
    }
}

/// The plain reasons a Resume is refused before issue (#2705). Each names a
/// condition only, never a path, value, child error or provider output.
pub const RESUME_REFUSALS: [&str; 4] = [
    "resume-driver-alive",
    "resume-working-directory-missing",
    "resume-credential-changed",
    "resume-provider-not-admitted",
];

pub fn resume_refusal(reason: &str) -> bool {
    RESUME_REFUSALS.contains(&reason)
}

/// Exact private response grammar. Reasons describe ownership state only and
/// never carry child errors, commands, credentials or provider output.
pub fn validate_receipt(r: &v1::PlatformManagedReceipt) -> Result<(), &'static str> {
    validate_scope(r.scope.as_ref().ok_or("missing platform scope")?)?;
    let reason = match r.phase {
        1 => r.reason == "pending",
        2 => r.reason == "issued",
        3 => r.reason == "settled",
        // Refused before any effect, possibly with a Resume's plain reason, or
        // an issued launch refused before its agent ran, with cleanup
        // confirmed.
        4 => {
            matches!(
                r.reason.as_str(),
                "refused-before-issue" | "denied-before-run"
            ) || resume_refusal(&r.reason)
        }
        5 => matches!(
            r.reason.as_str(),
            "issued-outcome-unknown" | "target-owner-lost"
        ),
        _ => false,
    };
    if !valid_uuid(&r.request_id)
        || !valid_hash(&r.fingerprint_sha256)
        || !valid_uuid(&r.driver_id)
        || r.session_id != format!("session-{}", r.driver_id)
        || r.launch_generation == 0
        || (!r.message_id.is_empty() && !valid_uuid(&r.message_id))
        || !reason
        || r.encoded_len() > FRAME_BYTES
        || v1::SessionLifecycleState::try_from(r.session_state).is_err()
        || (r.native_acknowledged && !r.pipe_acknowledged)
        || (r.phase != 3 && (r.pipe_acknowledged || r.native_acknowledged))
        || (r.phase == 4 && r.cleanup_unknown)
        || match &r.cleanup_of_request_id {
            None => r.cleanup_previous_generation != 0 || r.cleanup_previous_cleanup_known,
            Some(id) => {
                !valid_uuid(id)
                    || id == &r.request_id
                    || r.cleanup_previous_generation == 0
                    || (r.launch_generation != r.cleanup_previous_generation
                        && r.cleanup_previous_generation.checked_add(1)
                            != Some(r.launch_generation))
                    || r.cleanup_previous_cleanup_known != (r.phase == 3)
                    || (r.phase == 3
                        && (r.cleanup_unknown
                            || r.pipe_acknowledged
                            || r.native_acknowledged
                            || !((r.session_state == v1::SessionLifecycleState::Stopped as i32
                                && r.exit_code.is_none())
                                || (r.session_state == v1::SessionLifecycleState::Exited as i32
                                    && r.exit_code == Some(0)))))
            }
        }
    {
        Err("invalid platform receipt")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn stale_image_clients_round_trip_and_refuse_anything_else() {
        use super::{StaleImageClient, stale_image_clients, stale_image_message};
        use crate::daemon::v1::PlatformManagedAgent as A;
        let stale = vec![
            StaleImageClient {
                agent: A::Codex,
                installed: Some("0.157.0".into()),
                pinned: "0.160.0".into(),
            },
            StaleImageClient {
                agent: A::Claude,
                installed: None,
                pinned: "2.1.288".into(),
            },
        ];
        let message = stale_image_message(&stale).unwrap();
        assert_eq!(
            message,
            "platform managed image clients: codex=0.157.0/0.160.0 claude=none/2.1.288"
        );
        assert_eq!(stale_image_clients(&message).unwrap(), stale);
        for refused in [
            "",
            "platform managed incarnation or outcome refused",
            "platform managed image clients: ",
            "platform managed image clients: codex=0.157.0",
            "platform managed image clients: codex=0.157.0/0.160.0 codex=1/2",
            "platform managed image clients: gemini=1/2",
            "platform managed image clients: codex=0.157.0;rm/0.160.0",
            "platform managed image clients: codex=0.157.0/0.160.0  claude=1/2",
            "platform managed image clients: codex=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1",
        ] {
            assert_eq!(stale_image_clients(refused), None, "{refused}");
        }
        assert_eq!(stale_image_message(&[]), None);
    }

    use super::*;
    fn request() -> v1::PlatformManagedMutationRequest {
        v1::PlatformManagedMutationRequest {
            request_id: "00000000-0000-4000-8000-000000000001".into(),
            scope: Some(v1::PlatformManagedScope {
                environment_id: "00000000-0000-4000-8000-000000000002".into(),
                org_id: "fixture".into(),
                pod_uid: "00000000-0000-4000-8000-000000000003".into(),
                binding_generation: u64::MAX,
                projection_selection_sha256: vec![1; 32],
                support_image_sha256: vec![2; 32],
                support_image_size: 1024,
            }),
            operation: Some(v1::platform_managed_mutation_request::Operation::Control(
                v1::PlatformManagedControl {
                    action: v1::PlatformManagedAction::Message as i32,
                    session_id: "session-00000000-0000-4000-8000-000000000004".into(),
                    expected_launch_generation: u64::MAX,
                    driver_id: "00000000-0000-4000-8000-000000000004".into(),
                    text: "\u{1}".repeat(TEXT_BYTES),
                    reply_to: None,
                    expected_turn_id: None,
                    expected_active_message_id: None,
                    cleanup_of_request_id: None,
                    ..Default::default()
                },
            )),
        }
    }
    #[test]
    fn platform_wire_closed_fingerprint_binds_full_u64_scope_and_escaped_text() {
        let mut r = request();
        let h = platform_managed_request_fingerprint(&r).unwrap();
        r.scope.as_mut().unwrap().binding_generation -= 1;
        assert_ne!(h, platform_managed_request_fingerprint(&r).unwrap());
        let v1::platform_managed_mutation_request::Operation::Control(c) =
            r.operation.as_mut().unwrap()
        else {
            panic!()
        };
        c.text.push('x');
        assert!(platform_managed_request_fingerprint(&r).is_err());
    }
    #[test]
    fn platform_wire_launch_names_any_version_its_client_names_but_only_a_version() {
        let launch = |agent: v1::PlatformManagedAgent, version: &str| {
            let mut r = request();
            r.operation = Some(v1::platform_managed_mutation_request::Operation::Launch(
                v1::PlatformManagedLaunch {
                    agent: agent as i32,
                    model: "fixture-model".into(),
                    expected_provider_sha256: vec![3; 32],
                    expected_provider_size: 1024,
                    expected_provider_version: version.into(),
                    ..Default::default()
                },
            ));
            validate_mutation(&r)
        };
        use v1::PlatformManagedAgent as A;
        for (agent, version) in [
            (A::Codex, "0.160.0"),
            (A::Codex, "0.161.0"),
            (A::Claude, "2.1.288"),
            (A::Claude, "2.1.292"),
            (A::Claude, "2.2.0-beta.1"),
            (A::Agy, "1.5.18"),
            (A::Pi, "1.7.0"),
        ] {
            assert!(launch(agent, version).is_ok(), "{agent:?} {version}");
        }
        for (agent, version) in [
            (A::Unspecified, "0.160.0"),
            (A::Codex, ""),
            (A::Codex, "codex-cli"),
            (A::Codex, "v0.160.0"),
            (A::Claude, "2.1.292 (Claude Code)"),
            (A::Claude, "2.1.292;"),
        ] {
            assert!(launch(agent, version).is_err(), "{agent:?} {version}");
        }
    }
    #[test]
    fn platform_wire_rejects_invalid_actions_parent_and_foreign_identity() {
        let mut r = request();
        r.request_id = "00000000-0000-0000-0000-000000000000".into();
        assert!(validate_mutation(&r).is_err());
        let mut r = request();
        let v1::platform_managed_mutation_request::Operation::Control(c) =
            r.operation.as_mut().unwrap()
        else {
            panic!()
        };
        c.action = v1::PlatformManagedAction::Stop as i32;
        assert!(validate_mutation(&r).is_err());
        let mut r = request();
        r.scope.as_mut().unwrap().support_image_sha256 = vec![0; 32];
        assert!(validate_mutation(&r).is_err());
    }

    #[test]
    fn platform_wire_receipt_rejects_reason_phase_actor_and_native_ack_drift() {
        let request = request();
        let mut row = v1::PlatformManagedReceipt {
            request_id: request.request_id.clone(),
            scope: request.scope.clone(),
            fingerprint_sha256: platform_managed_request_fingerprint(&request).unwrap(),
            phase: 1,
            session_id: "session-00000000-0000-4000-8000-000000000004".into(),
            driver_id: "00000000-0000-4000-8000-000000000004".into(),
            launch_generation: u64::MAX,
            cleanup_unknown: true,
            reason: "pending".into(),
            ..Default::default()
        };
        for (phase, reason) in [
            (1, "pending"),
            (2, "issued"),
            (3, "settled"),
            (5, "issued-outcome-unknown"),
            (5, "target-owner-lost"),
        ] {
            row.phase = phase;
            row.reason = reason.into();
            assert!(validate_receipt(&row).is_ok());
            let decoded =
                v1::PlatformManagedReceipt::decode(row.encode_to_vec().as_slice()).unwrap();
            assert_eq!(decoded.launch_generation, u64::MAX);
        }
        for reason in ["", "arbitrary-child-error", "pending"] {
            row.reason = reason.into();
            assert!(validate_receipt(&row).is_err());
        }
        row.reason = "target-owner-lost".into();
        row.native_acknowledged = true;
        assert!(validate_receipt(&row).is_err());
        row.phase = 3;
        row.reason = "settled".into();
        assert!(validate_receipt(&row).is_err());
        row.pipe_acknowledged = true;
        assert!(validate_receipt(&row).is_ok());
        row.session_id.push('x');
        assert!(validate_receipt(&row).is_err());
    }
    #[test]
    fn platform_wire_resume_refusal_reasons_are_closed_and_rejected_only() {
        let request = request();
        let mut row = v1::PlatformManagedReceipt {
            request_id: request.request_id.clone(),
            scope: request.scope.clone(),
            fingerprint_sha256: platform_managed_request_fingerprint(&request).unwrap(),
            phase: 4,
            session_id: "session-00000000-0000-4000-8000-000000000004".into(),
            driver_id: "00000000-0000-4000-8000-000000000004".into(),
            launch_generation: 7,
            ..Default::default()
        };
        for reason in RESUME_REFUSALS {
            row.phase = 4;
            row.reason = reason.into();
            row.cleanup_unknown = false;
            assert!(validate_receipt(&row).is_ok(), "{reason}");
            // A refusal confirms nothing ran; any other phase is refused.
            row.cleanup_unknown = true;
            assert!(validate_receipt(&row).is_err(), "{reason}");
            row.cleanup_unknown = false;
            for phase in [1, 2, 3, 5] {
                row.phase = phase;
                assert!(validate_receipt(&row).is_err(), "{reason} {phase}");
            }
        }
        row.phase = 4;
        for reason in ["resume-", "resume-anything", "resume-driver-alive "] {
            row.reason = reason.into();
            assert!(validate_receipt(&row).is_err(), "{reason}");
        }
    }
    #[test]
    fn platform_wire_cleanup_link_is_stop_only_canonical_and_never_self_or_empty() {
        let mut r = request();
        let linked = "00000000-0000-4000-8000-000000000009".to_string();
        let Some(v1::platform_managed_mutation_request::Operation::Control(c)) = &mut r.operation
        else {
            panic!()
        };
        c.cleanup_of_request_id = Some(linked);
        assert!(validate_mutation(&r).is_err());
        let Some(v1::platform_managed_mutation_request::Operation::Control(c)) = &mut r.operation
        else {
            panic!()
        };
        c.action = 4;
        c.text.clear();
        assert!(validate_mutation(&r).is_ok());
        for id in [String::new(), r.request_id.clone(), "invalid".into()] {
            let Some(v1::platform_managed_mutation_request::Operation::Control(c)) =
                &mut r.operation
            else {
                panic!()
            };
            c.cleanup_of_request_id = Some(id);
            assert!(validate_mutation(&r).is_err());
        }
    }

    #[test]
    fn platform_wire_link_codec_is_platform_only_and_preserves_host_control_bytes() {
        let host = v1::HostControlManagedControl {
            action: v1::HostManagedAction::Stop as i32,
            session_id: "s".into(),
            expected_launch_generation: 7,
            driver_id: "d".into(),
            text: String::new(),
            reply_to: None,
            expected_turn_id: None,
            expected_active_message_id: None,
        };
        let original_host_wire = b"\x08\x04\x12\x01s\x18\x07\x22\x01d";
        assert_eq!(host.encode_to_vec(), original_host_wire);
        assert_eq!(
            v1::HostControlManagedControl::decode(original_host_wire.as_slice()).unwrap(),
            host
        );

        let mut request = request();
        let Some(v1::platform_managed_mutation_request::Operation::Control(control)) =
            &mut request.operation
        else {
            panic!()
        };
        control.action = v1::PlatformManagedAction::Stop as i32;
        control.text.clear();
        control.cleanup_of_request_id = Some("00000000-0000-4000-8000-000000000009".into());
        let encoded = control.encode_to_vec();
        let decoded = v1::PlatformManagedControl::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, *control);
        assert_eq!(
            decoded.cleanup_of_request_id.as_deref(),
            Some("00000000-0000-4000-8000-000000000009")
        );
        let linked = platform_managed_request_fingerprint(&request).unwrap();
        let Some(v1::platform_managed_mutation_request::Operation::Control(control)) =
            &mut request.operation
        else {
            panic!()
        };
        control.cleanup_of_request_id = None;
        assert_ne!(
            linked,
            platform_managed_request_fingerprint(&request).unwrap()
        );
    }

    #[test]
    fn platform_wire_attachments_enforce_confinement_count_and_image_only_messages() {
        let valid_item = v1::PlatformManagedAttachment {
            path: format!("{ATTACHMENT_DIR}/00000000-0000-4000-8000-0000000000aa.png"),
            media_type: "image/png".into(),
            name: "screen.png".into(),
        };
        assert!(valid_attachment(&valid_item));
        assert_eq!(
            sniff_image_media_type(b"\x89PNG\r\n\x1a\nrest"),
            Some("image/png")
        );
        assert_eq!(
            sniff_image_media_type(b"\xff\xd8\xff\xe0"),
            Some("image/jpeg")
        );
        assert_eq!(sniff_image_media_type(b"GIF89a..."), Some("image/gif"));
        assert_eq!(sniff_image_media_type(b"RIFF1234WEBP"), Some("image/webp"));
        assert_eq!(sniff_image_media_type(b"<svg></svg>"), None);

        for bad in [
            v1::PlatformManagedAttachment {
                path: "/home/codewire/.ssh/id_rsa".into(),
                media_type: "image/png".into(),
                name: "x.png".into(),
            },
            v1::PlatformManagedAttachment {
                path: format!("{ATTACHMENT_DIR}/../00000000-0000-4000-8000-0000000000aa.png"),
                media_type: "image/png".into(),
                name: "x.png".into(),
            },
            v1::PlatformManagedAttachment {
                path: format!("{ATTACHMENT_DIR}/00000000-0000-4000-8000-0000000000aa.jpg"),
                media_type: "image/png".into(),
                name: "x.png".into(),
            },
            v1::PlatformManagedAttachment {
                path: format!("{ATTACHMENT_DIR}/00000000-0000-4000-8000-0000000000aa.png"),
                media_type: "image/svg+xml".into(),
                name: "x.svg".into(),
            },
            v1::PlatformManagedAttachment {
                path: format!("{ATTACHMENT_DIR}/00000000-0000-4000-8000-0000000000aa.png"),
                media_type: "image/png".into(),
                name: "../escape.png".into(),
            },
        ] {
            assert!(!valid_attachment(&bad), "{bad:?}");
        }

        // Image-only message is allowed with empty text, and changes fingerprint.
        let mut req = request();
        let fp_text = platform_managed_request_fingerprint(&req).unwrap();
        let Some(v1::platform_managed_mutation_request::Operation::Control(control)) =
            &mut req.operation
        else {
            panic!()
        };
        control.text.clear();
        assert!(validate_mutation(&req).is_err());
        let Some(v1::platform_managed_mutation_request::Operation::Control(control)) =
            &mut req.operation
        else {
            panic!()
        };
        control.attachments = vec![valid_item.clone()];
        assert!(validate_mutation(&req).is_ok());
        assert_ne!(fp_text, platform_managed_request_fingerprint(&req).unwrap());

        // More than MAX_ATTACHMENTS_PER_MESSAGE is refused.
        let Some(v1::platform_managed_mutation_request::Operation::Control(control)) =
            &mut req.operation
        else {
            panic!()
        };
        control.attachments = vec![valid_item.clone(); MAX_ATTACHMENTS_PER_MESSAGE + 1];
        assert!(validate_mutation(&req).is_err());

        // Stop with attachments is refused.
        let Some(v1::platform_managed_mutation_request::Operation::Control(control)) =
            &mut req.operation
        else {
            panic!()
        };
        control.action = v1::PlatformManagedAction::Stop as i32;
        control.attachments = vec![valid_item];
        assert!(validate_mutation(&req).is_err());
    }

    #[test]
    fn platform_managed_fork_driver_id_is_deterministic_canonical_and_disjoint() {
        let req = "11111111-1111-4111-8111-111111111111";
        let fork_id = platform_managed_fork_driver_id(req).unwrap();
        let prompt_id = platform_managed_initial_prompt_id(req).unwrap();
        assert_eq!(fork_id, "9aa0eea8-b620-8154-bfb0-12ad112fcd63");
        assert!(valid_uuid(&fork_id));
        assert_eq!(fork_id, platform_managed_fork_driver_id(req).unwrap());
        assert_ne!(fork_id, req);
        assert_ne!(fork_id, prompt_id);
        assert!(platform_managed_fork_driver_id("not-a-uuid").is_err());
    }
}
