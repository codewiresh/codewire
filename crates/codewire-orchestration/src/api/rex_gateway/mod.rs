//! Hosted per-Mesh virtual Rex server gateway (`rex.control.v1` +
//! `rex.data.terminal.v1`) served directly by `codewire-orchestration`.
//!
//! Each Codewire Mesh with `organizations.rex_hub_enabled = true` and
//! `mesh_rex_configs.enabled = true` is exposed at:
//! - `GET /api/rex/org/{org_id}/mesh/{network_id}/api/control` (`rex.control.v1`)
//! - `GET /api/rex/org/{org_id}/mesh/{network_id}/api/data` (`rex.data.terminal.v1`)
//!
//! Zero guest changes and zero server-side VT memory: `/api/data` streams a
//! verified empty `80x24` `GHOSTSNP\x01\x00` snapshot followed immediately by
//! `EnvironmentSessionService.AttachSession` retained + live bytes and inline
//! APC resize frames.

mod keys;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use codewire_daemon_proto::daemon::v1;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use futures_util::StreamExt;
use rand::RngCore;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

use super::ApiState;
use super::create::mesh_admission::{PresentedMeshCredential, extract_presented_credential};
use super::create::{CreateEnvironmentBody, create_environment_core};
use super::environment_daemon::{
    attach_environment_daemon_session_core, launch_environment_daemon_session_core,
    list_environment_daemon_sessions_core,
};
use super::environments::{EnvironmentVisibility, stop_environment_core};
use super::mesh_rex::require_rex_hub_enabled;

const CONTROL_PROTOCOL: &str = "rex.control.v1";
const DATA_PROTOCOL: &str = "rex.data.terminal.v1";
const TERMINAL_CREATOR: &str = "com.superlogical.terminal";
const TERMINAL_FLAVOR: &str = "com.superlogical.terminal.shell";
const EMPTY_80X24_GHOSTSNP: &[u8] = include_bytes!("empty_80x24.ghostsnp");
const MAX_WS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TICKETS: usize = 4096;
const TICKET_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct PendingTicket {
    org_id: String,
    network_id: String,
    user: AuthUser,
    env_id: String,
    cw_session_id: String,
    block_id: String,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
enum LiveControlEvent {
    Input(Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
        cell_w: u32,
        cell_h: u32,
    },
}

/// Scoped key for active terminal attachments: `(org_id, network_id, user_id, block_id)`.
type BlockAttachmentKey = (String, String, String, String);

#[derive(Default)]
struct GatewayRuntime {
    tickets: Mutex<HashMap<[u8; 16], PendingTicket>>,
    next_attachment_id: AtomicU64,
    /// Maps `(org_id, network_id, user_id, block_id)` -> `{ attachment_id -> sender }`.
    /// Scoped per user & mesh so one caller can never inject input or resize
    /// another caller's block, and keyed per attachment ID so concurrent
    /// attaches never overwrite or tear down each other.
    active_blocks:
        Mutex<HashMap<BlockAttachmentKey, HashMap<u64, broadcast::Sender<LiveControlEvent>>>>,
}

struct AttachmentGuard {
    rt: Arc<GatewayRuntime>,
    key: BlockAttachmentKey,
    attachment_id: u64,
}

impl Drop for AttachmentGuard {
    fn drop(&mut self) {
        let mut map = self.rt.active_blocks.lock().unwrap();
        if let Some(entries) = map.get_mut(&self.key) {
            entries.remove(&self.attachment_id);
            if entries.is_empty() {
                map.remove(&self.key);
            }
        }
    }
}

fn register_block_attachment(
    rt: &Arc<GatewayRuntime>,
    key: BlockAttachmentKey,
) -> (AttachmentGuard, broadcast::Receiver<LiveControlEvent>) {
    let (tx, rx) = broadcast::channel::<LiveControlEvent>(128);
    let attachment_id = rt.next_attachment_id.fetch_add(1, Ordering::Relaxed) + 1;
    rt.active_blocks
        .lock()
        .unwrap()
        .entry(key.clone())
        .or_default()
        .insert(attachment_id, tx);
    (
        AttachmentGuard {
            rt: Arc::clone(rt),
            key,
            attachment_id,
        },
        rx,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_block_control(
    rt: &GatewayRuntime,
    org_id: &str,
    network_id: &str,
    user_id: &str,
    block_id: &str,
    authorized_envs: &[MeshEnvSummary],
    block_map: &HashMap<String, (String, String)>,
    event: LiveControlEvent,
) -> bool {
    let Some((env_id, _)) = block_map.get(block_id) else {
        return false;
    };
    if !authorized_envs.iter().any(|e| e.id == *env_id) {
        return false;
    }
    let key = (
        org_id.to_owned(),
        network_id.to_owned(),
        user_id.to_owned(),
        block_id.to_owned(),
    );
    let senders: Vec<broadcast::Sender<LiveControlEvent>> = {
        let map = rt.active_blocks.lock().unwrap();
        map.get(&key)
            .map(|entries| entries.values().cloned().collect())
            .unwrap_or_default()
    };
    if senders.is_empty() {
        return false;
    }
    let mut delivered = false;
    for tx in senders {
        if tx.send(event.clone()).is_ok() {
            delivered = true;
        }
    }
    delivered
}

static RUNTIME: OnceLock<Arc<GatewayRuntime>> = OnceLock::new();

fn runtime() -> Arc<GatewayRuntime> {
    RUNTIME
        .get_or_init(|| Arc::new(GatewayRuntime::default()))
        .clone()
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/api/rex/internal/targets", get(list_internal_targets))
        .route(
            "/api/rex/org/{org_id}/mesh/{network_id}/api/control",
            get(control_upgrade),
        )
        .route(
            "/api/rex/org/{org_id}/mesh/{network_id}/api/data",
            get(data_upgrade),
        )
        .with_state(state)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InternalRexTailnetTarget {
    pub org_id: String,
    pub network_id: String,
    pub tailnet_hostname: String,
    pub allow_tailnet_members: bool,
    pub connection_id: String,
    pub provider: String,
    pub control_url: Option<String>,
    pub auth_mode: String,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub tag: Option<String>,
}

#[derive(Debug, Serialize)]
struct InternalTargetsResponse {
    targets: Vec<InternalRexTailnetTarget>,
}

fn verify_internal_secret(headers: &HeaderMap) -> Result<(), StatusCode> {
    let expected = std::env::var("REX_GATEWAY_INTERNAL_SECRET").unwrap_or_default();
    verify_internal_secret_against(headers, &expected)
}

fn verify_internal_secret_against(headers: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    if expected.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let presented = headers
        .get("x-rex-gateway-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct_eq(presented.as_bytes(), expected.as_bytes()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

/// Internal cluster-only discovery endpoint polled by `cw-rex-tailnet` to
/// reconcile one `tsnet.Server` per tailnet-enabled Mesh.
async fn list_internal_targets(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<InternalTargetsResponse>, StatusCode> {
    verify_internal_secret(&headers)?;
    let rows = sqlx::query(
        r#"SELECT m.org_id,
                  m.network_id,
                  m.tailnet_hostname,
                  m.allow_tailnet_members,
                  c.id AS connection_id,
                  c.provider,
                  c.control_url,
                  c.auth_mode,
                  c.client_id,
                  c.audience,
                  c.tag
           FROM mesh_rex_configs m
           INNER JOIN organizations o ON o.id = m.org_id
           INNER JOIN platform_tailscale_connections c
                   ON c.id = m.tailscale_connection_id
                  AND c.org_id = m.org_id
           WHERE o.rex_hub_enabled = true
             AND o.suspended_at IS NULL
             AND m.enabled = true
           ORDER BY m.org_id ASC, m.network_id ASC"#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut targets = Vec::with_capacity(rows.len());
    for r in rows {
        let org_id: String = r.try_get("org_id").unwrap_or_default();
        let network_id: String = r.try_get("network_id").unwrap_or_default();
        let configured_host: Option<String> = r.try_get("tailnet_hostname").unwrap_or(None);
        let tailnet_hostname = configured_host
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| format!("cw-{network_id}"));
        targets.push(InternalRexTailnetTarget {
            org_id,
            network_id,
            tailnet_hostname,
            allow_tailnet_members: r.try_get("allow_tailnet_members").unwrap_or(false),
            connection_id: r.try_get("connection_id").unwrap_or_default(),
            provider: r.try_get("provider").unwrap_or_default(),
            control_url: r.try_get("control_url").unwrap_or(None),
            auth_mode: r.try_get("auth_mode").unwrap_or_default(),
            client_id: r.try_get("client_id").unwrap_or(None),
            audience: r.try_get("audience").unwrap_or(None),
            tag: r.try_get("tag").unwrap_or(None),
        });
    }
    Ok(Json(InternalTargetsResponse { targets }))
}

#[derive(Clone, Debug)]
struct MeshEnvSummary {
    id: String,
    name: String,
    state: String,
    running: bool,
}

fn deterministic_uuid(key: &str) -> uuid::Uuid {
    let digest = Sha256::digest(key.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn host_id_for_mesh(org_id: &str, network_id: &str) -> String {
    deterministic_uuid(&format!("cw-mesh-rex:{org_id}:{network_id}")).to_string()
}

fn session_id_for_env(env_id: &str) -> String {
    if let Ok(u) = uuid::Uuid::parse_str(env_id) {
        return format!("session:{u}");
    }
    format!("session:{}", deterministic_uuid(env_id))
}

fn deterministic_id(prefix: &str, env_id: &str, sess_id: &str) -> String {
    format!(
        "{prefix}:{}",
        deterministic_uuid(&format!("cw-rex:{prefix}:{env_id}:{sess_id}"))
    )
}

/// Authenticate a Rex WebSocket upgrade via internal `cw-rex-tailnet` secret +
/// verified `X-Tailscale-User-Login` email, or via Codewire `AuthUser` extension.
async fn authenticate_rex_caller(
    state: &ApiState,
    headers: &HeaderMap,
    org_id: &str,
    network_id: &str,
    ext_user: Option<AuthUser>,
) -> Result<AuthUser, StatusCode> {
    let expected_secret = std::env::var("REX_GATEWAY_INTERNAL_SECRET").unwrap_or_default();
    authenticate_rex_caller_with_secret(
        state,
        headers,
        &expected_secret,
        org_id,
        network_id,
        ext_user,
    )
    .await
}

async fn authenticate_rex_caller_with_secret(
    state: &ApiState,
    headers: &HeaderMap,
    expected_secret: &str,
    org_id: &str,
    network_id: &str,
    ext_user: Option<AuthUser>,
) -> Result<AuthUser, StatusCode> {
    let user = if let Some(u) = ext_user {
        let active_user: Option<bool> = sqlx::query_scalar(
            "SELECT (COALESCE(enabled, FALSE) AND suspended_at IS NULL AND COALESCE(email_verified, FALSE)) \
             FROM users WHERE id = $1",
        )
        .bind(&u.user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if active_user != Some(true) {
            return Err(StatusCode::FORBIDDEN);
        }
        u
    } else {
        // Internal tsnet front-end path: require matching shared secret and verified WhoIs email.
        verify_internal_secret_against(headers, expected_secret)?;
        let login = headers
            .get("x-tailscale-user-login")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(StatusCode::FORBIDDEN)?;
        let user_id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM users \
             WHERE LOWER(email) = LOWER($1) \
               AND COALESCE(enabled, FALSE) = TRUE \
               AND suspended_at IS NULL \
               AND COALESCE(email_verified, FALSE) = TRUE",
        )
        .bind(login)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let Some(user_id) = user_id else {
            return Err(StatusCode::FORBIDDEN);
        };
        AuthUser {
            user_id,
            org_id: Some(org_id.to_owned()),
            is_admin: false,
            via_api_key: false,
        }
    };

    // Enforce per-org Rex Hub gate + org membership.
    require_rex_hub_enabled(&state.pool, &user, org_id)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;

    // Enforce per-Mesh Rex Hub enabled switch.
    let mesh_enabled: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM mesh_rex_configs WHERE org_id = $1 AND network_id = $2",
    )
    .bind(org_id)
    .bind(network_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if mesh_enabled != Some(true) {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok(user)
}

/// List authorized environments attached to `(org_id, network_id)` respecting
/// `ENVIRONMENT_VISIBILITY_PRIVATE` vs `ENVIRONMENT_VISIBILITY_ORGANIZATION`.
async fn list_mesh_environments(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    network_id: &str,
) -> Result<Vec<MeshEnvSummary>, StatusCode> {
    let role = user_org_role(&state.pool, user, org_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::FORBIDDEN)?;
    let is_org_admin = matches!(role.as_str(), "owner" | "admin");

    let rows = sqlx::query(
        r#"SELECT e.id, e.name, e.state, e.visibility, e.created_by
           FROM environments e
           INNER JOIN environment_mesh_attachments ema
                   ON ema.environment_id = e.id
           WHERE e.org_id = $1
             AND ema.network_id = $2
             AND e.state <> 'destroyed'
           ORDER BY (e.state = 'running') DESC, e.name ASC"#,
    )
    .bind(org_id)
    .bind(network_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut out = Vec::new();
    for r in rows {
        let visibility: String = r.try_get("visibility").unwrap_or_default();
        let created_by: String = r.try_get("created_by").unwrap_or_default();
        if !is_org_admin && visibility != "organization" && created_by != user.user_id {
            continue;
        }
        let state_str: String = r.try_get("state").unwrap_or_default();
        out.push(MeshEnvSummary {
            id: r.try_get("id").unwrap_or_default(),
            name: r.try_get("name").unwrap_or_default(),
            running: state_str == "running",
            state: state_str,
        });
    }
    Ok(out)
}

async fn control_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<ApiState>,
    Path((org_id, network_id)): Path<(String, String)>,
    headers: HeaderMap,
    ext_user: Option<axum::Extension<AuthUser>>,
) -> Response {
    let mesh_credential = extract_presented_credential(&headers);
    let user = match authenticate_rex_caller(
        &state,
        &headers,
        &org_id,
        &network_id,
        ext_user.map(|e| e.0),
    )
    .await
    {
        Ok(u) => u,
        Err(status) => return status.into_response(),
    };
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .protocols([CONTROL_PROTOCOL])
        .on_upgrade(move |socket| {
            handle_control(socket, state, user, org_id, network_id, mesh_credential)
        })
}

async fn data_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<ApiState>,
    Path((org_id, network_id)): Path<(String, String)>,
    headers: HeaderMap,
    ext_user: Option<axum::Extension<AuthUser>>,
) -> Response {
    let user = match authenticate_rex_caller(
        &state,
        &headers,
        &org_id,
        &network_id,
        ext_user.map(|e| e.0),
    )
    .await
    {
        Ok(u) => u,
        Err(status) => return status.into_response(),
    };
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .protocols([DATA_PROTOCOL])
        .on_upgrade(move |socket| handle_data(socket, state, user, org_id, network_id))
}

fn mint_ticket(
    org_id: &str,
    network_id: &str,
    user: &AuthUser,
    env_id: &str,
    cw_session_id: &str,
    block_id: &str,
) -> Option<String> {
    mint_ticket_in(
        &runtime(),
        org_id,
        network_id,
        user,
        env_id,
        cw_session_id,
        block_id,
        Instant::now(),
    )
}

#[allow(clippy::too_many_arguments)]
fn mint_ticket_in(
    rt: &GatewayRuntime,
    org_id: &str,
    network_id: &str,
    user: &AuthUser,
    env_id: &str,
    cw_session_id: &str,
    block_id: &str,
    now: Instant,
) -> Option<String> {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    let mut map = rt.tickets.lock().unwrap();
    if map.len() >= MAX_TICKETS {
        map.retain(|_, t| t.expires_at > now);
        if map.len() >= MAX_TICKETS {
            return None;
        }
    }
    map.insert(
        raw,
        PendingTicket {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            user: user.clone(),
            env_id: env_id.to_owned(),
            cw_session_id: cw_session_id.to_owned(),
            block_id: block_id.to_owned(),
            expires_at: now + TICKET_TTL,
        },
    );
    Some(URL_SAFE_NO_PAD.encode(raw))
}

fn take_ticket(
    raw: &[u8; 16],
    org_id: &str,
    network_id: &str,
    user_id: &str,
) -> Option<PendingTicket> {
    let rt = runtime();
    let mut map = rt.tickets.lock().unwrap();
    let ticket = map.remove(raw)?;
    if ticket.expires_at <= Instant::now()
        || ticket.org_id != org_id
        || ticket.network_id != network_id
        || ticket.user.user_id != user_id
    {
        return None;
    }
    Some(ticket)
}

fn session_summary_json(env: &MeshEnvSummary) -> Value {
    let label = if env.running {
        env.name.clone()
    } else {
        format!("{} ({})", env.name, env.state)
    };
    json!({
        "session_id": session_id_for_env(&env.id),
        "label": label,
    })
}

async fn build_session_view(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    host_id: &str,
    env: &MeshEnvSummary,
    rev: u64,
    block_map: &mut HashMap<String, (String, String)>,
) -> Value {
    let sid = session_id_for_env(&env.id);
    let sessions = if env.running {
        list_environment_daemon_sessions_core(state, user, org_id, &env.id)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut windows = Vec::new();
    for s in sessions {
        let wid = deterministic_id("window", &env.id, &s.session_id);
        let lid = deterministic_id("layer", &env.id, &s.session_id);
        let bid = deterministic_id("block", &env.id, &s.session_id);
        let label = if !s.name.is_empty() {
            s.name.clone()
        } else if let Some(cmd) = s.command.first() {
            cmd.clone()
        } else {
            "shell".to_owned()
        };
        block_map.insert(bid.clone(), (env.id.clone(), s.session_id.clone()));
        windows.push(json!({
            "window_id": wid,
            "label": label,
            "focused_block_id": bid,
            "layers": [{
                "layer_id": lid,
                "kind": "tiled",
                "bounds": [0, 0, 1, 1],
                "layout": { "rect": [0, 0, 1, 1], "block_id": bid },
                "blocks": [{
                    "block_id": bid,
                    "creator_name": TERMINAL_CREATOR,
                    "flavor": TERMINAL_FLAVOR,
                    "label": label,
                    "host_id": host_id,
                }]
            }]
        }));
    }

    let active_window_id = windows
        .first()
        .and_then(|w| w.get("window_id"))
        .cloned()
        .unwrap_or(Value::Null);

    json!({
        "session_id": sid,
        "label": env.name,
        "revision": rev,
        "active_window_id": active_window_id,
        "windows": windows,
    })
}

async fn send_text(ws: &mut WebSocket, val: Value) -> bool {
    ws.send(Message::Text(val.to_string().into())).await.is_ok()
}

async fn handle_control(
    mut ws: WebSocket,
    state: ApiState,
    user: AuthUser,
    org_id: String,
    network_id: String,
    mesh_credential: Option<PresentedMeshCredential>,
) {
    let client_id = format!("client:{}", uuid::Uuid::new_v4());
    let host_id = host_id_for_mesh(&org_id, &network_id);
    let instance_id = uuid::Uuid::new_v4().to_string();
    let started_at =
        codewire_orchestration_core::time_util::format_rfc3339(time::OffsetDateTime::now_utc());

    let Some(Ok(Message::Text(hello_text))) = ws.next().await else {
        return;
    };
    let hello: Value = match serde_json::from_str(&hello_text) {
        Ok(v) => v,
        Err(_) => return,
    };
    let req_rev = hello
        .get("api_revision")
        .and_then(Value::as_u64)
        .unwrap_or(11)
        .min(13);
    let min_rev = hello
        .get("api_min_revision")
        .and_then(Value::as_u64)
        .unwrap_or(10);
    let rev_negotiated = req_rev.max(min_rev).min(13);

    if !send_text(
        &mut ws,
        json!({
            "type": "welcome",
            "protocol": CONTROL_PROTOCOL,
            "api_revision": rev_negotiated,
            "limits": { "max_message_bytes": 4 * 1024 * 1024 },
            "client": { "id": client_id, "reconnect_token": uuid::Uuid::new_v4().to_string() },
        }),
    )
    .await
    {
        return;
    }

    let mut seq: u64 = 1;
    let mut view_rev: u64 = 1;
    let mut block_map: HashMap<String, (String, String)> = HashMap::new();
    let mut revocation_tick = tokio::time::interval(Duration::from_secs(15));
    revocation_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    revocation_tick.tick().await; // consume immediate first tick

    loop {
        let msg = tokio::select! {
            _ = revocation_tick.tick() => {
                if !is_rex_stream_still_authorized(&state, &user, &org_id, &network_id).await {
                    info!(
                        org_id = %org_id,
                        network_id = %network_id,
                        user_id = %user.user_id,
                        "rex_gateway closing control socket after access revocation"
                    );
                    let _ = ws.send(Message::Close(None)).await;
                    break;
                }
                continue;
            }
            next = ws.next() => match next {
                Some(Ok(m)) => m,
                _ => break,
            }
        };
        let text = match msg {
            Message::Text(t) => t,
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
                continue;
            }
            Message::Close(_) => break,
            _ => continue,
        };
        if !is_rex_stream_still_authorized(&state, &user, &org_id, &network_id).await {
            info!(
                org_id = %org_id,
                network_id = %network_id,
                user_id = %user.user_id,
                "rex_gateway closing control socket before RPC after access revocation"
            );
            let _ = ws.send(Message::Close(None)).await;
            break;
        }
        let req: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let payload = req.get("payload").cloned().unwrap_or_else(|| json!({}));
        seq += 1;
        debug!(org_id = %org_id, network_id = %network_id, method, "rex_gateway rpc");

        let envs = list_mesh_environments(&state, &user, &org_id, &network_id)
            .await
            .unwrap_or_default();
        let server_status = json!({
            "pid": std::process::id(),
            "instance_id": instance_id,
            "host_id": host_id,
            "started_at": started_at,
            "exit_empty": false,
            "session_count": envs.len(),
            "config": { "generation": 1, "hash": "cw-rex-gateway-v1" },
        });

        let resp_payload: Result<Value, (&'static str, String, u16)> = match method {
            "server.status" => Ok(server_status),
            "server.version" => Ok(json!({ "version": "0.1.0-cw-rex-gateway" })),
            "server.whoami" => Ok(json!({
                "principal": { "kind": "peer", "transport": "tailnet", "display": user.user_id },
                "account": user.user_id,
            })),
            "client.keymap" => Ok(json!({
                "bindings": [],
                "config": { "generation": 1, "hash": "cw-rex-gateway-v1" },
            })),
            "hosts.list" => Ok(json!({ "hosts": [] })),
            "block_creator.list" => Ok(json!({
                "creators": [{
                    "name": TERMINAL_CREATOR,
                    "description": "Codewire VM durable terminal session",
                    "flavors": [{
                        "flavor": TERMINAL_FLAVOR,
                        "title": "Shell",
                        "description": "Codewire durable VM session",
                    }],
                    "api": { "methods": {}, "events": {} }
                }]
            })),
            "session.list" | "session.attach_all" => Ok(json!({
                "sessions": envs.iter().map(session_summary_json).collect::<Vec<_>>(),
            })),
            "session.bootstrap" => {
                let sessions: Vec<Value> = envs.iter().map(session_summary_json).collect();
                let mut data_tickets = Vec::new();
                let chosen = envs.iter().find(|e| e.running).or_else(|| envs.first());
                let selected_session = if let Some(env) = chosen {
                    view_rev += 1;
                    let view = build_session_view(
                        &state,
                        &user,
                        &org_id,
                        &host_id,
                        env,
                        view_rev,
                        &mut block_map,
                    )
                    .await;
                    let sid = session_id_for_env(&env.id);
                    if let Some(ws_arr) = view.get("windows").and_then(Value::as_array) {
                        for w in ws_arr {
                            if let Some(bid) = w.get("focused_block_id").and_then(Value::as_str)
                                && let Some((eid, cw_sid)) = block_map.get(bid)
                                && let Some(ticket) =
                                    mint_ticket(&org_id, &network_id, &user, eid, cw_sid, bid)
                            {
                                data_tickets.push(json!({
                                    "session_id": sid,
                                    "block_id": bid,
                                    "data_ref_id": "terminal",
                                    "subprotocol": DATA_PROTOCOL,
                                    "ticket": ticket,
                                    "expires_in_ms": 60_000,
                                }));
                            }
                        }
                    }
                    json!({ "session": session_summary_json(env), "view": view })
                } else {
                    Value::Null
                };
                Ok(json!({
                    "client_id": client_id,
                    "server_status": server_status,
                    "attach_all": { "sessions": sessions },
                    "selected_session": selected_session,
                    "data_tickets": data_tickets,
                }))
            }
            "session.view" | "session.attach" => {
                let sid = payload
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Some(env) = envs.iter().find(|e| session_id_for_env(&e.id) == sid) {
                    view_rev += 1;
                    let view = build_session_view(
                        &state,
                        &user,
                        &org_id,
                        &host_id,
                        env,
                        view_rev,
                        &mut block_map,
                    )
                    .await;
                    if method == "session.attach" {
                        Ok(json!({ "client_id": client_id, "view": view }))
                    } else {
                        Ok(view)
                    }
                } else {
                    Err(("session_not_found", format!("unknown session {sid}"), 404))
                }
            }
            "session.create" => {
                let row = sqlx::query(
                    r#"SELECT default_preset_id, default_visibility
                       FROM mesh_rex_configs
                       WHERE org_id = $1 AND network_id = $2 AND enabled = true"#,
                )
                .bind(&org_id)
                .bind(&network_id)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten();

                let Some(r) = row else {
                    let envelope = json!({
                        "type": "response",
                        "id": id,
                        "seq": seq,
                        "error": {
                            "code": "rex_hub_disabled",
                            "message": "Rex Hub is disabled for this mesh",
                            "status": 403
                        }
                    });
                    if !send_text(&mut ws, envelope).await {
                        break;
                    }
                    continue;
                };

                let default_preset_id = r
                    .try_get::<Option<String>, _>("default_preset_id")
                    .unwrap_or(None);
                let default_visibility = r
                    .try_get::<String, _>("default_visibility")
                    .unwrap_or_else(|_| "private".to_owned());

                let label = payload
                    .get("label")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);

                let visibility = if default_visibility == "organization" {
                    EnvironmentVisibility::Organization
                } else {
                    EnvironmentVisibility::Private
                };

                let body = CreateEnvironmentBody {
                    preset_id: default_preset_id,
                    name: label,
                    network: Some(network_id.clone()),
                    mesh_credential: mesh_credential.clone(),
                    visibility,
                    ..Default::default()
                };

                match create_environment_core(&state, &user, &org_id, body).await {
                    Ok(env) => Ok(json!({
                        "session": {
                            "session_id": session_id_for_env(&env.id),
                            "label": env.name,
                        }
                    })),
                    Err(err) => Err((
                        "create_failed",
                        format!("could not create VM on mesh: {err:?}"),
                        400,
                    )),
                }
            }
            "session.destroy" => {
                // Closing a session in Rex safely stops/hibernates the VM — never destroys it.
                let sid = payload
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Some(env) = envs.iter().find(|e| session_id_for_env(&e.id) == sid) {
                    match stop_environment_core(&state, &user, &org_id, &env.id).await {
                        Ok(_) => Ok(json!({
                            "session_id": sid,
                            "stopped": true,
                        })),
                        Err(err) => {
                            Err(("stop_failed", format!("could not stop VM: {err:?}"), 400))
                        }
                    }
                } else {
                    Err(("session_not_found", format!("unknown session {sid}"), 404))
                }
            }
            "session.new_window" => {
                let sid = payload
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Some(env) = envs.iter().find(|e| session_id_for_env(&e.id) == sid) {
                    let launch = v1::LaunchSessionRequest {
                        command: vec!["/bin/bash".into(), "-l".into()],
                        working_dir: String::new(),
                        env: Vec::new(),
                        pty: true,
                        term: "xterm-256color".into(),
                        width: 120,
                        height: 36,
                        name: payload
                            .get("window_label")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        parent_session_id: None,
                        end_after_detached_seconds: 0,
                    };
                    match launch_environment_daemon_session_core(
                        &state, &user, &org_id, &env.id, launch,
                    )
                    .await
                    {
                        Ok(rec) => {
                            let wid = deterministic_id("window", &env.id, &rec.session_id);
                            let bid = deterministic_id("block", &env.id, &rec.session_id);
                            block_map.insert(bid.clone(), (env.id.clone(), rec.session_id));
                            view_rev += 1;
                            Ok(json!({
                                "window_id": wid,
                                "block_ids": [bid],
                                "revision": view_rev,
                            }))
                        }
                        Err(e) => Err(("internal", format!("launch failed: {e:?}"), 500)),
                    }
                } else {
                    Err(("session_not_found", format!("unknown session {sid}"), 404))
                }
            }
            "session.own_block" | "session.disown_block" => {
                let ids: Vec<String> = payload
                    .get("block_ids")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let blocks: Vec<Value> = ids
                    .into_iter()
                    .map(|bid| {
                        if method == "session.own_block" {
                            json!({ "block_id": bid, "owner": client_id })
                        } else {
                            json!({ "block_id": bid })
                        }
                    })
                    .collect();
                Ok(json!({ "blocks": blocks }))
            }
            "data.connect" => {
                let bid = payload
                    .get("block_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Some((eid, cw_sid)) = block_map.get(bid)
                    && envs.iter().any(|e| e.id == *eid)
                {
                    if let Some(ticket) = mint_ticket(&org_id, &network_id, &user, eid, cw_sid, bid)
                    {
                        Ok(json!({
                            "ticket": ticket,
                            "expires_in_ms": 60_000,
                            "subprotocol": DATA_PROTOCOL,
                        }))
                    } else {
                        Err((
                            "resource_exhausted",
                            "too many pending terminal tickets".to_owned(),
                            429,
                        ))
                    }
                } else {
                    Err(("not_found", format!("unknown block {bid}"), 404))
                }
            }
            "client.key" => {
                let bid = payload
                    .get("block_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let handled = if let Some(key) = payload.get("key")
                    && let Some(bytes) = keys::encode_key_event(key)
                {
                    dispatch_block_control(
                        &runtime(),
                        &org_id,
                        &network_id,
                        &user.user_id,
                        bid,
                        &envs,
                        &block_map,
                        LiveControlEvent::Input(bytes),
                    )
                } else {
                    false
                };
                Ok(json!({ "handled": handled }))
            }
            "block.event" => {
                let bid = payload
                    .get("block_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Some(ev) = payload.get("event") {
                    let bytes = match ev.get("type").and_then(Value::as_str) {
                        Some("key") => {
                            keys::encode_key_event(ev.get("payload").unwrap_or(&Value::Null))
                        }
                        Some("paste") => ev
                            .pointer("/payload/text")
                            .and_then(Value::as_str)
                            .map(|s| s.as_bytes().to_vec()),
                        _ => None,
                    };
                    if let Some(bytes) = bytes {
                        dispatch_block_control(
                            &runtime(),
                            &org_id,
                            &network_id,
                            &user.user_id,
                            bid,
                            &envs,
                            &block_map,
                            LiveControlEvent::Input(bytes),
                        );
                    }
                }
                Ok(json!({}))
            }
            "com.superlogical.terminal.write" => {
                let bid = payload
                    .get("block_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Some(data) = payload.pointer("/args/data").and_then(Value::as_str) {
                    dispatch_block_control(
                        &runtime(),
                        &org_id,
                        &network_id,
                        &user.user_id,
                        bid,
                        &envs,
                        &block_map,
                        LiveControlEvent::Input(data.as_bytes().to_vec()),
                    );
                }
                Ok(json!({}))
            }
            "com.superlogical.terminal.resize" => {
                let bid = payload
                    .get("block_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let cols = payload
                    .pointer("/args/columns")
                    .and_then(Value::as_u64)
                    .unwrap_or(120) as u16;
                let rows = payload
                    .pointer("/args/rows")
                    .and_then(Value::as_u64)
                    .unwrap_or(36) as u16;
                let cell_w = payload
                    .pointer("/args/cell_width_px")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                let cell_h = payload
                    .pointer("/args/cell_height_px")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                dispatch_block_control(
                    &runtime(),
                    &org_id,
                    &network_id,
                    &user.user_id,
                    bid,
                    &envs,
                    &block_map,
                    LiveControlEvent::Resize {
                        cols,
                        rows,
                        cell_w,
                        cell_h,
                    },
                );
                Ok(json!({}))
            }
            "com.superlogical.terminal.title" => Ok(json!({ "title": "" })),
            "com.superlogical.terminal.pwd" => Ok(json!({ "pwd": "/workspace" })),
            "com.superlogical.terminal.process" => Ok(json!({ "generation": 1 })),
            "com.superlogical.terminal.program_status" => Ok(json!({ "records": [] })),
            "com.superlogical.terminal.ports" => Ok(json!({ "status": "complete", "ports": [] })),
            "com.superlogical.terminal.modes" => Ok(json!({ "modes": [] })),
            _ => Ok(json!({})),
        };

        let envelope = match resp_payload {
            Ok(p) => json!({ "type": "response", "id": id, "seq": seq, "payload": p }),
            Err((code, message, status)) => json!({
                "type": "response", "id": id, "seq": seq,
                "error": { "code": code, "message": message, "status": status }
            }),
        };
        if !send_text(&mut ws, envelope).await {
            break;
        }
    }
}

/// Periodic revocation check for long-lived `/api/data` streams: terminates
/// immediately if the org disables Rex Hub, the Mesh disables Rex Hub, or the
/// user is disabled or removed from the organization.
async fn is_rex_stream_still_authorized(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    network_id: &str,
) -> bool {
    let active_user: Option<bool> = sqlx::query_scalar(
        "SELECT (COALESCE(enabled, FALSE) AND suspended_at IS NULL AND COALESCE(email_verified, FALSE)) \
         FROM users WHERE id = $1",
    )
    .bind(&user.user_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    if active_user != Some(true) {
        return false;
    }
    if require_rex_hub_enabled(&state.pool, user, org_id)
        .await
        .is_err()
    {
        return false;
    }
    let mesh_enabled: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM mesh_rex_configs WHERE org_id = $1 AND network_id = $2",
    )
    .bind(org_id)
    .bind(network_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    mesh_enabled == Some(true)
}

async fn handle_data(
    mut ws: WebSocket,
    state: ApiState,
    user: AuthUser,
    org_id: String,
    network_id: String,
) {
    let Some(Ok(Message::Binary(first))) = ws.next().await else {
        return;
    };
    if first.len() != 17 || first[0] != 1 {
        let _ = ws.send(Message::Binary(vec![0x82, 1].into())).await;
        return;
    }
    let Ok(raw_ticket): Result<[u8; 16], _> = first[1..17].try_into() else {
        return;
    };
    let Some(ticket) = take_ticket(&raw_ticket, &org_id, &network_id, &user.user_id) else {
        let _ = ws.send(Message::Binary(vec![0x82, 2].into())).await;
        return;
    };

    let attachment = match attach_environment_daemon_session_core(
        &state,
        &ticket.user,
        &ticket.org_id,
        &ticket.env_id,
        v1::AttachSessionRequest {
            session_id: ticket.cw_session_id.clone(),
            output_offset: 0,
            input_stream: String::new(),
            input_offset: 0,
        },
    )
    .await
    {
        Ok(a) => a,
        Err(err) => {
            warn!(env_id = %ticket.env_id, "rex_gateway attach failed: {err:?}");
            let _ = ws.send(Message::Binary(vec![0x82, 3].into())).await;
            return;
        }
    };

    // Send 32-byte WELCOME + empty 80x24 GHOSTSNP snapshot.
    let mut token = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut token);
    let nonce: u64 = rand::thread_rng().next_u64().max(1);
    let retention_ms: u32 = 60_000;
    let mut welcome = Vec::with_capacity(32);
    welcome.push(0x81);
    welcome.extend_from_slice(&token);
    welcome.extend_from_slice(&[0, 0, 0]);
    welcome.extend_from_slice(&retention_ms.to_le_bytes());
    welcome.extend_from_slice(&nonce.to_le_bytes());
    if ws.send(Message::Binary(welcome.into())).await.is_err() {
        return;
    }
    if ws
        .send(Message::Binary(EMPTY_80X24_GHOSTSNP.to_vec().into()))
        .await
        .is_err()
    {
        return;
    }

    let block_key = (
        org_id.clone(),
        network_id.clone(),
        ticket.user.user_id.clone(),
        ticket.block_id.clone(),
    );
    let (_attachment_guard, mut ctrl_rx) = register_block_attachment(&runtime(), block_key);

    let (daemon_in, mut daemon_out) = attachment.into_stream_parts();
    let mut revocation_tick = tokio::time::interval(Duration::from_secs(15));
    revocation_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    revocation_tick.tick().await; // consume immediate first tick
    info!(
        org_id = %org_id,
        env_id = %ticket.env_id,
        session_id = %ticket.cw_session_id,
        "rex_gateway streaming durable session"
    );

    loop {
        tokio::select! {
            _ = revocation_tick.tick() => {
                if !is_rex_stream_still_authorized(&state, &ticket.user, &org_id, &network_id).await {
                    info!(
                        org_id = %org_id,
                        network_id = %network_id,
                        user_id = %ticket.user.user_id,
                        "rex_gateway closing stream after access revocation"
                    );
                    let _ = ws.send(Message::Close(None)).await;
                    break;
                }
            }
            msg = daemon_out.message() => match msg {
                Ok(Some(frame)) => {
                    if let Some(v1::session_attach_message::Payload::Output(chunk)) = frame.payload
                        && !chunk.data.is_empty()
                        && ws.send(Message::Binary(chunk.data.into())).await.is_err()
                    {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            },
            ctrl = ctrl_rx.recv() => match ctrl {
                Ok(LiveControlEvent::Input(bytes)) => {
                    let _ = daemon_in.send(v1::SessionAttachMessage {
                        payload: Some(v1::session_attach_message::Payload::Input(
                            v1::SessionInput {
                                data: bytes,
                                ..Default::default()
                            },
                        )),
                    }).await;
                }
                Ok(LiveControlEvent::Resize { cols, rows, cell_w, cell_h }) => {
                    let _ = daemon_in.send(v1::SessionAttachMessage {
                        payload: Some(v1::session_attach_message::Payload::Resize(
                            v1::ResizeRequest { width: cols as i32, height: rows as i32 },
                        )),
                    }).await;
                    let meta = json!({
                        "type": "resize",
                        "cols": cols,
                        "rows": rows,
                        "cell_width_px": cell_w,
                        "cell_height_px": cell_h,
                    });
                    let apc = format!("\x1b_rex1;{nonce};{meta}\x1b\\");
                    if ws.send(Message::Binary(apc.into_bytes().into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            },
            incoming = ws.next() => match incoming {
                Some(Ok(Message::Ping(p))) => {
                    if ws.send(Message::Pong(p)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }

    let _ = daemon_in
        .send(v1::SessionAttachMessage {
            payload: Some(v1::session_attach_message::Payload::Detach(
                v1::DetachSessionRequest {
                    session_id: ticket.cw_session_id,
                },
            )),
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_snapshot_fixture_has_valid_ghostty_header() {
        assert!(EMPTY_80X24_GHOSTSNP.len() > 20);
        assert_eq!(&EMPTY_80X24_GHOSTSNP[..10], b"GHOSTSNP\x01\x00");
    }

    #[test]
    fn key_encoder_maps_common_terminal_inputs() {
        assert_eq!(
            keys::encode_key_event(&json!({"action":"press","key":"enter"})),
            Some(b"\r".to_vec())
        );
        assert_eq!(
            keys::encode_key_event(&json!({"action":"press","key":"key_c","mods":"ctrl"})),
            Some(vec![0x03])
        );
        assert_eq!(
            keys::encode_key_event(&json!({"action":"release","key":"key_c","mods":"ctrl"})),
            None
        );
        assert_eq!(
            keys::encode_key_event(&json!({"action":"press","key":"arrow_up"})),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            keys::encode_key_event(&json!({"action":"press","text":"hi"})),
            Some(b"hi".to_vec())
        );
    }

    #[test]
    fn tickets_are_scoped_and_single_use() {
        let user = AuthUser {
            user_id: "u1".into(),
            org_id: Some("org1".into()),
            is_admin: false,
            via_api_key: false,
        };
        let encoded =
            mint_ticket("org1", "mesh1", &user, "env1", "sess1", "block:1").expect("mint ticket");
        let raw: [u8; 16] = URL_SAFE_NO_PAD
            .decode(&encoded)
            .unwrap()
            .try_into()
            .unwrap();
        // Wrong org or user fails.
        assert!(take_ticket(&raw, "org2", "mesh1", "u1").is_none());
        // Already consumed by failed take -> re-mint and verify single-use success.
        let encoded2 = mint_ticket("org1", "mesh1", &user, "env1", "sess1", "block:1")
            .expect("mint second ticket");
        let raw2: [u8; 16] = URL_SAFE_NO_PAD
            .decode(&encoded2)
            .unwrap()
            .try_into()
            .unwrap();
        let taken = take_ticket(&raw2, "org1", "mesh1", "u1").expect("valid ticket");
        assert_eq!(taken.env_id, "env1");
        assert!(take_ticket(&raw2, "org1", "mesh1", "u1").is_none());
    }

    #[test]
    fn cross_user_and_cross_mesh_block_control_is_rejected() {
        let rt = Arc::new(GatewayRuntime::default());
        let env_private = MeshEnvSummary {
            id: "env-private".into(),
            name: "alice-private".into(),
            state: "running".into(),
            running: true,
        };
        let block_id = deterministic_id("block", "env-private", "sess-1");
        let (_guard_alice, mut rx_alice) = register_block_attachment(
            &rt,
            (
                "org1".into(),
                "mesh1".into(),
                "alice".into(),
                block_id.clone(),
            ),
        );

        let mut alice_map = HashMap::new();
        alice_map.insert(block_id.clone(), ("env-private".into(), "sess-1".into()));

        // Negative 1: Bob in the same org+mesh cannot inject into Alice's private VM block,
        // even if Bob guesses block_id or tries with an empty or matching block_map.
        let bob_envs: Vec<MeshEnvSummary> = Vec::new();
        assert!(!dispatch_block_control(
            &rt,
            "org1",
            "mesh1",
            "bob",
            &block_id,
            &bob_envs,
            &alice_map,
            LiveControlEvent::Input(b"rm -rf /\n".to_vec()),
        ));
        assert!(!dispatch_block_control(
            &rt,
            "org1",
            "mesh1",
            "bob",
            &block_id,
            std::slice::from_ref(&env_private),
            &alice_map,
            LiveControlEvent::Resize {
                cols: 10,
                rows: 10,
                cell_w: 0,
                cell_h: 0,
            },
        ));
        assert!(rx_alice.try_recv().is_err());

        // Negative 2: Alice on a different mesh cannot inject into mesh1's block.
        assert!(!dispatch_block_control(
            &rt,
            "org1",
            "mesh2",
            "alice",
            &block_id,
            std::slice::from_ref(&env_private),
            &alice_map,
            LiveControlEvent::Input(b"wrong-mesh".to_vec()),
        ));

        // Negative 3: Alice loses authorization for env-private (e.g. removed from authorized_envs).
        assert!(!dispatch_block_control(
            &rt,
            "org1",
            "mesh1",
            "alice",
            &block_id,
            &[],
            &alice_map,
            LiveControlEvent::Input(b"revoked".to_vec()),
        ));
        assert!(rx_alice.try_recv().is_err());

        // Positive: Alice on mesh1 with env-private authorized succeeds.
        assert!(dispatch_block_control(
            &rt,
            "org1",
            "mesh1",
            "alice",
            &block_id,
            std::slice::from_ref(&env_private),
            &alice_map,
            LiveControlEvent::Input(b"ok".to_vec()),
        ));
        assert!(matches!(
            rx_alice.try_recv(),
            Ok(LiveControlEvent::Input(bytes)) if bytes == b"ok"
        ));
    }

    #[test]
    fn concurrent_attachments_do_not_overwrite_or_tear_down_each_other() {
        let rt = Arc::new(GatewayRuntime::default());
        let env = MeshEnvSummary {
            id: "env1".into(),
            name: "vm1".into(),
            state: "running".into(),
            running: true,
        };
        let key = (
            "org1".to_owned(),
            "mesh1".to_owned(),
            "alice".to_owned(),
            "block:1".to_owned(),
        );
        let mut block_map = HashMap::new();
        block_map.insert(
            "block:1".to_owned(),
            ("env1".to_owned(), "sess1".to_owned()),
        );

        let (guard1, mut rx1) = register_block_attachment(&rt, key.clone());
        let (guard2, mut rx2) = register_block_attachment(&rt, key.clone());

        assert!(dispatch_block_control(
            &rt,
            "org1",
            "mesh1",
            "alice",
            "block:1",
            std::slice::from_ref(&env),
            &block_map,
            LiveControlEvent::Input(b"both".to_vec()),
        ));
        assert!(rx1.try_recv().is_ok());
        assert!(rx2.try_recv().is_ok());

        // Dropping the first attachment must NOT remove the second.
        drop(guard1);
        assert!(dispatch_block_control(
            &rt,
            "org1",
            "mesh1",
            "alice",
            "block:1",
            std::slice::from_ref(&env),
            &block_map,
            LiveControlEvent::Input(b"second-only".to_vec()),
        ));
        assert!(matches!(
            rx2.try_recv(),
            Ok(LiveControlEvent::Input(bytes)) if bytes == b"second-only"
        ));

        // Dropping the second cleans up the outer map entry completely.
        drop(guard2);
        assert!(rt.active_blocks.lock().unwrap().is_empty());
    }

    #[test]
    fn pending_tickets_enforce_hard_cap_and_evict_expired() {
        let rt = GatewayRuntime::default();
        let user = AuthUser {
            user_id: "u1".into(),
            org_id: Some("org1".into()),
            is_admin: false,
            via_api_key: false,
        };
        let t0 = Instant::now();
        for i in 0..MAX_TICKETS {
            assert!(
                mint_ticket_in(
                    &rt,
                    "org1",
                    "mesh1",
                    &user,
                    "env1",
                    "sess1",
                    &format!("b{i}"),
                    t0
                )
                .is_some()
            );
        }
        // All MAX_TICKETS are unexpired -> hard cap refuses additional inserts.
        assert!(
            mint_ticket_in(&rt, "org1", "mesh1", &user, "env1", "sess1", "overflow", t0).is_none()
        );
        assert_eq!(rt.tickets.lock().unwrap().len(), MAX_TICKETS);

        // Once expired, pruning reclaims all slots and minting succeeds again.
        let after_ttl = t0 + TICKET_TTL + Duration::from_secs(1);
        assert!(
            mint_ticket_in(
                &rt, "org1", "mesh1", &user, "env1", "sess1", "fresh", after_ttl
            )
            .is_some()
        );
        assert_eq!(rt.tickets.lock().unwrap().len(), 1);
    }

    #[test]
    fn verify_internal_secret_fails_closed() {
        let empty_headers = HeaderMap::new();
        assert_eq!(
            verify_internal_secret_against(&empty_headers, ""),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            verify_internal_secret_against(&empty_headers, "expected-secret"),
            Err(StatusCode::UNAUTHORIZED)
        );

        let mut wrong = HeaderMap::new();
        wrong.insert("x-rex-gateway-secret", "wrong-secret".parse().unwrap());
        assert_eq!(
            verify_internal_secret_against(&wrong, "expected-secret"),
            Err(StatusCode::UNAUTHORIZED)
        );

        let mut valid = HeaderMap::new();
        valid.insert("x-rex-gateway-secret", "expected-secret".parse().unwrap());
        assert_eq!(
            verify_internal_secret_against(&valid, "expected-secret"),
            Ok(())
        );
    }
}

#[cfg(test)]
mod database_tests;
