//! Local VM guest-side OIDC sandbox identity bridge (#6755).
//!
//! The host supervisor opens `DaemonService.IdentityBridge` over the VM's
//! authenticated hybrid-vsock channel. Guest requests to
//! `/codewire/run/identity.sock` and the `/codewire/run/identity/<NAME>.jwt`
//! renewal loop share one [`IdentityTokens`] cache backed by
//! [`LocalIdentityTokenSource`], which forwards mint requests to the host
//! supervisor and receives `--file` audience updates from it.
//!
//! If no supervisor bridge is attached (or the host has no active `cw login`
//! organization session), mint requests fail closed with
//! [`IdentityRefusal::LocalLoginRequired`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use codewire_daemon_proto::daemon::v1::{
    self, IdentityBridgeFileAudience, IdentityBridgeGuestMessage, IdentityBridgeHostMessage,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::{Stream, StreamExt as _, wrappers::ReceiverStream};
use tonic::{Status, Streaming};
use zeroize::Zeroizing;

use crate::access::IdentityFileFields;
use crate::identity_files::IdentityFiles;
use crate::identity_socket::{
    IdentityRefusal, IdentityTokenSource, IdentityTokens, IssuedIdentityToken,
};
use crate::private_files::FileOwner;

/// Maximum time the host has to send `IdentityBridgeOpen` after opening the stream.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum time a single guest token request waits for the host supervisor's answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum concurrent in-flight token requests from one local VM.
const MAX_IN_FLIGHT: usize = 32;
/// Bounded outbound guest-to-host message queue depth.
const OUTBOUND_QUEUE: usize = 64;

pub type IdentityBridgeOutput =
    Pin<Box<dyn Stream<Item = Result<IdentityBridgeGuestMessage, Status>> + Send + 'static>>;

/// Local VM guest identity configuration passed by `codewire-vmm-guest-probe`.
#[derive(Clone, Debug)]
pub struct LocalIdentityConfig {
    pub socket_path: PathBuf,
    pub files_dir: PathBuf,
    pub owner: Option<FileOwner>,
}

type PendingResult = Result<IssuedIdentityToken, IdentityRefusal>;

struct ActiveEpoch {
    epoch_id: u64,
    outbound: mpsc::Sender<Result<IdentityBridgeGuestMessage, Status>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<PendingResult>>>,
    next_request_id: AtomicU64,
}

impl ActiveEpoch {
    fn fail_all(&self, refusal: IdentityRefusal) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        for (_, sender) in pending.drain() {
            let _ = sender.send(Err(refusal));
        }
    }
}

struct BridgeCore {
    epoch: Mutex<Option<Arc<ActiveEpoch>>>,
    next_epoch_id: AtomicU64,
}

impl BridgeCore {
    fn new() -> Self {
        Self {
            epoch: Mutex::new(None),
            next_epoch_id: AtomicU64::new(1),
        }
    }

    fn current_epoch(&self) -> Option<Arc<ActiveEpoch>> {
        self.epoch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn replace_epoch(&self, next: Option<Arc<ActiveEpoch>>) {
        let previous = {
            let mut guard = self.epoch.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *guard, next)
        };
        if let Some(previous) = previous {
            previous.fail_all(IdentityRefusal::IdentityUnavailable);
        }
    }

    fn clear_if_matches(&self, epoch_id: u64) {
        let removed = {
            let mut guard = self.epoch.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.as_ref().is_some_and(|e| e.epoch_id == epoch_id) {
                guard.take()
            } else {
                None
            }
        };
        if let Some(removed) = removed {
            removed.fail_all(IdentityRefusal::IdentityUnavailable);
        }
    }
}

/// Token source backed by the local VM's host-supervisor `IdentityBridge`.
#[derive(Clone)]
pub struct LocalIdentityTokenSource {
    core: Arc<BridgeCore>,
}

impl IdentityTokenSource for LocalIdentityTokenSource {
    async fn issue(&self, resource: &str) -> Result<IssuedIdentityToken, IdentityRefusal> {
        if resource.is_empty()
            || resource.len() > codewire_daemon_proto::IDENTITY_RESOURCE_MAX_BYTES
        {
            return Err(IdentityRefusal::InvalidTarget);
        }
        let Some(epoch) = self.core.current_epoch() else {
            return Err(IdentityRefusal::LocalLoginRequired);
        };
        let (tx, rx) = oneshot::channel();
        let request_id = epoch.next_request_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut pending = epoch.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if pending.len() >= MAX_IN_FLIGHT {
                return Err(IdentityRefusal::ResourceExhausted);
            }
            pending.insert(request_id, tx);
        }
        let message = IdentityBridgeGuestMessage {
            payload: Some(v1::identity_bridge_guest_message::Payload::TokenRequest(
                v1::IdentityBridgeTokenRequest {
                    request_id,
                    resource: resource.to_owned(),
                },
            )),
        };
        if epoch.outbound.send(Ok(message)).await.is_err() {
            epoch
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&request_id);
            return Err(IdentityRefusal::IdentityUnavailable);
        }
        match tokio::time::timeout(REQUEST_TIMEOUT, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_closed)) => Err(IdentityRefusal::IdentityUnavailable),
            Err(_elapsed) => {
                epoch
                    .pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&request_id);
                Err(IdentityRefusal::IdentityUnavailable)
            }
        }
    }
}

/// Guest daemon handle to the local VM OIDC identity bridge.
#[derive(Clone)]
pub struct LocalIdentityBridge {
    core: Arc<BridgeCore>,
    tokens: Arc<IdentityTokens<LocalIdentityTokenSource>>,
    files_tx: Arc<watch::Sender<Option<IdentityFiles>>>,
}

impl Default for LocalIdentityBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalIdentityBridge {
    pub fn new() -> Self {
        let core = Arc::new(BridgeCore::new());
        let source = LocalIdentityTokenSource {
            core: Arc::clone(&core),
        };
        let tokens = Arc::new(IdentityTokens::new(source));
        let (files_tx, _) = watch::channel(None);
        Self {
            core,
            tokens,
            files_tx: Arc::new(files_tx),
        }
    }

    pub fn tokens(&self) -> Arc<IdentityTokens<LocalIdentityTokenSource>> {
        Arc::clone(&self.tokens)
    }

    pub fn subscribe_files(&self) -> watch::Receiver<Option<IdentityFiles>> {
        self.files_tx.subscribe()
    }

    /// Clear cached tokens, drop any active bridge epoch, and remove projected
    /// token files (called on VM checkpoint resume/fork and daemon shutdown).
    pub fn clear_for_resume(&self) {
        self.tokens.clear_cache();
        self.core.replace_epoch(None);
        let _ = self.files_tx.send(Some(IdentityFiles::default()));
    }

    pub fn shutdown(&self) {
        self.core.replace_epoch(None);
    }

    /// Accept one authenticated host supervisor `IdentityBridge` stream.
    pub async fn connect(
        &self,
        mut input: Streaming<IdentityBridgeHostMessage>,
    ) -> Result<IdentityBridgeOutput, Status> {
        let first = tokio::time::timeout(OPEN_TIMEOUT, input.next())
            .await
            .map_err(|_| Status::deadline_exceeded("timed out waiting for identity bridge open"))?
            .ok_or_else(|| Status::invalid_argument("identity bridge closed before open"))?
            .map_err(|status| {
                Status::unavailable(format!("identity bridge open failed: {status}"))
            })?;
        let Some(v1::identity_bridge_host_message::Payload::Open(open)) = first.payload else {
            return Err(Status::invalid_argument(
                "first identity bridge message must be open",
            ));
        };

        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_QUEUE);
        let epoch_id = self.core.next_epoch_id.fetch_add(1, Ordering::Relaxed);
        let epoch = Arc::new(ActiveEpoch {
            epoch_id,
            outbound: outbound_tx,
            pending: Mutex::new(HashMap::new()),
            next_request_id: AtomicU64::new(1),
        });
        self.core.replace_epoch(Some(Arc::clone(&epoch)));
        self.apply_files(open.authenticated, &open.file_audiences);

        let core = Arc::clone(&self.core);
        let tokens = Arc::clone(&self.tokens);
        let files_tx = Arc::clone(&self.files_tx);
        tokio::spawn(async move {
            while let Some(frame) = input.next().await {
                let Ok(message) = frame else {
                    break;
                };
                match message.payload {
                    Some(v1::identity_bridge_host_message::Payload::TokenResponse(response)) => {
                        let sender = epoch
                            .pending
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&response.request_id);
                        if let Some(sender) = sender {
                            let _ = sender.send(parse_token_response(response));
                        }
                    }
                    Some(v1::identity_bridge_host_message::Payload::FilesUpdate(update)) => {
                        apply_files_update(
                            &tokens,
                            &files_tx,
                            update.authenticated,
                            &update.file_audiences,
                        );
                    }
                    Some(v1::identity_bridge_host_message::Payload::Open(_)) | None => {
                        break;
                    }
                }
            }
            core.clear_if_matches(epoch_id);
        });

        Ok(Box::pin(ReceiverStream::new(outbound_rx)))
    }

    fn apply_files(&self, authenticated: bool, raw: &[IdentityBridgeFileAudience]) {
        apply_files_update(&self.tokens, &self.files_tx, authenticated, raw);
    }
}

fn apply_files_update(
    tokens: &IdentityTokens<LocalIdentityTokenSource>,
    files_tx: &watch::Sender<Option<IdentityFiles>>,
    authenticated: bool,
    raw: &[IdentityBridgeFileAudience],
) {
    if !authenticated {
        tokens.clear_cache();
        let _ = files_tx.send(Some(IdentityFiles::default()));
        return;
    }
    let fields: Vec<IdentityFileFields<'_>> = raw
        .iter()
        .map(|entry| IdentityFileFields {
            audience: &entry.audience,
            file_name: &entry.file_name,
        })
        .collect();
    let parsed = IdentityFiles::from_fields(&fields);
    let _ = files_tx.send(Some(parsed));
}

fn parse_token_response(response: v1::IdentityBridgeTokenResponse) -> PendingResult {
    match response.result {
        Some(v1::identity_bridge_token_response::Result::Issued(issued)) => {
            if issued.token.is_empty() || issued.expires_at <= 0 {
                return Err(IdentityRefusal::IdentityUnavailable);
            }
            Ok(IssuedIdentityToken {
                token: Zeroizing::new(issued.token),
                expires_at: issued.expires_at,
            })
        }
        Some(v1::identity_bridge_token_response::Result::Refusal(name)) => {
            Err(IdentityRefusal::from_name(&name).unwrap_or(IdentityRefusal::Unrecognized))
        }
        None => Err(IdentityRefusal::IdentityUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unattached_bridge_refuses_with_local_login_required() {
        let bridge = LocalIdentityBridge::new();
        let tokens = bridge.tokens();
        let error = tokens
            .token("https://k8s.walk.example")
            .await
            .err()
            .expect("must fail closed");
        assert_eq!(error, IdentityRefusal::LocalLoginRequired);
    }

    #[test]
    fn parse_token_response_maps_issued_and_named_refusals() {
        let ok = parse_token_response(v1::IdentityBridgeTokenResponse {
            request_id: 1,
            result: Some(v1::identity_bridge_token_response::Result::Issued(
                v1::IdentityBridgeIssuedToken {
                    token: "a.b.c".into(),
                    expires_at: 1_800_000_000,
                },
            )),
        })
        .unwrap();
        assert_eq!(ok.token.as_str(), "a.b.c");
        assert_eq!(ok.expires_at, 1_800_000_000);

        for (name, expected) in [
            ("local_login_required", IdentityRefusal::LocalLoginRequired),
            ("invalid_target", IdentityRefusal::InvalidTarget),
            ("identity_stopped", IdentityRefusal::IdentityStopped),
            ("resource_exhausted", IdentityRefusal::ResourceExhausted),
            ("identity_unavailable", IdentityRefusal::IdentityUnavailable),
            ("key_not_yet_published", IdentityRefusal::KeyNotYetPublished),
            ("future_unknown_code", IdentityRefusal::Unrecognized),
        ] {
            let err = parse_token_response(v1::IdentityBridgeTokenResponse {
                request_id: 2,
                result: Some(v1::identity_bridge_token_response::Result::Refusal(
                    name.into(),
                )),
            })
            .err()
            .unwrap();
            assert_eq!(err, expected, "{name}");
        }
    }

    #[test]
    fn files_update_parses_when_authenticated_and_clears_when_signed_out() {
        let bridge = LocalIdentityBridge::new();
        let rx = bridge.subscribe_files();
        bridge.apply_files(
            true,
            &[IdentityBridgeFileAudience {
                audience: "https://vault.example".into(),
                file_name: "vault".into(),
            }],
        );
        let list = rx.borrow().clone().unwrap();
        assert_eq!(list.files().len(), 1);
        assert_eq!(list.files()[0].name(), "vault");
        assert_eq!(list.files()[0].audience(), "https://vault.example");

        bridge.apply_files(false, &[]);
        let cleared = rx.borrow().clone().unwrap();
        assert!(cleared.files().is_empty());
    }

    #[tokio::test]
    async fn identity_bridge_serves_mode_0600_socket_and_proxies_mint_and_offline_refusal() {
        use std::os::unix::fs::PermissionsExt as _;

        use crate::client::SessionClient;
        use crate::identity_socket::{FetchError, fetch};

        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("identity.sock");
        let files_dir = dir.path().join("identity");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let token_auth = crate::DaemonAuthToken::new("test-daemon-token").unwrap();
        let config = crate::Config {
            listen_addr: "127.0.0.1:0".into(),
            workspace_root: dir.path().to_path_buf(),
            home_root: dir.path().to_path_buf(),
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: token_auth.clone(),
            managed_credential_clients: Default::default(),
            interception: None,
            process_execution: crate::execution::ProcessExecution::Native,
            host: None,
            launch_projection: None,
            credential_bridge: None,
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        };
        let server = tokio::spawn(crate::server::serve_local_identity_for_tests(
            config,
            LocalIdentityConfig {
                socket_path: socket_path.clone(),
                files_dir,
                owner: None,
            },
            incoming,
            async move {
                let _ = shutdown_rx.await;
            },
        ));

        // Wait briefly for the Unix socket to be bound.
        for _ in 0..50 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mode = std::fs::symlink_metadata(&socket_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "identity.sock must be mode 0600");

        // Before any supervisor attaches, requests fail closed with LocalLoginRequired.
        assert_eq!(
            fetch(&socket_path, "https://k8s.walk.example").await,
            Err(FetchError::Refused(IdentityRefusal::LocalLoginRequired))
        );

        // Attach the host supervisor side of IdentityBridge.
        let client = SessionClient::connect(format!("http://{addr}"), token_auth.expose_secret())
            .await
            .unwrap();
        let mut conn = client.open_identity_bridge(true, Vec::new()).await.unwrap();
        let sender = conn.sender();
        let host_task = tokio::spawn(async move {
            while let Ok(Some(req)) = conn.next_request().await {
                if req.resource == "https://k8s.walk.example" {
                    let exp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        + 300;
                    sender
                        .send_issued(
                            req.request_id,
                            "eyJ0eXAiOiJKV1QifQ.eyJwbGFjZW1lbnQiOiJsb2NhbCJ9.sig".into(),
                            exp,
                        )
                        .await
                        .unwrap();
                } else {
                    sender
                        .send_refusal(req.request_id, "invalid_target")
                        .await
                        .unwrap();
                }
            }
        });

        let jwt = fetch(&socket_path, "https://k8s.walk.example")
            .await
            .unwrap();
        assert_eq!(
            jwt.as_str(),
            "eyJ0eXAiOiJKV1QifQ.eyJwbGFjZW1lbnQiOiJsb2NhbCJ9.sig"
        );

        assert_eq!(
            fetch(&socket_path, "https://unregistered.example").await,
            Err(FetchError::Refused(IdentityRefusal::InvalidTarget))
        );

        host_task.abort();
        let _ = shutdown_tx.send(());
        let _ = server.await;
    }
}
