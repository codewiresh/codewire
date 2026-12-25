//! Registering with the kubelet, and serving it until it forgets this plugin.

use std::convert::Infallible;
use std::io;
use std::num::NonZeroU16;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio_stream::wrappers::UnixListenerStream;
use tokio_util::task::AbortOnDropHandle;
use tonic::transport::{Endpoint, Server};

use crate::plugin::{Health, KvmPlugin};
use crate::v1beta1::device_plugin_server::DevicePluginServer;
use crate::v1beta1::registration_client::RegistrationClient;
use crate::v1beta1::{DevicePluginOptions, DeviceSpec, RegisterRequest};
use crate::{
    CONTAINER_DEVICE, KUBELET_SOCKET, PLUGIN_SOCKET, RESOURCE_NAME, SEV_CONTAINER_DEVICE,
    SEV_SNP_PLUGIN_SOCKET, SEV_SNP_RESOURCE_NAME, UFFD_CONTAINER_DEVICE, UFFD_PLUGIN_SOCKET,
    UFFD_RESOURCE_NAME,
};

/// The kubelet's device plugin API version this plugin speaks.
const API_VERSION: &str = "v1beta1";

/// A kubelet that starts removes every plugin socket, then serves its own.
/// Retrying the connection for a while keeps the node from going without the
/// resource for this container's restart back-off.
const CONNECT_ATTEMPTS: u32 = 30;

/// Which host device set the plugin checks and hands to containers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceTarget {
    /// Standard KVM-only mode: advertises `codewire.sh/kvm` and exposes
    /// `kvm_device` at `/dev/kvm`.
    Kvm { kvm_device: String },
    /// Confidential AMD SEV-SNP mode: advertises `codewire.sh/sev-snp` and
    /// exposes `kvm_device` at `/dev/kvm` plus `sev_device` at `/dev/sev`.
    SevSnp {
        kvm_device: String,
        sev_device: String,
    },
    /// Userfaultfd mode: advertises `codewire.sh/userfaultfd` and exposes
    /// `uffd_device` at `/dev/userfaultfd` strictly for `cw-metal-worker`.
    Userfaultfd { uffd_device: String },
}

impl DeviceTarget {
    /// The kubelet extended resource name advertised for this target.
    #[must_use]
    pub fn resource_name(&self) -> &'static str {
        match self {
            Self::Kvm { .. } => RESOURCE_NAME,
            Self::SevSnp { .. } => SEV_SNP_RESOURCE_NAME,
            Self::Userfaultfd { .. } => UFFD_RESOURCE_NAME,
        }
    }

    /// The Unix socket filename registered under [`crate::KUBELET_PLUGIN_DIR`].
    #[must_use]
    pub fn plugin_socket(&self) -> &'static str {
        match self {
            Self::Kvm { .. } => PLUGIN_SOCKET,
            Self::SevSnp { .. } => SEV_SNP_PLUGIN_SOCKET,
            Self::Userfaultfd { .. } => UFFD_PLUGIN_SOCKET,
        }
    }

    pub(crate) fn id_prefix(&self) -> &'static str {
        match self {
            Self::Kvm { .. } => "kvm",
            Self::SevSnp { .. } => "sev-snp",
            Self::Userfaultfd { .. } => "userfaultfd",
        }
    }

    pub(crate) fn host_paths(&self) -> Vec<&Path> {
        match self {
            Self::Kvm { kvm_device } => vec![Path::new(kvm_device)],
            Self::SevSnp {
                kvm_device,
                sev_device,
            } => vec![Path::new(kvm_device), Path::new(sev_device)],
            Self::Userfaultfd { uffd_device } => vec![Path::new(uffd_device)],
        }
    }

    pub(crate) fn device_specs(&self) -> Vec<DeviceSpec> {
        match self {
            Self::Kvm { kvm_device } => vec![DeviceSpec {
                container_path: CONTAINER_DEVICE.to_owned(),
                host_path: kvm_device.clone(),
                permissions: "rw".to_owned(),
            }],
            Self::SevSnp {
                kvm_device,
                sev_device,
            } => vec![
                DeviceSpec {
                    container_path: CONTAINER_DEVICE.to_owned(),
                    host_path: kvm_device.clone(),
                    permissions: "rw".to_owned(),
                },
                DeviceSpec {
                    container_path: SEV_CONTAINER_DEVICE.to_owned(),
                    host_path: sev_device.clone(),
                    permissions: "rw".to_owned(),
                },
            ],
            Self::Userfaultfd { uffd_device } => vec![DeviceSpec {
                container_path: UFFD_CONTAINER_DEVICE.to_owned(),
                host_path: uffd_device.clone(),
                permissions: "rw".to_owned(),
            }],
        }
    }
}

/// What the plugin hands out, and where it meets the kubelet.
pub struct Config {
    /// The kubelet's device plugin directory: its socket and this plugin's.
    pub plugin_dir: PathBuf,
    /// Which host device set to monitor and hand out.
    pub target: DeviceTarget,
    /// How many Pods on the node may hold the resource at once.
    pub devices: NonZeroU16,
    /// How often the device's health and this plugin's socket are checked,
    /// and how long to wait between connection attempts to the kubelet.
    pub poll: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot remove the stale plugin socket {path}: {source}")]
    RemoveStale { path: PathBuf, source: io::Error },
    #[error("cannot listen on {path}: {source}")]
    Listen { path: PathBuf, source: io::Error },
    #[error("cannot reach the kubelet at {path}: {source}")]
    Connect {
        path: PathBuf,
        source: tonic::transport::Error,
    },
    #[error("the kubelet refused the registration: {0}")]
    Refused(Box<tonic::Status>),
    #[error("the plugin's server stopped: {0}")]
    Serve(tonic::transport::Error),
    #[error("the plugin's server stopped without an error")]
    ServerEnded,
    #[error("the plugin's server task failed: {0}")]
    Task(tokio::task::JoinError),
}

/// Serves the kubelet for as long as the process runs, registering again
/// each time a kubelet restart removes this plugin's socket.
pub async fn run(config: Config) -> Result<Infallible, Error> {
    let (health_tx, health) = watch::channel(Health::of_target(&config.target));
    let _monitor = AbortOnDropHandle::new(tokio::spawn(watch_health(
        config.target.clone(),
        config.poll,
        health_tx,
    )));
    loop {
        serve_until_forgotten(&config, health.clone()).await?;
        tracing::info!(
            resource = config.target.resource_name(),
            "this plugin's socket was removed; registering again"
        );
    }
}

async fn watch_health(target: DeviceTarget, poll: Duration, health: watch::Sender<Health>) {
    let mut ticks = tokio::time::interval(poll);
    loop {
        ticks.tick().await;
        let now = Health::of_target(&target);
        health.send_if_modified(|current| {
            if *current == now {
                return false;
            }
            tracing::warn!(
                resource = target.resource_name(),
                ?target,
                health = ?now,
                "the device set's health changed"
            );
            *current = now;
            true
        });
    }
}

/// Listens on this plugin's socket, registers it, and returns once the socket
/// at that path is no longer the one it bound.
async fn serve_until_forgotten(
    config: &Config,
    health: watch::Receiver<Health>,
) -> Result<(), Error> {
    let plugin_socket = config.target.plugin_socket();
    let resource_name = config.target.resource_name();
    let socket = config.plugin_dir.join(plugin_socket);
    match std::fs::remove_file(&socket) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(Error::RemoveStale {
                path: socket,
                source,
            });
        }
    }
    let listen_error = |source| Error::Listen {
        path: socket.clone(),
        source,
    };
    let listener = UnixListener::bind(&socket).map_err(listen_error)?;
    let bound = identity(&socket).map_err(listen_error)?;

    let plugin = KvmPlugin::new(config.devices.get(), config.target.clone(), health);
    let mut server = AbortOnDropHandle::new(tokio::spawn(
        Server::builder()
            .add_service(DevicePluginServer::new(plugin))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    ));
    register(
        &config.plugin_dir.join(KUBELET_SOCKET),
        plugin_socket,
        resource_name,
        config.poll,
    )
    .await?;
    tracing::info!(
        resource = resource_name,
        devices = config.devices.get(),
        target = ?config.target,
        "registered with the kubelet"
    );

    let mut ticks = tokio::time::interval(config.poll);
    loop {
        tokio::select! {
            ended = &mut server => {
                return Err(match ended {
                    Ok(Ok(())) => Error::ServerEnded,
                    Ok(Err(error)) => Error::Serve(error),
                    Err(error) => Error::Task(error),
                });
            }
            _ = ticks.tick() => {
                if identity(&socket).ok() != Some(bound) {
                    return Ok(());
                }
            }
        }
    }
}

fn identity(socket: &Path) -> io::Result<(u64, u64)> {
    let metadata = std::fs::symlink_metadata(socket)?;
    Ok((metadata.dev(), metadata.ino()))
}

async fn register(
    kubelet_socket: &Path,
    plugin_socket: &str,
    resource_name: &str,
    retry: Duration,
) -> Result<(), Error> {
    let mut attempt = 1;
    loop {
        match register_once(kubelet_socket, plugin_socket, resource_name).await {
            Ok(()) => return Ok(()),
            Err(error @ Error::Connect { .. }) if attempt < CONNECT_ATTEMPTS => {
                tracing::warn!(%error, attempt, "cannot reach the kubelet yet; retrying");
                attempt += 1;
                tokio::time::sleep(retry).await;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn register_once(
    kubelet_socket: &Path,
    plugin_socket: &str,
    resource_name: &str,
) -> Result<(), Error> {
    let path = kubelet_socket.to_owned();
    let connector = tower::service_fn(move |_| {
        let path = path.clone();
        async move { Ok::<_, io::Error>(TokioIo::new(UnixStream::connect(path).await?)) }
    });
    let channel = Endpoint::from_static("http://kubelet")
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .connect_with_connector(connector)
        .await
        .map_err(|source| Error::Connect {
            path: kubelet_socket.to_owned(),
            source,
        })?;
    RegistrationClient::new(channel)
        .register(RegisterRequest {
            version: API_VERSION.to_owned(),
            endpoint: plugin_socket.to_owned(),
            resource_name: resource_name.to_owned(),
            options: Some(DevicePluginOptions::default()),
        })
        .await
        .map_err(|status| Error::Refused(Box::new(status)))?;
    Ok(())
}
