//! The device plugin service the kubelet calls on this plugin's socket.

use std::os::unix::fs::FileTypeExt;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::watch;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

use crate::serve::DeviceTarget;
use crate::v1beta1::device_plugin_server::DevicePlugin;
use crate::v1beta1::{
    AllocateRequest, AllocateResponse, ContainerAllocateResponse, Device, DevicePluginOptions,
    Empty, ListAndWatchResponse, PreStartContainerRequest, PreStartContainerResponse,
    PreferredAllocationRequest, PreferredAllocationResponse,
};

/// Whether the node's required device set can be handed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Health {
    Healthy,
    Unhealthy,
}

impl Health {
    /// A device set is usable only when every required host path is a character
    /// device.
    pub(crate) fn of_target(target: &DeviceTarget) -> Self {
        let all_char = target.host_paths().into_iter().all(|device| {
            std::fs::metadata(device)
                .map(|metadata| metadata.file_type().is_char_device())
                .unwrap_or(false)
        });
        if all_char {
            Self::Healthy
        } else {
            Self::Unhealthy
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Unhealthy => "Unhealthy",
        }
    }
}

/// Every advertised device hands out the same host device set: the count only
/// bounds how many Pods on the node may hold it at once.
pub(crate) struct KvmPlugin {
    ids: Arc<[String]>,
    target: DeviceTarget,
    health: watch::Receiver<Health>,
}

impl KvmPlugin {
    pub(crate) fn new(count: u16, target: DeviceTarget, health: watch::Receiver<Health>) -> Self {
        let prefix = target.id_prefix();
        let ids = (0..count)
            .map(|index| format!("{prefix}-{index}"))
            .collect();
        Self {
            ids,
            target,
            health,
        }
    }
}

/// The health now, then again each time it changes.
fn health_updates(mut health: watch::Receiver<Health>) -> impl Stream<Item = Health> {
    health.mark_changed();
    futures::stream::unfold(health, |mut health| async move {
        health.changed().await.ok()?;
        let now = *health.borrow_and_update();
        Some((now, health))
    })
}

type DeviceStream = Pin<Box<dyn Stream<Item = Result<ListAndWatchResponse, Status>> + Send>>;

#[tonic::async_trait]
impl DevicePlugin for KvmPlugin {
    async fn get_device_plugin_options(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<DevicePluginOptions>, Status> {
        Ok(Response::new(DevicePluginOptions::default()))
    }

    type ListAndWatchStream = DeviceStream;

    async fn list_and_watch(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Self::ListAndWatchStream>, Status> {
        let ids = Arc::clone(&self.ids);
        let updates = health_updates(self.health.clone()).map(move |health| {
            let devices = ids
                .iter()
                .map(|id| Device {
                    id: id.clone(),
                    health: health.as_str().to_owned(),
                    topology: None,
                })
                .collect();
            Ok(ListAndWatchResponse { devices })
        });
        Ok(Response::new(Box::pin(updates)))
    }

    async fn get_preferred_allocation(
        &self,
        _request: Request<PreferredAllocationRequest>,
    ) -> Result<Response<PreferredAllocationResponse>, Status> {
        Err(Status::unimplemented(
            "every device is the same; registration does not offer a preference",
        ))
    }

    async fn allocate(
        &self,
        request: Request<AllocateRequest>,
    ) -> Result<Response<AllocateResponse>, Status> {
        let mut container_responses = Vec::new();
        for container in request.into_inner().container_requests {
            if let Some(unknown) = container
                .devices_ids
                .iter()
                .find(|id| !self.ids.contains(id))
            {
                return Err(Status::invalid_argument(format!(
                    "device {unknown:?} is not one this plugin advertised"
                )));
            }
            container_responses.push(ContainerAllocateResponse {
                devices: self.target.device_specs(),
                ..ContainerAllocateResponse::default()
            });
        }
        Ok(Response::new(AllocateResponse {
            container_responses,
        }))
    }

    async fn pre_start_container(
        &self,
        _request: Request<PreStartContainerRequest>,
    ) -> Result<Response<PreStartContainerResponse>, Status> {
        Ok(Response::new(PreStartContainerResponse {}))
    }
}
