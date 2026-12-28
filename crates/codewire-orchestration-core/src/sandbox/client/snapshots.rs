//! Kubernetes calls of a hosted disk snapshot (#3046 H1). They stand apart from
//! the rest of [`SandboxClient`] so the runtime driver's extraction (#3628) can
//! move them whole. Every call is idempotent, keyed by the snapshot's id.

use super::*;
use crate::sandbox::snapshots::{
    CaptureKind, ClearingOpts, LABEL_SOURCE_VOLUME_MODE, VolumeMode, clearing_capture_name,
    clearing_capture_volume_name, kept_capture_name, raw_capture_name,
    render_direct_clearing_objects, render_volume_snapshot,
};

/// What a VolumeSnapshot's status says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeSnapshotProgress {
    Pending,
    Ready {
        restore_size: String,
    },
    /// The driver reported an error. Its message isn't kept: it may name
    /// anything the driver saw.
    Failed,
}

/// Whether deleting a capture's objects includes the kept snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptSnapshot {
    Retain,
    Delete,
}

/// Where the clearing container stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClearingProgress {
    Pending,
    /// With the container's termination message: a Block clearing's report
    /// line, counts only.
    Succeeded {
        report: Option<String>,
    },
    Failed,
}

/// True when `VolumeSnapshot.status.error.message` reports a transient CSI
/// transport/timeout error that `external-snapshotter` automatically retries
/// in-place on the same `VolumeSnapshot` object. Keeping the wait open until
/// the outer capture timeout lets the retry succeed instead of aborting live
/// snapshots on a single CSI RPC deadline.
fn is_transient_snapshot_driver_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("deadlineexceeded")
        || lower.contains("context deadline exceeded")
        || lower.contains("code = unavailable")
        || lower.contains("code = resourceexhausted")
        || lower.contains("code = aborted")
}

fn volume_snapshot_progress(object: &DynamicObject) -> VolumeSnapshotProgress {
    let status = object.data.get("status");
    let ready = status
        .and_then(|status| status.get("readyToUse"))
        .and_then(Value::as_bool)
        == Some(true);
    if !ready
        && let Some(message) = status
            .and_then(|status| status.pointer("/error/message"))
            .and_then(Value::as_str)
        && !is_transient_snapshot_driver_error(message)
    {
        return VolumeSnapshotProgress::Failed;
    }
    match status
        .and_then(|status| status.get("restoreSize"))
        .and_then(Value::as_str)
    {
        Some(size) if ready => VolumeSnapshotProgress::Ready {
            restore_size: size.to_owned(),
        },
        _ => VolumeSnapshotProgress::Pending,
    }
}

fn restore_size_gib_from_progress(
    name: &str,
    progress: &VolumeSnapshotProgress,
) -> anyhow::Result<i64> {
    match progress {
        VolumeSnapshotProgress::Ready { restore_size } => {
            let bytes =
                crate::sandbox::snapshots::quantity_bytes(restore_size).ok_or_else(|| {
                    anyhow::anyhow!(
                        "VolumeSnapshot {name} has unreadable restoreSize {restore_size:?}"
                    )
                })?;
            let gib = u64::try_from(bytes).unwrap_or(0).div_ceil(1 << 30);
            i64::try_from(gib).map_err(|_| {
                anyhow::anyhow!("VolumeSnapshot {name} restoreSize {restore_size:?} overflows GiB")
            })
        }
        VolumeSnapshotProgress::Pending => {
            anyhow::bail!("VolumeSnapshot {name} is not ready")
        }
        VolumeSnapshotProgress::Failed => {
            anyhow::bail!("VolumeSnapshot {name} failed")
        }
    }
}

fn clearing_progress(pod: &Pod) -> ClearingProgress {
    match pod
        .status
        .as_ref()
        .and_then(|status| status.phase.as_deref())
    {
        Some("Succeeded") => ClearingProgress::Succeeded {
            report: pod
                .status
                .as_ref()
                .and_then(|status| status.container_statuses.as_ref())
                .and_then(|statuses| statuses.iter().find(|status| status.name == "clear"))
                .and_then(|status| status.state.as_ref())
                .and_then(|state| state.terminated.as_ref())
                .and_then(|terminated| terminated.message.clone()),
        },
        Some("Failed") => ClearingProgress::Failed,
        _ => ClearingProgress::Pending,
    }
}

impl SandboxClient {
    fn volume_snapshots(&self) -> Api<DynamicObject> {
        let gvk = GroupVersionKind::gvk("snapshot.storage.k8s.io", "v1", "VolumeSnapshot");
        let resource = ApiResource::from_gvk_with_plural(&gvk, "volumesnapshots");
        Api::namespaced_with(self.client.clone(), &self.namespace, &resource)
    }

    /// Create the VolumeSnapshot `name` of `source_pvc`, or find it. A raw
    /// snapshot records `source_mode`.
    pub async fn ensure_volume_snapshot(
        &self,
        name: &str,
        snapshot_id: &str,
        source_pvc: &str,
        snapshot_class: &str,
        source_mode: Option<VolumeMode>,
    ) -> anyhow::Result<super::super::snapshots::SnapshotCreateOutcome> {
        let rendered = render_volume_snapshot(
            &self.namespace,
            name,
            snapshot_id,
            source_pvc,
            snapshot_class,
            source_mode,
        );
        let object: DynamicObject = serde_json::from_value(rendered)?;
        match self
            .volume_snapshots()
            .create(&PostParams::default(), &object)
            .await
        {
            Ok(_) => Ok(super::super::snapshots::SnapshotCreateOutcome::Created),
            Err(kube::Error::Api(error)) if error.code == 409 => {
                Ok(super::super::snapshots::SnapshotCreateOutcome::AlreadyExists)
            }
            Err(error) => Err(anyhow::anyhow!("create VolumeSnapshot {name}: {error}")),
        }
    }

    /// The source volume mode the raw snapshot of `kind` + `capture_id` recorded.
    pub async fn raw_capture_volume_mode(
        &self,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        let name = raw_capture_name(kind, capture_id);
        let object = self
            .volume_snapshots()
            .get(&name)
            .await
            .map_err(|error| anyhow::anyhow!("get VolumeSnapshot {name}: {error}"))?;
        let label = object
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SOURCE_VOLUME_MODE))
            .map(String::as_str);
        VolumeMode::from_label(label)
            .ok_or_else(|| anyhow::anyhow!("VolumeSnapshot {name} records an unknown volume mode"))
    }

    /// The source volume mode the raw snapshot of `snapshot_id` recorded.
    pub async fn raw_snapshot_volume_mode(&self, snapshot_id: &str) -> anyhow::Result<VolumeMode> {
        self.raw_capture_volume_mode(CaptureKind::Snapshot, snapshot_id)
            .await
    }

    pub async fn volume_snapshot_progress(
        &self,
        name: &str,
    ) -> anyhow::Result<VolumeSnapshotProgress> {
        let object = self
            .volume_snapshots()
            .get(name)
            .await
            .map_err(|error| anyhow::anyhow!("get VolumeSnapshot {name}: {error}"))?;
        Ok(volume_snapshot_progress(&object))
    }

    /// Read a ready `VolumeSnapshot`'s `status.restoreSize` rounded up to whole
    /// GiB, which is the CSI lower bound on any PVC restored from it (#7157).
    pub async fn snapshot_restore_gib(&self, name: &str) -> anyhow::Result<i64> {
        let progress = self.volume_snapshot_progress(name).await?;
        restore_size_gib_from_progress(name, &progress)
    }

    /// When `opts` restores from a `VolumeSnapshot`, record its CSI
    /// `status.restoreSize` floor on `opts.workspace_source_snapshot_min_gib`
    /// so the rendered PVC never falls below `restoreSize` (#7157).
    pub async fn resolve_source_snapshot_restore_floor(
        &self,
        opts: &mut TemplateOpts,
    ) -> anyhow::Result<()> {
        let Some(snapshot) = opts.workspace_source_snapshot.as_deref() else {
            return Ok(());
        };
        opts.workspace_source_snapshot_min_gib = Some(self.snapshot_restore_gib(snapshot).await?);
        Ok(())
    }

    /// Resolve any source `VolumeSnapshot` `restoreSize` floor onto `opts` and
    /// ensure its per-environment `SandboxTemplate` exists (#7157).
    pub async fn ensure_cold_claim_template(&self, opts: &mut TemplateOpts) -> anyhow::Result<()> {
        self.resolve_source_snapshot_restore_floor(opts).await?;
        self.ensure_sandbox_template(opts).await
    }

    /// Wait until the VolumeSnapshot `name` is ready, and return its size. An
    /// error the driver reports ends the wait. Uses a Kubernetes `Watch` from
    /// the observed `resourceVersion` so readiness wakes immediately instead of
    /// sleeping through 250ms poll intervals (#7140).
    pub async fn wait_for_volume_snapshot(
        &self,
        name: &str,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        use futures::StreamExt as _;
        use kube::api::{WatchEvent, WatchParams};

        let api = self.volume_snapshots();
        let wait = async {
            let poll_interval = Duration::from_millis(250);
            let mut watch_allowed = true;
            loop {
                let object = api
                    .get(name)
                    .await
                    .map_err(|error| anyhow::anyhow!("get VolumeSnapshot {name}: {error}"))?;
                match volume_snapshot_progress(&object) {
                    VolumeSnapshotProgress::Ready { restore_size } => return Ok(restore_size),
                    VolumeSnapshotProgress::Failed => {
                        anyhow::bail!("VolumeSnapshot {name} failed")
                    }
                    VolumeSnapshotProgress::Pending => {}
                }
                if !watch_allowed {
                    tokio::time::sleep(poll_interval).await;
                    continue;
                }
                let version = object.metadata.resource_version.as_deref().unwrap_or("");
                let fallback = Duration::from_secs(2);
                let mut saw_change = false;
                let mut forbidden = false;
                let changed = async {
                    let params = WatchParams::default()
                        .fields(&format!("metadata.name={name}"))
                        .timeout(fallback.as_secs().clamp(1, 290) as u32)
                        .disable_bookmarks();
                    let events = match api.watch(&params, version).await {
                        Ok(events) => events,
                        Err(kube::Error::Api(error)) if error.code == 403 => {
                            forbidden = true;
                            return;
                        }
                        Err(_) => return,
                    };
                    let mut events = std::pin::pin!(events);
                    while let Some(event) = events.next().await {
                        match event {
                            Ok(
                                WatchEvent::Added(_)
                                | WatchEvent::Modified(_)
                                | WatchEvent::Deleted(_),
                            ) => {
                                saw_change = true;
                                return;
                            }
                            Ok(WatchEvent::Error(error)) if error.code == 403 => {
                                forbidden = true;
                                return;
                            }
                            Err(kube::Error::Api(error)) if error.code == 403 => {
                                forbidden = true;
                                return;
                            }
                            Ok(WatchEvent::Error(_)) | Err(_) => return,
                            Ok(WatchEvent::Bookmark(_)) => {}
                        }
                    }
                };
                let timed_out = tokio::time::timeout(fallback, changed).await.is_err();
                if forbidden {
                    watch_allowed = false;
                }
                if !saw_change && !timed_out {
                    tokio::time::sleep(poll_interval).await;
                }
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .map_err(|_| anyhow::anyhow!("VolumeSnapshot {name} was not ready in time"))?
    }

    /// Create a clearing PVC + Pod directly (#7414). Every write is idempotent
    /// on 409 Conflict.
    pub async fn ensure_clearing_sandbox(&self, opts: &ClearingOpts<'_>) -> anyhow::Result<()> {
        let objects = render_direct_clearing_objects(&self.namespace, opts)?;
        match self
            .persistent_volume_claims()
            .create(&PostParams::default(), &objects.pvc)
            .await
        {
            Ok(_) => {}
            Err(kube::Error::Api(error)) if error.code == 409 => {}
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "create direct clearing PVC {}: {error}",
                    objects.pvc_name
                ));
            }
        }
        match self
            .pods()
            .create(&PostParams::default(), &objects.pod)
            .await
        {
            Ok(_) => {}
            Err(kube::Error::Api(error)) if error.code == 409 => {}
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "create direct clearing Pod {}: {error}",
                    objects.pod_name
                ));
            }
        }
        Ok(())
    }

    /// Whether the clearing container has finished for `kind` + `capture_id`.
    pub async fn clearing_capture_progress(
        &self,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        let name = clearing_capture_name(kind, capture_id);
        let pod = self
            .pods()
            .get_opt(&name)
            .await
            .map_err(|error| anyhow::anyhow!("get clearing Pod: {error}"))?;
        Ok(pod
            .as_ref()
            .map_or(ClearingProgress::Pending, clearing_progress))
    }

    /// Whether the clearing container has finished. Its Pod's name is its claim's.
    pub async fn clearing_progress(&self, snapshot_id: &str) -> anyhow::Result<ClearingProgress> {
        self.clearing_capture_progress(CaptureKind::Snapshot, snapshot_id)
            .await
    }

    /// Delete the clearing Pod for `kind` + `capture_id` and wait until it is
    /// gone, which is when its filesystem is unmounted.
    pub async fn stop_clearing_capture_pod(
        &self,
        kind: CaptureKind,
        capture_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let name = clearing_capture_name(kind, capture_id);
        let pods = self.pods();
        delete_object("clearing Pod", &pods, &name).await?;
        let wait = async {
            while pods
                .get_opt(&name)
                .await
                .map_err(|error| anyhow::anyhow!("get clearing Pod: {error}"))?
                .is_some()
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            anyhow::Ok(())
        };
        tokio::time::timeout(timeout, wait)
            .await
            .map_err(|_| anyhow::anyhow!("clearing Pod was not gone in time"))?
    }

    /// Delete the clearing Pod for a snapshot and wait until it is gone, which
    /// is when its filesystem is unmounted.
    pub async fn stop_clearing_pod(
        &self,
        snapshot_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.stop_clearing_capture_pod(CaptureKind::Snapshot, snapshot_id, timeout)
            .await
    }

    /// Delete a capture's objects for `kind` + `capture_id`: its clearing Pod,
    /// its volume and the raw snapshot, and with [`KeptSnapshot::Delete`] the
    /// kept one too.
    pub async fn delete_capture_objects_for(
        &self,
        kind: CaptureKind,
        capture_id: &str,
        kept: KeptSnapshot,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let name = clearing_capture_name(kind, capture_id);
        let volume = clearing_capture_volume_name(kind, capture_id);
        let raw = raw_capture_name(kind, capture_id);
        let kept_name = kept_capture_name(kind, capture_id);
        let snapshots = self.volume_snapshots();
        let volumes = self.persistent_volume_claims();
        let pods = self.pods();
        let mut first_error = None;
        let mut note = |result: anyhow::Result<()>| {
            if let Err(error) = result
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        };

        if kept == KeptSnapshot::Delete {
            note(delete_object("VolumeSnapshot", &snapshots, &kept_name).await);
        }
        note(delete_object("clearing Pod", &pods, &name).await);
        note(delete_object("clearing volume", &volumes, &volume).await);
        note(delete_object("VolumeSnapshot", &snapshots, &raw).await);

        let (kept_gone, pod_gone, volume_gone, raw_gone) = tokio::join!(
            async {
                if kept == KeptSnapshot::Delete {
                    wait_until_gone("VolumeSnapshot", &snapshots, &kept_name, timeout).await
                } else {
                    Ok(())
                }
            },
            wait_until_gone("clearing Pod", &pods, &name, timeout),
            wait_until_gone("clearing volume", &volumes, &volume, timeout),
            wait_until_gone("VolumeSnapshot", &snapshots, &raw, timeout),
        );
        note(kept_gone);
        note(pod_gone);
        note(volume_gone);
        note(raw_gone);

        first_error.map_or(Ok(()), Err)
    }

    /// Delete a snapshot capture's objects (`CaptureKind::Snapshot`).
    pub async fn delete_capture_objects(
        &self,
        snapshot_id: &str,
        kept: KeptSnapshot,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.delete_capture_objects_for(CaptureKind::Snapshot, snapshot_id, kept, timeout)
            .await
    }
}

async fn delete_object<K>(what: &str, api: &Api<K>, name: &str) -> anyhow::Result<()>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    match api.delete(name, &DeleteParams::default()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(error)) if error.code == 404 => Ok(()),
        Err(error) => Err(anyhow::anyhow!("delete {what} {name}: {error}")),
    }
}

async fn wait_until_gone<K>(
    what: &str,
    api: &Api<K>,
    name: &str,
    timeout: Duration,
) -> anyhow::Result<()>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let wait = async {
        while api
            .get_opt(name)
            .await
            .map_err(|error| anyhow::anyhow!("get {what} {name}: {error}"))?
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        anyhow::Ok(())
    };
    tokio::time::timeout(timeout, wait)
        .await
        .map_err(|_| anyhow::anyhow!("{what} {name} was not deleted in time"))?
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, Response, StatusCode};
    use serde_json::json;

    use super::*;
    use crate::sandbox::snapshots::{
        clearing_name, clearing_volume_name, kept_snapshot_name, raw_snapshot_name,
    };

    const ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    #[derive(Default)]
    struct Cluster {
        /// (plural, name) of what exists.
        objects: BTreeSet<(String, String)>,
        /// Deletes issued, in order.
        deletes: Vec<String>,
        /// A deleted object that stays until its holder is gone, as a finalizer
        /// keeps it: (held, holder).
        holds: Vec<((String, String), (String, String))>,
        /// (plural, name) that never leaves, as a driver that can't delete.
        stuck: BTreeSet<(String, String)>,
        deleted: BTreeSet<(String, String)>,
    }

    impl Cluster {
        fn settle(&mut self) {
            let gone: Vec<_> = self
                .deleted
                .iter()
                .filter(|key| {
                    !self.stuck.contains(*key)
                        && !self
                            .holds
                            .iter()
                            .any(|(held, holder)| held == *key && self.objects.contains(holder))
                })
                .cloned()
                .collect();
            for key in gone {
                self.objects.remove(&key);
                self.deleted.remove(&key);
            }
        }
    }

    fn snapshots_key(name: String) -> (String, String) {
        ("volumesnapshots".into(), name)
    }

    fn volume_key() -> (String, String) {
        ("persistentvolumeclaims".into(), clearing_volume_name(ID))
    }

    /// A cluster holding one capture's objects, its held volume included.
    fn cluster() -> (SandboxClient, Arc<Mutex<Cluster>>) {
        let mut state = Cluster::default();
        for key in [
            snapshots_key(raw_snapshot_name(ID)),
            snapshots_key(kept_snapshot_name(ID)),
            volume_key(),
            ("pods".to_owned(), clearing_name(ID)),
        ] {
            state.objects.insert(key);
        }
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let shared = shared.clone();
            async move {
                let path: Vec<String> = request
                    .uri()
                    .path()
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned)
                    .collect();
                let key = (path[path.len() - 2].clone(), path[path.len() - 1].clone());
                let mut cluster = shared.lock().unwrap();
                if request.method() == Method::DELETE && cluster.objects.contains(&key) {
                    cluster.deletes.push(key.1.clone());
                    cluster.deleted.insert(key.clone());
                }
                cluster.settle();
                let found = cluster.objects.contains(&key);
                drop(cluster);
                let (status, body) = if found {
                    (
                        StatusCode::OK,
                        json!({
                            "apiVersion": "v1", "kind": "Object",
                            "metadata": { "name": key.1, "namespace": "dev-sandboxes" },
                        }),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        json!({
                            "apiVersion": "v1", "kind": "Status", "status": "Failure",
                            "reason": "NotFound", "code": 404,
                        }),
                    )
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        (
            SandboxClient::new(Client::new(service, "default"), "dev-sandboxes"),
            state,
        )
    }

    /// The deadlock the review found: an unready kept snapshot holds the
    /// clearing volume, and the raw snapshot was never reached behind that wait.
    #[tokio::test]
    async fn an_unready_kept_snapshot_cannot_keep_the_raw_snapshot_or_the_volume() {
        let (client, state) = cluster();
        state
            .lock()
            .unwrap()
            .holds
            .push((volume_key(), snapshots_key(kept_snapshot_name(ID))));

        client
            .delete_capture_objects(ID, KeptSnapshot::Delete, Duration::from_secs(5))
            .await
            .unwrap();

        assert_eq!(state.lock().unwrap().objects, BTreeSet::new());
    }

    /// A volume still restoring holds the raw snapshot, the other way round.
    #[tokio::test]
    async fn a_restoring_volume_cannot_keep_the_raw_snapshot() {
        let (client, state) = cluster();
        state
            .lock()
            .unwrap()
            .holds
            .push((snapshots_key(raw_snapshot_name(ID)), volume_key()));

        client
            .delete_capture_objects(ID, KeptSnapshot::Delete, Duration::from_secs(5))
            .await
            .unwrap();

        assert_eq!(state.lock().unwrap().objects, BTreeSet::new());
    }

    /// When the kept snapshot can't go at all, the call fails so the workflow
    /// retries, but everything else has gone already.
    #[tokio::test]
    async fn a_stuck_kept_snapshot_fails_the_call_and_nothing_else_stays() {
        let (client, state) = cluster();
        let kept = snapshots_key(kept_snapshot_name(ID));
        state.lock().unwrap().stuck.insert(kept.clone());

        let error = client
            .delete_capture_objects(ID, KeptSnapshot::Delete, Duration::from_millis(600))
            .await
            .unwrap_err();

        assert!(
            error.to_string().contains("was not deleted in time"),
            "{error}"
        );
        assert_eq!(state.lock().unwrap().objects, BTreeSet::from([kept]));
    }

    #[tokio::test]
    async fn finishing_a_capture_retains_the_kept_snapshot() {
        let (client, state) = cluster();

        client
            .delete_capture_objects(ID, KeptSnapshot::Retain, Duration::from_secs(5))
            .await
            .unwrap();

        let state = state.lock().unwrap();
        assert_eq!(
            state.objects,
            BTreeSet::from([snapshots_key(kept_snapshot_name(ID))])
        );
        assert!(!state.deletes.contains(&kept_snapshot_name(ID)));
    }

    fn snapshot(status: Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshot",
            "metadata": { "name": "s" },
            "status": status,
        }))
        .unwrap()
    }

    #[test]
    fn a_volume_snapshot_is_ready_only_with_its_size_and_a_driver_error_ends_the_wait() {
        assert_eq!(
            volume_snapshot_progress(&snapshot(json!({}))),
            VolumeSnapshotProgress::Pending
        );
        assert_eq!(
            volume_snapshot_progress(&snapshot(json!({ "readyToUse": false }))),
            VolumeSnapshotProgress::Pending
        );
        assert_eq!(
            volume_snapshot_progress(&snapshot(json!({ "readyToUse": true }))),
            VolumeSnapshotProgress::Pending
        );
        assert_eq!(
            volume_snapshot_progress(&snapshot(
                json!({ "readyToUse": true, "restoreSize": "80Gi" })
            )),
            VolumeSnapshotProgress::Ready {
                restore_size: "80Gi".into()
            }
        );
        assert_eq!(
            volume_snapshot_progress(&snapshot(
                json!({ "readyToUse": false, "error": { "message": "no" } })
            )),
            VolumeSnapshotProgress::Failed
        );
        // Transient CSI timeouts/unavailable errors are retried in-place by
        // external-snapshotter and stay Pending until ready or the outer wait
        // timeout expires.
        for transient in [
            "rpc error: code = DeadlineExceeded desc = context deadline exceeded",
            "rpc error: code = Unavailable desc = controller busy",
            "rpc error: code = Aborted desc = lock busy",
        ] {
            assert_eq!(
                volume_snapshot_progress(&snapshot(
                    json!({ "readyToUse": false, "error": { "message": transient } })
                )),
                VolumeSnapshotProgress::Pending,
                "expected transient CSI error to keep waiting: {transient}"
            );
        }
        // An error the driver later recovered from doesn't undo readiness.
        assert_eq!(
            volume_snapshot_progress(&snapshot(json!({
                "readyToUse": true, "restoreSize": "80Gi", "error": { "message": "old" }
            }))),
            VolumeSnapshotProgress::Ready {
                restore_size: "80Gi".into()
            }
        );
    }

    #[test]
    fn only_a_terminal_pod_phase_settles_clearing() {
        let pod = |phase: &str| -> Pod {
            serde_json::from_value(json!({ "status": { "phase": phase } })).unwrap()
        };
        assert_eq!(
            clearing_progress(&pod("Pending")),
            ClearingProgress::Pending
        );
        assert_eq!(
            clearing_progress(&pod("Running")),
            ClearingProgress::Pending
        );
        assert_eq!(
            clearing_progress(&pod("Succeeded")),
            ClearingProgress::Succeeded { report: None }
        );
        assert_eq!(clearing_progress(&pod("Failed")), ClearingProgress::Failed);
    }

    #[test]
    fn a_succeeded_clearing_carries_its_containers_termination_message() {
        let pod: Pod = serde_json::from_value(json!({ "status": {
            "phase": "Succeeded",
            "containerStatuses": [{
                "name": "clear", "image": "i", "imageID": "", "ready": false, "restartCount": 0,
                "state": { "terminated": { "exitCode": 0, "message": "cleared logins=1 trees=0" } },
            }],
        }}))
        .unwrap();
        assert_eq!(
            clearing_progress(&pod),
            ClearingProgress::Succeeded {
                report: Some("cleared logins=1 trees=0".into())
            }
        );
    }

    #[test]
    fn restore_size_gib_rounds_up_ready_quantities_and_refuses_unready_snapshots() {
        assert_eq!(
            restore_size_gib_from_progress(
                "cw-snap-1",
                &VolumeSnapshotProgress::Ready {
                    restore_size: "65Gi".into()
                }
            )
            .unwrap(),
            65
        );
        assert_eq!(
            restore_size_gib_from_progress(
                "cw-snap-1",
                &VolumeSnapshotProgress::Ready {
                    restore_size: (65_i64 * (1 << 30) + 1).to_string()
                }
            )
            .unwrap(),
            66
        );
        assert!(
            restore_size_gib_from_progress(
                "cw-snap-1",
                &VolumeSnapshotProgress::Ready {
                    restore_size: "65G".into()
                }
            )
            .is_err()
        );
        assert!(
            restore_size_gib_from_progress("cw-snap-1", &VolumeSnapshotProgress::Pending).is_err()
        );
        assert!(
            restore_size_gib_from_progress("cw-snap-1", &VolumeSnapshotProgress::Failed).is_err()
        );
    }

    #[tokio::test]
    async fn direct_clearing_creates_only_pvc_and_pod_and_stop_deletes_pod() {
        let state = Arc::new(Mutex::new(Cluster::default()));
        let created: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let shared = state.clone();
        let created_log = created.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let shared = shared.clone();
            let created_log = created_log.clone();
            async move {
                let path: Vec<String> = request
                    .uri()
                    .path()
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned)
                    .collect();
                let method = request.method().clone();
                let body_bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                    .await
                    .unwrap_or_default();
                let mut cluster = shared.lock().unwrap();
                if method == Method::POST {
                    let plural = path.last().cloned().unwrap_or_default();
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                    let name = parsed
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let key = (plural.clone(), name.clone());
                    let already = cluster.objects.contains(&key);
                    if !already {
                        cluster.objects.insert(key);
                        created_log
                            .lock()
                            .unwrap()
                            .push((plural.clone(), name.clone()));
                    }
                    drop(cluster);
                    let kind = match plural.as_str() {
                        "persistentvolumeclaims" => "PersistentVolumeClaim",
                        "pods" => "Pod",
                        _ => "Object",
                    };
                    let (status, resp) = if already {
                        (
                            StatusCode::CONFLICT,
                            json!({
                                "apiVersion": "v1", "kind": "Status", "status": "Failure",
                                "reason": "AlreadyExists", "code": 409,
                            }),
                        )
                    } else {
                        (
                            StatusCode::CREATED,
                            json!({
                                "apiVersion": "v1", "kind": kind,
                                "metadata": { "name": name, "namespace": "dev-sandboxes" },
                            }),
                        )
                    };
                    return Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(resp.to_string()))
                        .unwrap();
                }
                let key = (path[path.len() - 2].clone(), path[path.len() - 1].clone());
                if method == Method::DELETE && cluster.objects.contains(&key) {
                    cluster.deletes.push(key.1.clone());
                    cluster.deleted.insert(key.clone());
                }
                cluster.settle();
                let found = cluster.objects.contains(&key);
                drop(cluster);
                let kind = match key.0.as_str() {
                    "persistentvolumeclaims" => "PersistentVolumeClaim",
                    "pods" => "Pod",
                    _ => "Object",
                };
                let (status, resp) = if found {
                    (
                        StatusCode::OK,
                        json!({
                            "apiVersion": "v1", "kind": kind,
                            "metadata": { "name": key.1, "namespace": "dev-sandboxes" },
                        }),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        json!({
                            "apiVersion": "v1", "kind": "Status", "status": "Failure",
                            "reason": "NotFound", "code": 404,
                        }),
                    )
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(resp.to_string()))
                    .unwrap()
            }
        });
        let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
        let clearing_opts = ClearingOpts {
            kind: CaptureKind::Snapshot,
            snapshot_id: ID,
            support_image: "ghcr.io/codewiresh/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222",
            runtime_class: "commodity",
            storage_class: "linstor-local",
            restore_size: "20Gi",
            volume_mode: VolumeMode::StandardVmLiveCheckpoint,
        };

        client
            .ensure_clearing_sandbox(&clearing_opts)
            .await
            .unwrap();
        // Idempotent retry on 409 Conflict succeeds cleanly.
        client
            .ensure_clearing_sandbox(&clearing_opts)
            .await
            .unwrap();

        assert_eq!(
            *created.lock().unwrap(),
            vec![
                (
                    "persistentvolumeclaims".to_owned(),
                    clearing_volume_name(ID)
                ),
                ("pods".to_owned(), clearing_name(ID)),
            ],
            "direct clearing must create ONLY PVC + Pod with zero SandboxClaim/Template/WarmPool"
        );

        // Post-exit kept-snapshot barrier: stop_clearing_pod deletes direct Pod when Sandbox CR is 404.
        client
            .stop_clearing_pod(ID, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            !state
                .lock()
                .unwrap()
                .objects
                .contains(&("pods".to_owned(), clearing_name(ID))),
            "stop_clearing_pod must delete the direct clearing Pod and wait until absent"
        );
        assert!(
            state.lock().unwrap().objects.contains(&volume_key()),
            "stop_clearing_pod must retain the clearing PVC for the kept VolumeSnapshot"
        );
    }

    #[tokio::test]
    async fn wait_for_volume_snapshot_backs_off_when_watch_is_forbidden() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let get_count = Arc::new(AtomicUsize::new(0));
        let watch_count = Arc::new(AtomicUsize::new(0));
        let gets = get_count.clone();
        let watches = watch_count.clone();

        let service = Router::new().fallback(move |request: Request<Body>| {
            let gets = gets.clone();
            let watches = watches.clone();
            async move {
                let query = request.uri().query().unwrap_or("");
                if query.contains("watch=true") {
                    watches.fetch_add(1, Ordering::SeqCst);
                    let body = json!({
                        "apiVersion": "v1",
                        "kind": "Status",
                        "status": "Failure",
                        "message": "volumesnapshots is forbidden: watch not granted",
                        "reason": "Forbidden",
                        "code": 403,
                    });
                    return Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap();
                }

                let attempt = gets.fetch_add(1, Ordering::SeqCst) + 1;
                let status = if attempt >= 3 {
                    json!({ "readyToUse": true, "restoreSize": "20Gi" })
                } else {
                    json!({ "readyToUse": false })
                };
                let body = json!({
                    "apiVersion": "snapshot.storage.k8s.io/v1",
                    "kind": "VolumeSnapshot",
                    "metadata": {
                        "name": "cw-snap-test",
                        "namespace": "dev-sandboxes",
                        "resourceVersion": attempt.to_string(),
                    },
                    "status": status,
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });

        let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
        let started = std::time::Instant::now();
        let restore_size = client
            .wait_for_volume_snapshot("cw-snap-test", Duration::from_secs(5))
            .await
            .expect("VolumeSnapshot should become ready via bounded polling after 403 watch");

        assert_eq!(restore_size, "20Gi");
        assert_eq!(get_count.load(Ordering::SeqCst), 3);
        assert_eq!(
            watch_count.load(Ordering::SeqCst),
            1,
            "must latch watch_allowed=false after first 403 Forbidden"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(450),
            "must back off between polls instead of spinning (elapsed={:?})",
            started.elapsed()
        );
    }
}
