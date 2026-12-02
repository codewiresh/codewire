//! Labels on a local VM (#5804, protocol 33). An older supervisor would drop
//! them silently, so nothing that carries labels is sent to one.

use codewire_project::labels::{LabelChange, Labels};

use super::*;

/// What `cw` says when the supervisor serving the local VMs is older than
/// labels.
const LABELS_UNSUPPORTED: &str = "your local VMs run on an older cw's supervisor, which has no labels; `cw upgrade --vms` moves them to this cw once they are idle";

impl NativeSupervisorClient {
    /// Fails with `Unimplemented` before contacting a supervisor older than
    /// protocol 33.
    pub fn require_labels(&self) -> Result<(), Status> {
        if self.supports(SupervisorFeature::Labels) {
            Ok(())
        } else {
            Err(Status::unimplemented(LABELS_UNSUPPORTED))
        }
    }

    /// The environments that have every label in `labels`; with none, all
    /// of them.
    pub async fn list_labelled(&mut self, labels: &Labels) -> Result<Vec<v1::Environment>, Status> {
        if labels.is_empty() {
            return self.list().await;
        }
        self.require_labels()?;
        Ok(self
            .inner
            .list_environments(v1::ListEnvironmentsRequest {
                labels: labels.clone().into_iter().collect(),
            })
            .await?
            .into_inner()
            .environments)
    }

    /// Sends exactly the keys `change` names and returns the labels the
    /// environment has after it.
    pub async fn update_labels(
        &mut self,
        name: &str,
        change: LabelChange,
    ) -> Result<Labels, Status> {
        self.require_labels()?;
        Ok(self
            .inner
            .update_environment_labels(v1::UpdateEnvironmentLabelsRequest {
                name: name.to_owned(),
                environment_id: String::new(),
                set: change.set.into_iter().collect(),
                remove: change.remove,
                replace: change.replace,
            })
            .await?
            .into_inner()
            .labels
            .into_iter()
            .collect())
    }
}
