//! An environment's labels through the server (#5804): the list filtered by
//! them, and the one change of them.

use codewire_project::labels::{LabelChange, Labels};

use super::*;

impl EnvironmentClient {
    /// The environments with every label in `labels`, filtered by the
    /// server; with none, all of them.
    pub(crate) async fn list_labelled(
        &self,
        org_id: &str,
        include_destroyed: bool,
        include_failed_creates: bool,
        labels: &Labels,
    ) -> anyhow::Result<Vec<Environment>> {
        self.list_filtered(
            org_id,
            include_destroyed,
            include_failed_creates,
            labels,
            None,
        )
        .await
    }

    /// The environments matching `labels` and optional `region`, filtered by
    /// the server.
    pub(crate) async fn list_filtered(
        &self,
        org_id: &str,
        include_destroyed: bool,
        include_failed_creates: bool,
        labels: &Labels,
        region: Option<&str>,
    ) -> anyhow::Result<Vec<Environment>> {
        let response = self
            .inner
            .list_environments(rpc::ListEnvironmentsRequest {
                org_id: org_id.to_string(),
                include_destroyed,
                include_failed_creates,
                labels: labels.clone().into_iter().collect(),
                region: region.unwrap_or_default().to_owned(),
                ..Default::default()
            })
            .await
            .map_err(display_client_error)?;
        response
            .environments
            .into_iter()
            .map(environment_from_proto)
            .collect()
    }

    /// Sends exactly the keys `change` names and returns the labels the
    /// environment has after it. A refusal carries the server's reason.
    pub(crate) async fn update_environment_labels(
        &self,
        org_id: &str,
        environment_id: &str,
        change: LabelChange,
    ) -> anyhow::Result<Labels> {
        let response = self
            .inner
            .update_environment_labels(rpc::UpdateEnvironmentLabelsRequest {
                org_id: org_id.to_owned(),
                environment_id: environment_id.to_owned(),
                set: change.set.into_iter().collect(),
                remove: change.remove,
                replace: change.replace,
                ..Default::default()
            })
            .await
            .map_err(display_client_error)?;
        Ok(response.labels.into_iter().collect())
    }
}
