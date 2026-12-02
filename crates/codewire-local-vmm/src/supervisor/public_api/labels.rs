//! Labels through the public `EnvironmentService` on a local VM (#5804): the
//! list filter, and `UpdateEnvironmentLabels` through the supervisor's own
//! change, so both sockets give the same answer.

use super::*;

/// Whether a public list filtered by `filter` shows this environment: it has
/// every given key with the given value.
pub(super) fn listed(
    environment: &proto::Environment,
    filter: &buffa::MapView<'_, &str, &str>,
) -> bool {
    filter.iter().all(|(key, value)| {
        environment
            .labels
            .get(*key)
            .is_some_and(|have| have == value)
    })
}

impl SupervisorRpc {
    /// Changes the labels of the environment the request names, with the
    /// access stopping it needs: the owner-only socket and its namespace.
    pub(super) async fn public_update_labels(
        &self,
        request: ServiceRequest<'_, proto::UpdateEnvironmentLabelsRequest>,
    ) -> ServiceResult<proto::UpdateEnvironmentLabelsResponse> {
        let request = request.view();
        let (_, environment) = self
            .public_environment(request.org_id, request.environment_id)
            .await?;
        let updated = self
            .update_labels(v1::UpdateEnvironmentLabelsRequest {
                name: environment.name,
                environment_id: environment.id,
                set: request
                    .set
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
                remove: request.remove.iter().map(|key| (*key).to_owned()).collect(),
                replace: request.replace,
            })
            // A refusal names the label and the limit, as the cloud's does;
            // it carries nothing from the host.
            .map_err(|status| match status.code() {
                tonic::Code::InvalidArgument => {
                    connectrpc::ConnectError::invalid_argument(status.message().to_owned())
                }
                _ => local_status(status),
            })?;
        connectrpc::Response::ok(proto::UpdateEnvironmentLabelsResponse {
            labels: updated.labels.into_iter().collect(),
            ..Default::default()
        })
    }
}
