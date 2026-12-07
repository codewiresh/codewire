//! Hosted per-Sandbox VM checkpoints (`CheckpointService`, #6819) over the
//! shared Connect transport.

use codewire_proto::codewire::v1::{
    Checkpoint, CheckpointRestoreOperation, CheckpointServiceClient, CreateCheckpointRequest,
    DeleteCheckpointRequest, GetCheckpointRequest, GetCheckpointRestoreOperationRequest,
    ListCheckpointsRequest, RestoreCheckpointRequest,
};

use super::*;

impl EnvironmentClient {
    fn checkpoint_service(
        &self,
    ) -> anyhow::Result<CheckpointServiceClient<codewire_client::ReqwestConnectTransport>> {
        let connect_config = self
            .inner
            .config()
            .connect_config()
            .map_err(display_client_error)?;
        Ok(CheckpointServiceClient::new(
            self.inner.transport(),
            connect_config,
        ))
    }

    pub(crate) async fn create_checkpoint(
        &self,
        org_id: &str,
        environment_id: &str,
        name: &str,
    ) -> anyhow::Result<Checkpoint> {
        let client = self.checkpoint_service()?;
        let options = self
            .inner
            .auth_options()
            .await
            .map_err(display_client_error)?;
        let response = match client
            .create_checkpoint_with_options(
                CreateCheckpointRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    name: name.to_owned(),
                    ..Default::default()
                },
                options,
            )
            .await
        {
            Ok(response) => response.into_owned(),
            Err(error) => return Err(self.refusal(ClientError::from(error), org_id).await),
        };
        response
            .checkpoint
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("CreateCheckpoint returned no checkpoint"))
    }

    pub(crate) async fn list_checkpoints(
        &self,
        org_id: &str,
        environment_id: &str,
    ) -> anyhow::Result<Vec<Checkpoint>> {
        let client = self.checkpoint_service()?;
        let options = self
            .inner
            .auth_options()
            .await
            .map_err(display_client_error)?;
        let response = client
            .list_checkpoints_with_options(
                ListCheckpointsRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|response| response.into_owned())
            .map_err(|error| display_client_error(ClientError::from(error)))?;
        Ok(response.checkpoints)
    }

    pub(crate) async fn get_checkpoint(
        &self,
        org_id: &str,
        environment_id: &str,
        checkpoint_id: &str,
    ) -> anyhow::Result<Checkpoint> {
        let client = self.checkpoint_service()?;
        let options = self
            .inner
            .auth_options()
            .await
            .map_err(display_client_error)?;
        let response = client
            .get_checkpoint_with_options(
                GetCheckpointRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|response| response.into_owned())
            .map_err(|error| display_client_error(ClientError::from(error)))?;
        response
            .checkpoint
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("GetCheckpoint returned no checkpoint"))
    }

    pub(crate) async fn delete_checkpoint(
        &self,
        org_id: &str,
        environment_id: &str,
        checkpoint_id: &str,
    ) -> anyhow::Result<Checkpoint> {
        let client = self.checkpoint_service()?;
        let options = self
            .inner
            .auth_options()
            .await
            .map_err(display_client_error)?;
        let response = client
            .delete_checkpoint_with_options(
                DeleteCheckpointRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|response| response.into_owned())
            .map_err(|error| display_client_error(ClientError::from(error)))?;
        response
            .checkpoint
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("DeleteCheckpoint returned no checkpoint"))
    }

    pub(crate) async fn restore_checkpoint(
        &self,
        org_id: &str,
        environment_id: &str,
        checkpoint_id: &str,
        confirm_discard_state: bool,
        allow_cold_fallback: bool,
    ) -> anyhow::Result<CheckpointRestoreOperation> {
        let client = self.checkpoint_service()?;
        let options = self
            .inner
            .auth_options()
            .await
            .map_err(display_client_error)?;
        let response = match client
            .restore_checkpoint_with_options(
                RestoreCheckpointRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    confirm_discard_state,
                    allow_cold_fallback,
                    ..Default::default()
                },
                options,
            )
            .await
        {
            Ok(response) => response.into_owned(),
            Err(error) => return Err(self.refusal(ClientError::from(error), org_id).await),
        };
        response
            .operation
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("RestoreCheckpoint returned no operation"))
    }

    pub(crate) async fn get_checkpoint_restore_operation(
        &self,
        org_id: &str,
        environment_id: &str,
        operation_id: &str,
    ) -> anyhow::Result<CheckpointRestoreOperation> {
        let client = self.checkpoint_service()?;
        let options = self
            .inner
            .auth_options()
            .await
            .map_err(display_client_error)?;
        let response = client
            .get_checkpoint_restore_operation_with_options(
                GetCheckpointRestoreOperationRequest {
                    org_id: org_id.to_owned(),
                    environment_id: environment_id.to_owned(),
                    operation_id: operation_id.to_owned(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|response| response.into_owned())
            .map_err(|error| display_client_error(ClientError::from(error)))?;
        response
            .operation
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("GetCheckpointRestoreOperation returned no operation"))
    }
}

#[cfg(test)]
mod tests {
    use buffa::Message as _;
    use codewire_client::{ClientConfig, StaticTokenProvider};
    use codewire_proto::codewire::v1::{
        CheckpointRestoreState, CheckpointState, CreateCheckpointResponse,
        DeleteCheckpointResponse, GetCheckpointResponse, GetCheckpointRestoreOperationResponse,
        ListCheckpointsResponse, RestoreCheckpointResponse,
    };
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::*;

    async fn test_client(server: &MockServer) -> EnvironmentClient {
        let config = ClientConfig::new(server.uri())
            .expect("server URL")
            .with_user_agent("codewire-cli-test/1")
            .expect("user-agent");
        let inner = CodewireClient::with_http(
            config,
            StaticTokenProvider::new("test-token").expect("token"),
            reqwest::Client::new(),
        )
        .expect("client");
        EnvironmentClient::for_test(inner)
    }

    fn sample_checkpoint(state: CheckpointState) -> Checkpoint {
        Checkpoint {
            id: "ckpt-1".into(),
            org_id: "org-1".into(),
            environment_id: "env-1".into(),
            name: "before-refactor".into(),
            state: state.into(),
            size_bytes: Some(20 * 1024 * 1024 * 1024),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn checkpoint_service_crud_and_restore_wire_paths() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.CheckpointService/CreateCheckpoint"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(|req: &Request| {
                let decoded = CreateCheckpointRequest::decode_from_slice(&req.body)
                    .expect("decode create request");
                assert_eq!(decoded.org_id, "org-1");
                assert_eq!(decoded.environment_id, "env-1");
                assert_eq!(decoded.name, "before-refactor");
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        CreateCheckpointResponse {
                            checkpoint: Some(sample_checkpoint(CheckpointState::Capturing)).into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )
            })
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.CheckpointService/ListCheckpoints"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(|req: &Request| {
                let decoded = ListCheckpointsRequest::decode_from_slice(&req.body)
                    .expect("decode list request");
                assert_eq!(decoded.org_id, "org-1");
                assert_eq!(decoded.environment_id, "env-1");
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        ListCheckpointsResponse {
                            checkpoints: vec![sample_checkpoint(CheckpointState::Ready)],
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )
            })
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.CheckpointService/GetCheckpoint"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        GetCheckpointResponse {
                            checkpoint: Some(sample_checkpoint(CheckpointState::Ready)).into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.CheckpointService/RestoreCheckpoint"))
            .respond_with(|req: &Request| {
                let decoded = RestoreCheckpointRequest::decode_from_slice(&req.body)
                    .expect("decode restore request");
                assert_eq!(decoded.org_id, "org-1");
                assert_eq!(decoded.environment_id, "env-1");
                assert_eq!(decoded.checkpoint_id, "ckpt-1");
                assert!(decoded.confirm_discard_state);
                assert!(decoded.allow_cold_fallback);
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        RestoreCheckpointResponse {
                            operation: Some(CheckpointRestoreOperation {
                                id: "op-1".into(),
                                org_id: "org-1".into(),
                                environment_id: "env-1".into(),
                                checkpoint_id: "ckpt-1".into(),
                                state: CheckpointRestoreState::Pending.into(),
                                previous_state: "running".into(),
                                allow_cold_fallback: true,
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )
            })
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(
                "/codewire.v1.CheckpointService/GetCheckpointRestoreOperation",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        GetCheckpointRestoreOperationResponse {
                            operation: Some(CheckpointRestoreOperation {
                                id: "op-1".into(),
                                org_id: "org-1".into(),
                                environment_id: "env-1".into(),
                                checkpoint_id: "ckpt-1".into(),
                                state: CheckpointRestoreState::Succeeded.into(),
                                previous_state: "running".into(),
                                allow_cold_fallback: true,
                                restored_live: Some(true),
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.CheckpointService/DeleteCheckpoint"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        DeleteCheckpointResponse {
                            checkpoint: Some(sample_checkpoint(CheckpointState::Deleting)).into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        let created = client
            .create_checkpoint("org-1", "env-1", "before-refactor")
            .await
            .expect("create");
        assert_eq!(created.id, "ckpt-1");
        assert_eq!(created.state.as_known(), Some(CheckpointState::Capturing));

        let listed = client
            .list_checkpoints("org-1", "env-1")
            .await
            .expect("list");
        assert_eq!(listed.len(), 1);

        let fetched = client
            .get_checkpoint("org-1", "env-1", "ckpt-1")
            .await
            .expect("get");
        assert_eq!(fetched.state.as_known(), Some(CheckpointState::Ready));

        let started = client
            .restore_checkpoint("org-1", "env-1", "ckpt-1", true, true)
            .await
            .expect("restore");
        assert_eq!(started.id, "op-1");

        let finished = client
            .get_checkpoint_restore_operation("org-1", "env-1", "op-1")
            .await
            .expect("get restore op");
        assert_eq!(
            finished.state.as_known(),
            Some(CheckpointRestoreState::Succeeded)
        );
        assert_eq!(finished.restored_live, Some(true));

        let deleted = client
            .delete_checkpoint("org-1", "env-1", "ckpt-1")
            .await
            .expect("delete");
        assert_eq!(deleted.state.as_known(), Some(CheckpointState::Deleting));
    }
}
