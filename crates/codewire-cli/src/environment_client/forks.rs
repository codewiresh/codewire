//! Direct ephemeral live fork (`EnvironmentService.ForkEnvironment`, #6819)
//! over the shared Connect client.

use std::collections::BTreeMap;

use super::*;

/// CLI-side input for `EnvironmentService.ForkEnvironment`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ForkEnvironmentInput {
    pub(crate) source_environment_id: String,
    pub(crate) name: Option<String>,
    pub(crate) ttl_seconds: Option<i32>,
    pub(crate) project_spec: Option<codewire_project::ProjectSpec>,
    pub(crate) expected_profile_revision: Option<u64>,
    pub(crate) confirm_personal_credentials: bool,
    pub(crate) confirm_personal_secrets: bool,
    pub(crate) omit_application_previews: bool,
    pub(crate) network: Option<String>,
    pub(crate) network_policy: Option<String>,
    pub(crate) request_id: Option<String>,
    pub(crate) idle_stop_seconds: Option<i32>,
    pub(crate) idle_suspend_seconds: Option<i32>,
    pub(crate) idle_hibernate_seconds: Option<i32>,
    pub(crate) labels: BTreeMap<String, String>,
}

pub(crate) fn proto_fork_environment_request(
    org_id: &str,
    input: &ForkEnvironmentInput,
) -> rpc::ForkEnvironmentRequest {
    rpc::ForkEnvironmentRequest {
        org_id: org_id.to_owned(),
        source_environment_id: input.source_environment_id.clone(),
        name: input.name.clone(),
        ttl_seconds: input.ttl_seconds,
        project_spec: input
            .project_spec
            .clone()
            .map(codewire_project_proto::to_proto)
            .into(),
        expected_profile_revision: input.expected_profile_revision,
        confirm_personal_credentials: input.confirm_personal_credentials,
        confirm_personal_secrets: input.confirm_personal_secrets,
        omit_application_previews: input.omit_application_previews,
        network: input.network.clone().unwrap_or_default(),
        network_policy: input.network_policy.clone().unwrap_or_default(),
        organization: None,
        request_id: input.request_id.clone().unwrap_or_default(),
        idle_stop_seconds: input.idle_stop_seconds,
        idle_suspend_seconds: input.idle_suspend_seconds,
        idle_hibernate_seconds: input.idle_hibernate_seconds,
        labels: input.labels.clone().into_iter().collect(),
        visibility: rpc::EnvironmentVisibility::Unspecified.into(),
        ..Default::default()
    }
}

impl EnvironmentClient {
    pub(crate) async fn fork_environment_with_operation(
        &self,
        org_id: &str,
        input: &ForkEnvironmentInput,
    ) -> anyhow::Result<(Environment, Option<String>)> {
        let response = match self
            .inner
            .fork_environment(proto_fork_environment_request(org_id, input))
            .await
        {
            Ok(response) => response,
            Err(error) => return Err(self.refusal(error, org_id).await),
        };
        let operation_id =
            (!response.operation_id.trim().is_empty()).then_some(response.operation_id);
        let environment = response
            .environment
            .into_option()
            .map(environment_from_proto)
            .transpose()?
            .ok_or_else(|| anyhow::anyhow!("ForkEnvironment returned no environment"))?;
        anyhow::ensure!(
            environment.org_id == org_id,
            "ForkEnvironment returned an environment in a different organization"
        );
        Ok((environment, operation_id))
    }

    #[cfg(test)]
    pub(crate) async fn fork_environment(
        &self,
        org_id: &str,
        input: &ForkEnvironmentInput,
    ) -> anyhow::Result<Environment> {
        Ok(self.fork_environment_with_operation(org_id, input).await?.0)
    }
}

#[cfg(test)]
mod tests {
    use buffa::Message as _;
    use codewire_client::{ClientConfig, StaticTokenProvider};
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

    fn sample_proto_env(id: &str, org_id: &str, name: &str) -> rpc::Environment {
        rpc::Environment {
            id: id.into(),
            org_id: org_id.into(),
            name: name.into(),
            r#type: "sandbox".into(),
            isolation_tier: rpc::IsolationTier::Standard.into(),
            state: rpc::EnvironmentState::Pending.into(),
            desired_state: rpc::DesiredState::Started.into(),
            cpu_millicores: 2000,
            memory_mb: 8192,
            disk_gb: 120,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn fork_environment_serializes_request_and_decodes_response() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/ForkEnvironment"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(|req: &Request| {
                let decoded = rpc::ForkEnvironmentRequest::decode_from_slice(&req.body)
                    .expect("decode fork request");
                assert_eq!(decoded.org_id, "org-1");
                assert_eq!(decoded.source_environment_id, "env-src");
                assert_eq!(decoded.name.as_deref(), Some("app-fork"));
                assert_eq!(decoded.ttl_seconds, Some(3600));
                assert_eq!(decoded.idle_stop_seconds, Some(1800));
                assert_eq!(decoded.idle_suspend_seconds, Some(900));
                assert_eq!(decoded.idle_hibernate_seconds, Some(0));
                assert_eq!(decoded.network, "net-1");
                assert_eq!(decoded.network_policy, "web");
                assert_eq!(decoded.request_id, "0123456789abcdef0123456789abcdef");
                assert_eq!(decoded.expected_profile_revision, Some(4));
                assert!(decoded.confirm_personal_credentials);
                assert!(decoded.confirm_personal_secrets);
                assert!(decoded.organization.is_none());
                assert_eq!(
                    decoded.labels.get("team").map(String::as_str),
                    Some("search")
                );
                let spec = decoded
                    .project_spec
                    .as_option()
                    .expect("explicit source overrides included");
                assert_eq!(
                    spec.credentials.as_option().map(|c| c.profile.as_str()),
                    Some("platform:id:550e8400-e29b-41d4-a716-446655440000")
                );
                assert!(
                    spec.secrets
                        .as_option()
                        .is_some_and(|s| s.organization && s.user.is_some())
                );
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        rpc::ForkEnvironmentResponse {
                            environment: Some(sample_proto_env("env-fork", "org-1", "app-fork"))
                                .into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )
            })
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        let spec = codewire_project::ProjectSpec {
            credentials: Some(codewire_project::CredentialBinding {
                profile: "platform:id:550e8400-e29b-41d4-a716-446655440000".into(),
            }),
            secrets: codewire_project::SecretBindings {
                organization: true,
                user: Some(codewire_project::StoragePlacement::Platform),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut labels = BTreeMap::new();
        labels.insert("team".into(), "search".into());
        let env = client
            .fork_environment(
                "org-1",
                &ForkEnvironmentInput {
                    source_environment_id: "env-src".into(),
                    name: Some("app-fork".into()),
                    ttl_seconds: Some(3600),
                    project_spec: Some(spec),
                    expected_profile_revision: Some(4),
                    confirm_personal_credentials: true,
                    confirm_personal_secrets: true,
                    omit_application_previews: false,
                    network: Some("net-1".into()),
                    network_policy: Some("web".into()),
                    request_id: Some("0123456789abcdef0123456789abcdef".into()),
                    idle_stop_seconds: Some(1800),
                    idle_suspend_seconds: Some(900),
                    idle_hibernate_seconds: Some(0),
                    labels,
                },
            )
            .await
            .expect("fork succeeds");
        assert_eq!(env.id, "env-fork");
        assert_eq!(env.name.as_deref(), Some("app-fork"));
        assert_eq!(env.state, "pending");
    }

    #[tokio::test]
    async fn fork_environment_omits_project_spec_when_no_sources_selected() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/ForkEnvironment"))
            .respond_with(|req: &Request| {
                let decoded = rpc::ForkEnvironmentRequest::decode_from_slice(&req.body)
                    .expect("decode fork request");
                assert!(decoded.project_spec.as_option().is_none());
                assert!(!decoded.confirm_personal_credentials);
                assert!(!decoded.confirm_personal_secrets);
                assert!(decoded.expected_profile_revision.is_none());
                assert!(decoded.name.is_none());
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        rpc::ForkEnvironmentResponse {
                            environment: Some(sample_proto_env(
                                "env-fork-2",
                                "org-1",
                                "app-fork-abcd",
                            ))
                            .into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    )
            })
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        let env = client
            .fork_environment(
                "org-1",
                &ForkEnvironmentInput {
                    source_environment_id: "env-src".into(),
                    ..Default::default()
                },
            )
            .await
            .expect("fork succeeds");
        assert_eq!(env.id, "env-fork-2");
    }

    #[tokio::test]
    async fn fork_environment_maps_credit_refusal() {
        let server = MockServer::start().await;
        let detail = codewire_proto::google::rpc::ErrorInfo {
            reason: crate::credit_refusal::REASON.into(),
            domain: "codewire.sh".into(),
            ..Default::default()
        };
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            detail.encode_to_vec(),
        );
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/ForkEnvironment"))
            .respond_with(
                ResponseTemplate::new(402)
                    .insert_header("content-type", "application/json")
                    .set_body_json(serde_json::json!({
                        "code": "failed_precondition",
                        "message": "insufficient credit",
                        "details": [{
                            "type": "google.rpc.ErrorInfo",
                            "value": encoded,
                        }]
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(rpc::ListOrganizationsResponse::default().encode_to_vec()),
            )
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        let err = client
            .fork_environment(
                "org-1",
                &ForkEnvironmentInput {
                    source_environment_id: "env-src".into(),
                    ..Default::default()
                },
            )
            .await
            .expect_err("credit refusal");
        assert!(
            err.downcast_ref::<crate::credit_refusal::CreditExhausted>()
                .is_some(),
            "expected CreditExhausted, got: {err:#}"
        );
    }

    #[tokio::test]
    async fn fork_environment_rejects_mismatched_org_response() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/ForkEnvironment"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        rpc::ForkEnvironmentResponse {
                            environment: Some(sample_proto_env(
                                "env-fork",
                                "org-other",
                                "app-fork",
                            ))
                            .into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        let err = client
            .fork_environment(
                "org-1",
                &ForkEnvironmentInput {
                    source_environment_id: "env-src".into(),
                    ..Default::default()
                },
            )
            .await
            .expect_err("mismatched org rejected");
        assert!(
            err.to_string().contains("different organization"),
            "{err:#}"
        );
    }
}
