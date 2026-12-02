//! The labels call against a synthetic server: the change and the labels it
//! leaves cross the wire whole, and a refusal keeps the server's words.

use buffa::Message as _;
use codewire_proto::google::rpc::BadRequest;
use codewire_proto::google::rpc::bad_request::FieldViolation;
use connectrpc::{ConnectError, ErrorDetail};
use wiremock::matchers::{body_bytes, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::{ClientConfig, ErrorCode, StaticTokenProvider};

const ROUTE: &str = "/codewire.v1.EnvironmentService/UpdateEnvironmentLabels";

fn client(server: &MockServer) -> CodewireClient {
    CodewireClient::with_http(
        ClientConfig::new(server.uri()).expect("server URL"),
        StaticTokenProvider::new("test-token").expect("token"),
        reqwest::Client::new(),
    )
    .expect("client")
}

fn pairs<M: FromIterator<(String, String)>>(pairs: &[(&str, &str)]) -> M {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[tokio::test]
async fn a_label_change_and_the_labels_it_leaves_cross_the_wire_whole() {
    let server = MockServer::start().await;
    let request = UpdateEnvironmentLabelsRequest {
        org_id: "org_123".into(),
        environment_id: "env_123".into(),
        set: pairs(&[("team", "billing")]),
        remove: vec!["owner".into()],
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path(ROUTE))
        .and(header("authorization", "Bearer test-token"))
        .and(body_bytes(request.encode_to_vec()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(
                    UpdateEnvironmentLabelsResponse {
                        labels: pairs(&[("team", "billing"), ("job", "nightly")]),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;
    let answer = client(&server)
        .update_environment_labels(request)
        .await
        .expect("update");
    assert_eq!(
        answer.labels,
        pairs(&[("team", "billing"), ("job", "nightly")])
    );
}

#[tokio::test]
async fn a_refused_label_change_keeps_the_servers_message() {
    let server = MockServer::start().await;
    let description = "an environment has at most 64 labels; this would leave 65";
    let refusal =
        ConnectError::invalid_argument("validation failed").with_detail(ErrorDetail::from_message(
            "google.rpc.BadRequest",
            &BadRequest {
                field_violations: vec![FieldViolation {
                    field: "labels".into(),
                    description: description.into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ));
    Mock::given(method("POST"))
        .and(path(ROUTE))
        .respond_with(
            ResponseTemplate::new(refusal.http_status().as_u16())
                .insert_header("content-type", "application/json")
                .set_body_bytes(refusal.to_json()),
        )
        .expect(1)
        .mount(&server)
        .await;
    let error = client(&server)
        .update_environment_labels(UpdateEnvironmentLabelsRequest::default())
        .await
        .expect_err("refused");
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert_eq!(error.validation_errors().len(), 1);
    assert_eq!(error.validation_errors()[0].field(), "labels");
    assert_eq!(error.validation_errors()[0].message(), description);
}
