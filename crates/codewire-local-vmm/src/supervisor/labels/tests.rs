use std::time::Duration;

use super::super::tests::{project_environment, test_supervisor_core, test_supervisor_service};
use super::*;

/// Every await is bounded, so a lock that never frees fails the test instead
/// of holding the build slot.
const BOUND: Duration = Duration::from_secs(30);

fn labels<const N: usize>(pairs: [(&str, &str); N]) -> Labels {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn wire(labels: Labels) -> HashMap<String, String> {
    labels.into_iter().collect()
}

/// A service with `dev` labelled `team=search job=nightly` and `other`
/// labelled `team=search`, both stored.
fn labelled_service() -> (tempfile::TempDir, SupervisorRpc) {
    let mut dev = project_environment();
    dev.labels = labels([("team", "search"), ("job", "nightly")]);
    let mut other = project_environment();
    other.id = Uuid::new_v4();
    other.name = "other".to_owned();
    other.labels = labels([("team", "search")]);
    let (parent, mut core) = test_supervisor_core(dev);
    core.state.environments.insert(other.name.clone(), other);
    core.save().unwrap();
    (parent, test_supervisor_service(core))
}

async fn listed(service: &SupervisorRpc, filter: Labels) -> Vec<(String, Labels)> {
    let response = tokio::time::timeout(
        BOUND,
        service.list_environments(Request::new(v1::ListEnvironmentsRequest {
            labels: wire(filter),
        })),
    )
    .await
    .expect("the list finishes")
    .unwrap()
    .into_inner();
    response
        .environments
        .into_iter()
        .map(|environment| (environment.name, environment.labels.into_iter().collect()))
        .collect()
}

async fn update(
    service: &SupervisorRpc,
    request: v1::UpdateEnvironmentLabelsRequest,
) -> Result<Labels, Status> {
    tokio::time::timeout(
        BOUND,
        service.update_environment_labels(Request::new(request)),
    )
    .await
    .expect("the change finishes")
    .map(|response| response.into_inner().labels.into_iter().collect())
}

fn set(name: &str, pairs: Labels) -> v1::UpdateEnvironmentLabelsRequest {
    v1::UpdateEnvironmentLabelsRequest {
        name: name.to_owned(),
        set: wire(pairs),
        ..Default::default()
    }
}

/// The labels the store holds for `name`, read back from disk.
fn stored(service: &SupervisorRpc, name: &str) -> Labels {
    let (_, state) = SupervisorStore::inspect(&service.supervisor.root).unwrap();
    state.environments[name].labels.clone()
}

#[test]
fn a_create_over_a_limit_is_refused_with_the_label_and_the_limit() {
    let request = |pairs: Labels| v1::CreateEnvironmentRequest {
        labels: wire(pairs),
        ..Default::default()
    };
    check_create(&request(labels([("team", "search")]))).unwrap();
    let many = (0..65).map(|index| (format!("k{index}"), String::new()));
    let refused = check_create(&request(many.collect())).unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert!(refused.message().contains("64"), "{}", refused.message());
    let refused = check_create(&request(labels([("my team", "x")]))).unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert!(
        refused.message().contains("\"my team\""),
        "{}",
        refused.message()
    );
}

#[tokio::test]
async fn the_list_shows_only_environments_with_every_given_label() {
    let (_parent, service) = labelled_service();
    let all = listed(&service, Labels::new()).await;
    assert_eq!(
        all,
        vec![
            (
                "dev".to_owned(),
                labels([("job", "nightly"), ("team", "search")])
            ),
            ("other".to_owned(), labels([("team", "search")])),
        ]
    );
    assert_eq!(listed(&service, labels([("team", "search")])).await, all);
    assert_eq!(
        listed(&service, labels([("team", "search"), ("job", "nightly")])).await,
        all[..1]
    );
    assert!(
        listed(&service, labels([("team", "nobody")]))
            .await
            .is_empty()
    );
    // A key with another value is not a match.
    assert!(listed(&service, labels([("job", "")])).await.is_empty());
}

#[tokio::test]
async fn a_change_sets_removes_and_replaces_and_is_stored() {
    let (_parent, service) = labelled_service();
    let changed = update(
        &service,
        set("dev", labels([("team", "billing"), ("owner", "ci")])),
    )
    .await
    .unwrap();
    let expected = labels([("job", "nightly"), ("owner", "ci"), ("team", "billing")]);
    assert_eq!(changed, expected);
    assert_eq!(stored(&service, "dev"), expected);

    let removed = update(
        &service,
        v1::UpdateEnvironmentLabelsRequest {
            name: "dev".to_owned(),
            remove: vec!["owner".to_owned(), "absent".to_owned()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(removed, labels([("job", "nightly"), ("team", "billing")]));

    let replaced = update(
        &service,
        v1::UpdateEnvironmentLabelsRequest {
            replace: true,
            ..set("dev", labels([("team", "search")]))
        },
    )
    .await
    .unwrap();
    assert_eq!(replaced, labels([("team", "search")]));
    assert_eq!(stored(&service, "dev"), replaced);
    // The other environment's labels are its own.
    assert_eq!(stored(&service, "other"), labels([("team", "search")]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_changes_of_different_keys_all_survive() {
    const RACERS: usize = 16;
    let (_parent, service) = labelled_service();
    let start = Arc::new(tokio::sync::Barrier::new(RACERS));
    let racers = (0..RACERS)
        .map(|index| {
            let service = service.clone();
            let start = Arc::clone(&start);
            tokio::spawn(async move {
                start.wait().await;
                let key = format!("k{index}");
                update(&service, set("dev", labels([(key.as_str(), "v")]))).await
            })
        })
        .collect::<Vec<_>>();
    for racer in racers {
        tokio::time::timeout(BOUND, racer)
            .await
            .expect("each change finishes")
            .unwrap()
            .unwrap();
    }
    let mut expected = labels([("job", "nightly"), ("team", "search")]);
    expected.extend((0..RACERS).map(|index| (format!("k{index}"), "v".to_owned())));
    assert_eq!(stored(&service, "dev"), expected);
    assert_eq!(
        service.supervisor.core().state.environments["dev"].labels,
        expected
    );
}

#[tokio::test]
async fn a_refused_change_changes_nothing() {
    let (_parent, service) = labelled_service();
    let full: Labels = (0..64)
        .map(|index| (format!("k{index}"), "v".to_owned()))
        .collect();
    update(
        &service,
        v1::UpdateEnvironmentLabelsRequest {
            replace: true,
            ..set("dev", full.clone())
        },
    )
    .await
    .unwrap();

    let over = update(&service, set("dev", labels([("one", "more")])))
        .await
        .unwrap_err();
    assert_eq!(over.code(), tonic::Code::InvalidArgument);
    assert!(over.message().contains("64"), "{}", over.message());

    let both = update(
        &service,
        v1::UpdateEnvironmentLabelsRequest {
            remove: vec!["k0".to_owned()],
            ..set("dev", labels([("k0", "x")]))
        },
    )
    .await
    .unwrap_err();
    assert_eq!(both.code(), tonic::Code::InvalidArgument);
    assert!(both.message().contains("\"k0\""), "{}", both.message());

    let bad_value = update(&service, set("dev", labels([("k1", "a\nb")])))
        .await
        .unwrap_err();
    assert_eq!(bad_value.code(), tonic::Code::InvalidArgument);

    // Another environment's ID, or no such name, finds nothing to change.
    let elsewhere = update(
        &service,
        v1::UpdateEnvironmentLabelsRequest {
            environment_id: Uuid::new_v4().to_string(),
            ..set("dev", labels([("k1", "x")]))
        },
    )
    .await
    .unwrap_err();
    assert_eq!(elsewhere.code(), tonic::Code::NotFound);
    let absent = update(&service, set("absent", labels([("k1", "x")])))
        .await
        .unwrap_err();
    assert_eq!(absent.code(), tonic::Code::NotFound);

    assert_eq!(stored(&service, "dev"), full);
    assert_eq!(
        service.supervisor.core().state.environments["dev"].labels,
        full
    );
}
