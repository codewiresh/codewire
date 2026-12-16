//! Labels against the database: the list filter, the one change of them, its
//! refusals and their authorization (SPEC.md, "Environments", #5804).

use std::time::Duration;

use super::*;
use crate::api::environments::{ListEnvironmentsQuery, list_environments_core};
use crate::api::runtime_lease_test_support::LeaseFixture;

/// Every await on the database is bounded, so a lock that never frees fails
/// the test instead of holding the build slot.
const BOUND: Duration = Duration::from_secs(30);

fn session(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_string(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

fn labels<const N: usize>(pairs: [(&str, &str); N]) -> Labels {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn set(labels: Labels) -> LabelChange {
    LabelChange {
        set: labels,
        ..Default::default()
    }
}

async fn update(
    state: &ApiState,
    user: &AuthUser,
    fixture: &LeaseFixture,
    env_id: &str,
    change: LabelChange,
) -> AppResult<Labels> {
    tokio::time::timeout(
        BOUND,
        update_environment_labels_core(state, user, &fixture.id, env_id, change),
    )
    .await
    .expect("a label change finishes")
}

async fn stored(fixture: &LeaseFixture, env_id: &str) -> Labels {
    let labels: sqlx::types::Json<Labels> = tokio::time::timeout(
        BOUND,
        sqlx::query_scalar("SELECT labels FROM environments WHERE id = $1")
            .bind(env_id)
            .fetch_one(&fixture.pool),
    )
    .await
    .expect("the read finishes")
    .unwrap();
    labels.0
}

/// The listed environments' IDs and labels, in ID order.
async fn listed(state: &ApiState, fixture: &LeaseFixture, filter: Labels) -> Vec<(String, Labels)> {
    let query = ListEnvironmentsQuery {
        env_type: String::new(),
        state: String::new(),
        include_destroyed: false,
        include_failed_creates: false,
        labels: filter,
        descendant_of: None,
        region: String::new(),
    };
    let mut rows: Vec<(String, Labels)> = tokio::time::timeout(
        BOUND,
        list_environments_core(state, &session(&fixture.id), &fixture.id, query),
    )
    .await
    .expect("the list finishes")
    .unwrap()
    .into_iter()
    .map(|environment| (environment.id, environment.labels))
    .collect();
    rows.sort();
    rows
}

async fn execute(fixture: &LeaseFixture, sql: &str, binds: &[&str]) {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for value in binds {
        query = query.bind(*value);
    }
    tokio::time::timeout(BOUND, query.execute(&fixture.pool))
        .await
        .expect("the statement finishes")
        .unwrap();
}

/// A second running environment of the fixture's organization.
async fn second_environment(fixture: &LeaseFixture) -> String {
    let id = format!("{}-b", fixture.id);
    execute(
        fixture,
        "INSERT INTO environments \
             (id, org_id, created_by, type, state, desired_state, preset_id, project_spec, \
              environment_operation_generation) \
         SELECT $1, org_id, created_by, type, state, desired_state, preset_id, project_spec, 1 \
         FROM environments WHERE id = $2",
        &[&id, &fixture.id],
    )
    .await;
    id
}

fn refused_as_invalid(result: AppResult<Labels>, what: &str) {
    match result {
        Err(AppError::Validation { errors }) => assert_eq!(errors.len(), 1, "{what}"),
        other => panic!("{what}: {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_labels_filter_the_list_and_change_by_set_remove_and_replace() {
    let fixture = LeaseFixture::seed("synthetic-environment-labels").await;
    let state = crate::api::test_state::offline(fixture.pool.clone()).await;
    let owner = session(&fixture.id);
    let a = fixture.id.clone();
    let b = second_environment(&fixture).await;

    // Unset is the empty set, and no filter lists everything.
    assert_eq!(stored(&fixture, &b).await, Labels::new());
    let both = listed(&state, &fixture, Labels::new()).await;
    assert_eq!(both.len(), 2, "{both:?}");

    let lab_a = labels([("team", "search"), ("job", "nightly")]);
    let lab_b = labels([("team", "search")]);
    assert_eq!(
        update(&state, &owner, &fixture, &a, set(lab_a.clone()))
            .await
            .unwrap(),
        lab_a
    );
    assert_eq!(
        update(&state, &owner, &fixture, &b, set(lab_b.clone()))
            .await
            .unwrap(),
        lab_b
    );
    assert_eq!(
        listed(&state, &fixture, labels([("team", "search")])).await,
        [(a.clone(), lab_a.clone()), (b.clone(), lab_b.clone())]
    );
    assert_eq!(
        listed(&state, &fixture, lab_a.clone()).await,
        [(a.clone(), lab_a.clone())]
    );
    assert!(
        listed(&state, &fixture, labels([("team", "nobody")]))
            .await
            .is_empty()
    );
    assert!(
        listed(&state, &fixture, labels([("job", "")]))
            .await
            .is_empty()
    );

    // Set and remove in one change; removing a key it does not have is not
    // an error.
    let change = LabelChange {
        set: labels([("team", "billing"), ("owner", "ci")]),
        remove: vec!["absent".into()],
        replace: false,
    };
    let billing = labels([("team", "billing"), ("owner", "ci")]);
    assert_eq!(
        update(&state, &owner, &fixture, &b, change).await.unwrap(),
        billing
    );
    let change = LabelChange {
        remove: vec!["owner".into()],
        ..Default::default()
    };
    let billing = labels([("team", "billing")]);
    assert_eq!(
        update(&state, &owner, &fixture, &b, change).await.unwrap(),
        billing
    );
    assert_eq!(stored(&fixture, &b).await, billing);

    // Each refusal changes nothing.
    let over: Labels = (0..64).map(|i| (format!("k{i}"), "v".into())).collect();
    refused_as_invalid(
        update(&state, &owner, &fixture, &b, set(over.clone())).await,
        "65 labels",
    );
    refused_as_invalid(
        update(
            &state,
            &owner,
            &fixture,
            &b,
            set(labels([("team", "a\nb")])),
        )
        .await,
        "a newline in a value",
    );
    let both_ways = LabelChange {
        set: labels([("team", "x")]),
        remove: vec!["team".into()],
        replace: false,
    };
    refused_as_invalid(
        update(&state, &owner, &fixture, &b, both_ways).await,
        "a key both set and removed",
    );
    assert_eq!(stored(&fixture, &b).await, billing);

    // A replace of 64 is at the limit; a replace makes its set the whole set.
    let replace = LabelChange {
        set: over.clone(),
        replace: true,
        ..Default::default()
    };
    assert_eq!(
        update(&state, &owner, &fixture, &b, replace).await.unwrap(),
        over
    );
    let replace = LabelChange {
        set: labels([("team", "search")]),
        replace: true,
        ..Default::default()
    };
    assert_eq!(
        update(&state, &owner, &fixture, &b, replace).await.unwrap(),
        lab_b
    );
    assert_eq!(stored(&fixture, &b).await, lab_b);
    assert_eq!(stored(&fixture, &a).await, lab_a);

    execute(&fixture, "DELETE FROM environments WHERE id = $1", &[&b]).await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_concurrent_label_changes_of_different_keys_all_survive() {
    let fixture = LeaseFixture::seed("synthetic-environment-labels-race").await;
    let state = crate::api::test_state::offline(fixture.pool.clone()).await;
    let owner = session(&fixture.id);
    const RACERS: usize = 8;
    let changes = (0..RACERS).map(|i| {
        update(
            &state,
            &owner,
            &fixture,
            &fixture.id,
            set(labels([(format!("k{i}").as_str(), "v")])),
        )
    });
    for result in futures::future::join_all(changes).await {
        result.unwrap();
    }
    let expected: Labels = (0..RACERS).map(|i| (format!("k{i}"), "v".into())).collect();
    assert_eq!(stored(&fixture, &fixture.id).await, expected);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_only_an_owner_of_the_environment_changes_its_labels() {
    let fixture = LeaseFixture::seed("synthetic-environment-labels-access").await;
    let state = crate::api::test_state::offline(fixture.pool.clone()).await;
    let id = fixture.id.as_str();
    let peer = format!("{id}-peer");
    let peer = peer.as_str();
    execute(
        &fixture,
        "INSERT INTO users (id, email, name, email_verified) \
         VALUES ($1, $1 || '@example.test', 'Environment labels peer', true)",
        &[peer],
    )
    .await;
    let change = || set(labels([("team", "other")]));

    // Not a member: the organization is not found.
    let error = update(&state, &session(peer), &fixture, id, change())
        .await
        .unwrap_err();
    assert_eq!(error.status(), StatusCode::NOT_FOUND, "{error:?}");

    // A member who neither created the environment nor holds an owner grant
    // is refused, as a stop is.
    execute(
        &fixture,
        "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($2, $1, $2, 'member')",
        &[id, peer],
    )
    .await;
    for grant in [None, Some("viewer"), Some("operator")] {
        if let Some(permission) = grant {
            execute(
                &fixture,
                "INSERT INTO environment_access (id, environment_id, user_id, permission, \
                 granted_by) VALUES ($2 || '-grant', $1, $2, $3, $1) \
                 ON CONFLICT (environment_id, user_id) DO UPDATE SET permission = $3",
                &[id, peer, permission],
            )
            .await;
        }
        let error = update(&state, &session(peer), &fixture, id, change())
            .await
            .unwrap_err();
        assert!(error.is_forbidden(), "{grant:?}: {error:?}");
    }
    assert_eq!(stored(&fixture, id).await, Labels::new());

    // An owner grant is enough.
    execute(
        &fixture,
        "UPDATE environment_access SET permission = 'owner' WHERE user_id = $1",
        &[peer],
    )
    .await;
    assert_eq!(
        update(&state, &session(peer), &fixture, id, change())
            .await
            .unwrap(),
        labels([("team", "other")])
    );

    for (sql, binds) in [
        (
            "DELETE FROM environment_access WHERE environment_id = $1",
            &[id][..],
        ),
        ("DELETE FROM org_members WHERE id = $1", &[peer]),
        (
            "DELETE FROM audit_logs WHERE user_id IN ($1, $2)",
            &[id, peer],
        ),
        ("DELETE FROM users WHERE id = $1", &[peer]),
    ] {
        execute(&fixture, sql, binds).await;
    }
    fixture.cleanup().await;
}
