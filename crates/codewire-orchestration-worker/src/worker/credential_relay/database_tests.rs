//! Disposable-PostgreSQL proof of which bindings the credential relay serves.
//! Only synthetic rows in an isolated test database are used.

use anyhow::{Result, ensure};

use super::*;
use crate::test_database_support::TestDatabase;

const CREATOR: &str = "relay-creator";
const ORGANIZATION: &str = "relay-organization";
const PRESET: &str = "relay-preset";
const NAMESPACE: &str = "relay-sandboxes";
const OTHER_NAMESPACE: &str = "relay-other-sandboxes";

struct Environment {
    id: &'static str,
    namespace: &'static str,
}

const LIVE: Environment = Environment {
    id: "6f1d1e9a-0b1c-4a52-9a4e-2c1f00000001",
    namespace: NAMESPACE,
};
const RELEASED: Environment = Environment {
    id: "6f1d1e9a-0b1c-4a52-9a4e-2c1f00000002",
    namespace: NAMESPACE,
};
const UNBOUND: Environment = Environment {
    id: "6f1d1e9a-0b1c-4a52-9a4e-2c1f00000003",
    namespace: NAMESPACE,
};
const ELSEWHERE: Environment = Environment {
    id: "6f1d1e9a-0b1c-4a52-9a4e-2c1f00000004",
    namespace: OTHER_NAMESPACE,
};

async fn seed(db: &TestDatabase, environment: &Environment) -> Result<()> {
    sqlx::query(
        "INSERT INTO environments \
         (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
          environment_operation_generation) \
         VALUES ($1,$2,$3,$4,'sandbox','running','started', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,3)",
    )
    .bind(environment.id)
    .bind(ORGANIZATION)
    .bind(CREATOR)
    .bind(PRESET)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_environment_backend \
         (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid) VALUES ($1,$2,$3,$4)",
    )
    .bind(environment.id)
    .bind(environment.namespace)
    .bind(format!("sandbox-{}", environment.id))
    .bind(Uuid::new_v4().to_string())
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// A synthetic projection selection digest.
const SELECTION: &str = "5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed5e1ec7ed";

/// Binds a fresh Pod of `environment` at `generation` with a credential
/// selection, releasing any earlier binding, as the recorder does, and with
/// the interception its first bind stored as not intercepted. Returns the new
/// Pod's UID.
async fn bind(db: &TestDatabase, environment: &Environment, generation: i64) -> Result<String> {
    bind_with(db, environment, generation, Some(SELECTION), Some(false)).await
}

async fn bind_with(
    db: &TestDatabase,
    environment: &Environment,
    generation: i64,
    selection: Option<&str>,
    interception: Option<bool>,
) -> Result<String> {
    let pod_uid = Uuid::new_v4().to_string();
    let mut tx = db.pool.begin().await?;
    sqlx::query(
        "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
          WHERE environment_id = $1 AND released_at IS NULL",
    )
    .bind(environment.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_workspace_bindings(pod_uid,environment_id,namespace,pod_name, \
           claim_uid,sandbox_uid,operation_generation,managed_credential_clients,credential_scope, \
           projection_selection_sha256,interception) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pod',$9,$10)",
    )
    .bind(&pod_uid)
    .bind(environment.id)
    .bind(environment.namespace)
    .bind(format!("pod-{pod_uid}"))
    .bind(Uuid::new_v4().to_string())
    .bind(Uuid::new_v4().to_string())
    .bind(generation)
    .bind(codewire_access::ManagedCredentialClients::default().encode())
    .bind(selection)
    .bind(interception)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sandbox_environment_backend SET pod_uid = $2, bound_at = now() \
          WHERE environment_id = $1",
    )
    .bind(environment.id)
    .bind(&pod_uid)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(pod_uid)
}

async fn release(db: &TestDatabase, environment: &Environment) -> Result<()> {
    let mut tx = db.pool.begin().await?;
    sqlx::query(
        "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
          WHERE environment_id = $1 AND released_at IS NULL",
    )
    .bind(environment.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sandbox_environment_backend SET pod_uid = NULL, bound_at = NULL \
          WHERE environment_id = $1",
    )
    .bind(environment.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

fn target(environment: &Environment, pod_uid: &str, generation: u64) -> Target {
    Target {
        environment_id: Uuid::parse_str(environment.id).unwrap(),
        namespace: environment.namespace.to_owned(),
        pod_uid: pod_uid.to_owned(),
        generation,
        scope: WorkspaceCredentialScope::Pod,
        interception: false,
        projection_selection_sha256: SELECTION.to_owned(),
        managed_credential_clients: codewire_access::ManagedCredentialClients::default()
            .encode()
            .to_owned(),
    }
}

/// Every seeded environment is running, so the broker can admit each.
fn running(environment: &Environment, pod_uid: &str, generation: u64) -> Live {
    Live {
        target: target(environment, pod_uid, generation),
        admissible: true,
    }
}

async fn set_state(
    db: &TestDatabase,
    environment: &Environment,
    state: &str,
    desired: &str,
) -> Result<()> {
    sqlx::query("UPDATE environments SET state = $2, desired_state = $3 WHERE id = $1")
        .bind(environment.id)
        .bind(state)
        .bind(desired)
        .execute(&db.pool)
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_relay_serves_exactly_the_live_bindings_of_its_namespace() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;
        sqlx::query(
            "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
             VALUES ($1,$2,'Relay','relay', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(PRESET)
        .bind(ORGANIZATION)
        .execute(&db.pool)
        .await?;
        for environment in [&LIVE, &RELEASED, &UNBOUND, &ELSEWHERE] {
            seed(&db, environment).await?;
        }
        ensure!(live_targets(&db.pool, NAMESPACE).await?.is_empty());

        let live = bind(&db, &LIVE, 3).await?;
        bind(&db, &RELEASED, 3).await?;
        let elsewhere = bind(&db, &ELSEWHERE, 3).await?;
        release(&db, &RELEASED).await?;
        let targets = live_targets(&db.pool, NAMESPACE).await?;
        ensure!(targets == [running(&LIVE, &live, 3)], "{targets:?}");
        ensure!(
            live_targets(&db.pool, OTHER_NAMESPACE).await? == [running(&ELSEWHERE, &elsewhere, 3)]
        );
        // The pass for one environment reads only its binding, in its
        // namespace.
        let live_id = Uuid::parse_str(LIVE.id)?;
        ensure!(live_target(&db.pool, NAMESPACE, live_id).await? == Some(running(&LIVE, &live, 3)));
        ensure!(
            live_target(&db.pool, OTHER_NAMESPACE, live_id)
                .await?
                .is_none()
        );
        ensure!(
            live_target(&db.pool, NAMESPACE, Uuid::parse_str(RELEASED.id)?)
                .await?
                .is_none()
        );

        // Bound while it starts: relayed, but the broker cannot admit it
        // until it runs; nor once it is asked to stop.
        for (state, desired) in [
            ("creating", "started"),
            ("starting", "started"),
            ("running", "stopped"),
        ] {
            set_state(&db, &LIVE, state, desired).await?;
            let starting = live_target(&db.pool, NAMESPACE, live_id).await?;
            ensure!(
                starting
                    == Some(Live {
                        target: target(&LIVE, &live, 3),
                        admissible: false,
                    }),
                "{state}/{desired}: {starting:?}"
            );
        }
        set_state(&db, &LIVE, "running", "started").await?;

        // While the sleep/quiesce lock is held (e.g. during a live snapshot
        // capture pause, #7116), the relay pauses new epochs without mutating
        // `environments.suspended_at`, then resumes as soon as it releases.
        let quiesce = crate::sleep_lock::lock_environment_sleep(&db.pool, LIVE.id).await?;
        let quiesced = live_target(&db.pool, NAMESPACE, live_id).await?;
        ensure!(
            quiesced
                == Some(Live {
                    target: target(&LIVE, &live, 3),
                    admissible: false,
                }),
            "held sleep/quiesce lock must pause relay admissibility: {quiesced:?}"
        );
        ensure!(
            !environment_admissible_for_relay(&db.pool, LIVE.id).await,
            "metal-v2 pre-dial admissibility check must fail closed while sleep/quiesce lock is held"
        );
        let metal_driver = Arc::new(crate::runtime::fake::FakeRuntimeDriver::default());
        let metal_endpoint = DaemonEndpoint::MetalV2 {
            pool: db.pool.clone(),
            runtime: Arc::clone(&metal_driver) as Arc<dyn RuntimeDriver>,
            namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
            environment_id: LIVE.id.to_owned(),
        };
        ensure!(
            metal_endpoint
                .connect("synthetic-cred", CancellationToken::new())
                .await
                .is_err(),
            "metal-v2 relay connect must fail closed while sleep/quiesce lock is held"
        );
        ensure!(
            metal_driver
                .daemon_stream_calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "metal-v2 relay connect must not dial daemon_stream while quiesced"
        );
        quiesce.release().await;
        ensure!(
            environment_admissible_for_relay(&db.pool, LIVE.id).await,
            "metal-v2 pre-dial admissibility check must recover after sleep/quiesce lock release"
        );
        ensure!(live_target(&db.pool, NAMESPACE, live_id).await? == Some(running(&LIVE, &live, 3)));

        // A replaced Pod is a different relay target, and the released
        // binding before it is never served again.
        let replacement = bind(&db, &LIVE, 4).await?;
        let targets = live_targets(&db.pool, NAMESPACE).await?;
        ensure!(targets == [running(&LIVE, &replacement, 4)], "{targets:?}");
        let plan = plan(
            [target(&LIVE, &live, 3)].iter(),
            &[target(&LIVE, &replacement, 4)],
        );
        ensure!(plan.stop == [live_id]);
        ensure!(plan.start == [target(&LIVE, &replacement, 4)]);

        // A stop releases the binding: nothing is relayed for it.
        release(&db, &LIVE).await?;
        ensure!(live_targets(&db.pool, NAMESPACE).await?.is_empty());

        // A Pod bound without a credential selection has no bridge to relay.
        bind_with(&db, &LIVE, 5, None, Some(false)).await?;
        ensure!(live_targets(&db.pool, NAMESPACE).await?.is_empty());
        ensure!(live_target(&db.pool, NAMESPACE, live_id).await?.is_none());

        // A Pod whose first bind hasn't stored its interception gets no
        // epoch (#4001), until a deployment that doesn't intercept settles
        // it as not intercepted: only in its own namespace, and never over
        // a stored decision.
        let undecided = bind_with(&db, &LIVE, 6, Some(SELECTION), None).await?;
        let elsewhere = bind_with(&db, &ELSEWHERE, 4, Some(SELECTION), None).await?;
        ensure!(live_targets(&db.pool, NAMESPACE).await?.is_empty());
        settle_not_intercepted(&db.pool, NAMESPACE).await?;
        ensure!(live_targets(&db.pool, NAMESPACE).await? == [running(&LIVE, &undecided, 6)]);
        ensure!(live_targets(&db.pool, OTHER_NAMESPACE).await?.is_empty());
        let intercepted = bind_with(&db, &LIVE, 7, Some(SELECTION), Some(true)).await?;
        settle_not_intercepted(&db.pool, NAMESPACE).await?;
        let mut expected = running(&LIVE, &intercepted, 7);
        expected.target.interception = true;
        ensure!(live_targets(&db.pool, NAMESPACE).await? == [expected]);
        settle_not_intercepted(&db.pool, OTHER_NAMESPACE).await?;
        ensure!(
            live_targets(&db.pool, OTHER_NAMESPACE).await? == [running(&ELSEWHERE, &elsewhere, 4)]
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_relay_daemon_endpoint_prefers_live_verified_direct_pod_ip_with_service_fallback()
-> Result<()> {
    use crate::runtime::MemberFacts;
    use crate::runtime::fake::FakeRuntimeDriver;
    use crate::sandbox::{DIRECT_CLAIM_PREFIX, DIRECT_WARM_POOL_LABEL, LABEL_ENV_ID};
    use std::collections::BTreeMap;

    let db = TestDatabase::create().await?;
    let result = async {
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;
        sqlx::query(
            "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
             VALUES ($1,$2,'Relay','relay', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(PRESET)
        .bind(ORGANIZATION)
        .execute(&db.pool)
        .await?;
        seed(&db, &LIVE).await?;
        let pod_uid = bind(&db, &LIVE, 1).await?;
        let pod_name = format!("pod-{pod_uid}");
        let pod_ip = "10.92.4.195";
        sqlx::query(
            "UPDATE sandbox_environment_backend \
                SET sandbox_claim_name = $2, pod_name = $3, pod_ip = $4 \
              WHERE environment_id = $1",
        )
        .bind(LIVE.id)
        .bind(format!("{DIRECT_CLAIM_PREFIX}{}", LIVE.id))
        .bind(&pod_name)
        .bind(pod_ip)
        .execute(&db.pool)
        .await?;

        let mut labels = BTreeMap::new();
        labels.insert(
            DIRECT_WARM_POOL_LABEL.to_owned(),
            "cw-pool-2000m-8192mi-120gi-b450bbae".to_owned(),
        );
        labels.insert(LABEL_ENV_ID.to_owned(), LIVE.id.to_owned());
        let verified_runtime: Arc<dyn RuntimeDriver> = Arc::new(FakeRuntimeDriver {
            member_facts: std::sync::Mutex::new(Some(MemberFacts {
                name: Some(pod_name.clone()),
                namespace: Some(NAMESPACE.to_owned()),
                uid: Some(pod_uid.clone()),
                terminating: false,
                service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.to_owned()),
                controllers: Vec::new(),
                labels,
                annotations: BTreeMap::new(),
                has_spec: false,
                volumes: Vec::new(),
                containers: Vec::new(),
                init_containers: Vec::new(),
                image_ids: Vec::new(),
                ip: pod_ip.to_owned(),
                ips: vec![pod_ip.to_owned()],
                phase: Some("Running".to_owned()),
                node_name: None,
                spec_json: serde_json::Value::Null,
            })),
            ..FakeRuntimeDriver::default()
        });

        let endpoint = DaemonEndpoint::LiveVerifiedPod {
            pool: db.pool.clone(),
            runtime: Arc::clone(&verified_runtime),
            namespace: NAMESPACE.to_owned(),
            environment_id: LIVE.id.to_owned(),
            pod_uid: pod_uid.clone(),
        };
        ensure!(
            endpoint.resolve().await == format!("http://{pod_ip}:7777"),
            "verified direct warm Pod must dial pod_ip directly"
        );

        let cluster = crate::daemon_rpc::cluster_daemon_endpoint(NAMESPACE, LIVE.id);
        let stale_uid_endpoint = DaemonEndpoint::LiveVerifiedPod {
            pool: db.pool.clone(),
            runtime: Arc::clone(&verified_runtime),
            namespace: NAMESPACE.to_owned(),
            environment_id: LIVE.id.to_owned(),
            pod_uid: "stale-pod-uid".to_owned(),
        };
        ensure!(
            stale_uid_endpoint.resolve().await == cluster,
            "stale pod_uid must fall back to cluster Service"
        );

        let failing_runtime: Arc<dyn RuntimeDriver> = Arc::new(FakeRuntimeDriver::default());
        let unverified_endpoint = DaemonEndpoint::LiveVerifiedPod {
            pool: db.pool.clone(),
            runtime: failing_runtime,
            namespace: NAMESPACE.to_owned(),
            environment_id: LIVE.id.to_owned(),
            pod_uid,
        };
        ensure!(
            unverified_endpoint.resolve().await == cluster,
            "unverified Kubernetes observation must fall back to cluster Service"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
