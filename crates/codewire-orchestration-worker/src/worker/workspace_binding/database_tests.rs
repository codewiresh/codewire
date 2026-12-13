//! Disposable-PostgreSQL proof for the binding writer and its readers
//! (design §5.5, §6 and §16). Only synthetic rows in an isolated test
//! database are used.

use std::time::Duration;

use anyhow::{Result, ensure};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgListener;

use super::*;
use crate::start_metrics::StartPath;
use crate::test_database_support::TestDatabase;
use crate::workspace_binding::{BindingStore, PgBindingStore, WORKSPACE_BINDINGS_CHANNEL};
use codewire_daemon_proto::WORKSPACE_BINDING_TOKEN_AUDIENCE;

use crate::sandbox::client::SandboxClient;

const CREATOR: &str = "workspace-binding-creator";
const ORGANIZATION: &str = "workspace-binding-organization";
const PRESET: &str = "workspace-binding-preset";
const NAMESPACE: &str = "binding-sandboxes";
const ENV_A: &str = "550e8400-e29b-41d4-a716-446655440000";
const ENV_B: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
const POD_1: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
const POD_2: &str = "a1560db3-8899-40c9-b521-500f223b04fb";
const PVC: &str = "9d8c7b6a-2222-4f5e-8d4c-3b2a1f0e9d8c";
const OTHER_PVC: &str = "3f2b1c0d-1111-4a2b-8c3d-4e5f6a7b8c9d";
const GENERATION: i64 = 3;

fn claim_uid(environment: &str) -> String {
    format!("c0ffee00{}", &environment[8..])
}

fn sandbox_uid(environment: &str) -> String {
    format!("5a4db0c5{}", &environment[8..])
}

async fn seed(db: &TestDatabase) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Binding','binding', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .execute(&db.pool)
    .await?;
    for environment in [ENV_A, ENV_B] {
        sqlx::query(
            "INSERT INTO environments \
             (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
              environment_operation_generation) \
             VALUES ($1,$2,$3,$4,'sandbox','running','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,$5)",
        )
        .bind(environment)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .bind(GENERATION)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend \
             (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid) \
             VALUES ($1,$2,$3,$4)",
        )
        .bind(environment)
        .bind(NAMESPACE)
        .bind(format!("sandbox-{environment}"))
        .bind(claim_uid(environment))
        .execute(&db.pool)
        .await?;
    }
    Ok(())
}

fn record(environment: &str, pod: &str) -> BindingRecord {
    BindingRecord {
        environment_id: environment.into(),
        organization_id: ORGANIZATION.into(),
        pod_uid: pod.into(),
        namespace: NAMESPACE.into(),
        pod_name: format!("sandbox-{environment}"),
        claim_uid: claim_uid(environment),
        sandbox_uid: sandbox_uid(environment),
        workspace_pvc_uid: Some(PVC.into()),
        operation_generation: GENERATION,
        projection_selection_sha256: None,
        managed_credential_clients: codewire_access::ManagedCredentialClients::default()
            .encode()
            .to_owned(),
        credential_scope: WorkspaceCredentialScope::Environment,
    }
}

/// The recorder's exact fence: authority at the current generation, the
/// environment row locked for `running`, then the writer, then commit.
async fn fenced_write(pool: &PgPool, record: &BindingRecord) -> Result<WriteOutcome> {
    let authority = ActivityAuthority::capture(pool, &record.environment_id, GENERATION).await?;
    let mut guard = authority.begin_external_mutation(&RUNNING).await?;
    let outcome = write_binding(guard.transaction(), record).await?;
    guard.commit().await?;
    Ok(outcome)
}

async fn pointer(
    pool: &PgPool,
    environment: &str,
) -> Result<(Option<String>, bool, Option<String>)> {
    Ok(sqlx::query_as(
        "SELECT pod_uid, bound_at IS NOT NULL, workspace_pvc_uid \
           FROM sandbox_environment_backend WHERE environment_id = $1",
    )
    .bind(environment)
    .fetch_one(pool)
    .await?)
}

async fn bindings(pool: &PgPool) -> Result<Vec<(String, String, bool)>> {
    Ok(sqlx::query_as(
        "SELECT pod_uid, environment_id, released_at IS NOT NULL \
           FROM sandbox_workspace_bindings ORDER BY bound_at, pod_uid",
    )
    .fetch_all(pool)
    .await?)
}

fn refused(error: &anyhow::Error) -> Option<WriteRefused> {
    error.downcast_ref::<WriteRefused>().copied()
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_first_write_records_the_binding_and_pointer_and_notifies_at_commit() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let mut listener = PgListener::connect_with(&db.pool).await?;
        listener.listen(WORKSPACE_BINDINGS_CHANNEL).await?;

        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        let mut guard = authority.begin_external_mutation(&RUNNING).await?;
        ensure!(write_binding(guard.transaction(), &record(ENV_A, POD_1)).await? == WriteOutcome::Recorded);
        // NOTIFY inside the transaction is delivered only at commit.
        ensure!(
            tokio::time::timeout(Duration::from_millis(300), listener.recv())
                .await
                .is_err(),
            "notification escaped before commit"
        );
        guard.commit().await?;
        let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv()).await??;
        ensure!(notification.payload() == POD_1);

        ensure!(pointer(&db.pool, ENV_A).await? == (Some(POD_1.into()), true, Some(PVC.into())));
        ensure!(bindings(&db.pool).await? == vec![(POD_1.into(), ENV_A.into(), false)]);
        let stored: (String, String, String, String, i64, String) = sqlx::query_as(
            "SELECT namespace, pod_name, claim_uid, sandbox_uid, operation_generation, credential_scope \
               FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(POD_1)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            stored
                == (
                    NAMESPACE.into(),
                    format!("sandbox-{ENV_A}"),
                    claim_uid(ENV_A),
                    sandbox_uid(ENV_A),
                    GENERATION,
                    "environment".into()
                )
        );

        // A rolled-back write announces nothing.
        let authority = ActivityAuthority::capture(&db.pool, ENV_B, GENERATION).await?;
        let mut guard = authority.begin_external_mutation(&RUNNING).await?;
        write_binding(guard.transaction(), &record(ENV_B, POD_2)).await?;
        drop(guard);
        ensure!(
            tokio::time::timeout(Duration::from_millis(500), listener.recv())
                .await
                .is_err(),
            "a rolled-back binding was announced"
        );
        ensure!(pointer(&db.pool, ENV_B).await?.0.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_rewriting_the_same_pod_is_idempotent() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        ensure!(fenced_write(&db.pool, &record(ENV_A, POD_1)).await? == WriteOutcome::Recorded);
        let first: (chrono::DateTime<chrono::Utc>,) = sqlx::query_as(
            "SELECT bound_at FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(ENV_A)
        .fetch_one(&db.pool)
        .await?;
        ensure!(fenced_write(&db.pool, &record(ENV_A, POD_1)).await? == WriteOutcome::Unchanged);
        let second: (chrono::DateTime<chrono::Utc>,) = sqlx::query_as(
            "SELECT bound_at FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(ENV_A)
        .fetch_one(&db.pool)
        .await?;
        ensure!(first == second, "an unchanged re-record moved bound_at");
        ensure!(bindings(&db.pool).await?.len() == 1);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_bound_to_another_environment_is_never_taken() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        fenced_write(&db.pool, &record(ENV_A, POD_1)).await?;
        let error = fenced_write(&db.pool, &record(ENV_B, POD_1))
            .await
            .expect_err("a second environment took a bound Pod");
        ensure!(refused(&error) == Some(WriteRefused::BoundElsewhere));
        ensure!(pointer(&db.pool, ENV_B).await? == (None, false, None));
        ensure!(pointer(&db.pool, ENV_A).await?.0.as_deref() == Some(POD_1));
        ensure!(bindings(&db.pool).await? == vec![(POD_1.into(), ENV_A.into(), false)]);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_replacement_pod_releases_the_previous_binding() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        fenced_write(&db.pool, &record(ENV_A, POD_1)).await?;
        ensure!(fenced_write(&db.pool, &record(ENV_A, POD_2)).await? == WriteOutcome::Recorded);
        ensure!(pointer(&db.pool, ENV_A).await?.0.as_deref() == Some(POD_2));
        let rows = bindings(&db.pool).await?;
        ensure!(rows.contains(&(POD_1.into(), ENV_A.into(), true)));
        ensure!(rows.contains(&(POD_2.into(), ENV_A.into(), false)));
        // A released binding never comes back.
        let error = fenced_write(&db.pool, &record(ENV_A, POD_1))
            .await
            .expect_err("a released binding was revived");
        ensure!(refused(&error) == Some(WriteRefused::Released));
        ensure!(pointer(&db.pool, ENV_A).await?.0.as_deref() == Some(POD_2));

        // A binding stamped ahead of this transaction's clock is still
        // released, at its own bind time, never before it.
        let ahead = "0c1d2e3f-4a5b-4c6d-8e7f-8091a2b3c4d5";
        let mut tx = db.pool.begin().await?;
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings \
             (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid, \
              operation_generation, managed_credential_clients, credential_scope, bound_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'environment', now() + interval '1 hour')",
        )
        .bind(ahead)
        .bind(ENV_B)
        .bind(NAMESPACE)
        .bind(format!("sandbox-{ENV_B}"))
        .bind(claim_uid(ENV_B))
        .bind(sandbox_uid(ENV_B))
        .bind(GENERATION)
        .bind(codewire_access::ManagedCredentialClients::default().encode())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE sandbox_environment_backend SET pod_uid = $2, bound_at = now() \
              WHERE environment_id = $1",
        )
        .bind(ENV_B)
        .bind(ahead)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut replacement = record(ENV_B, POD_1);
        replacement.pod_uid = "1d2e3f4a-5b6c-4d7e-8f90-a1b2c3d4e5f6".into();
        replacement.workspace_pvc_uid = None;
        ensure!(fenced_write(&db.pool, &replacement).await? == WriteOutcome::Recorded);
        let released: bool = sqlx::query_scalar(
            "SELECT released_at = bound_at FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(ahead)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            released,
            "a future-stamped binding was not released at its bind time"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_stale_or_non_running_authority_writes_nothing() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let stale = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        sqlx::query("UPDATE environments SET environment_operation_generation = $2 WHERE id = $1")
            .bind(ENV_A)
            .bind(GENERATION + 1)
            .execute(&db.pool)
            .await?;
        let error = match stale.begin_external_mutation(&RUNNING).await {
            Ok(_) => anyhow::bail!("a stale authority locked the environment"),
            Err(error) => error,
        };
        ensure!(is_authority_lost(&error));

        sqlx::query("UPDATE environments SET state = 'stopping' WHERE id = $1")
            .bind(ENV_B)
            .execute(&db.pool)
            .await?;
        let error = fenced_write(&db.pool, &record(ENV_B, POD_2))
            .await
            .expect_err("a non-running environment was bound");
        ensure!(is_authority_lost(&error));
        ensure!(pointer(&db.pool, ENV_A).await?.0.is_none());
        ensure!(pointer(&db.pool, ENV_B).await?.0.is_none());
        ensure!(bindings(&db.pool).await?.is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_backend_changes_and_pvc_substitution_are_refused() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let mut replaced_claim = record(ENV_A, POD_1);
        replaced_claim.claim_uid = claim_uid(ENV_B);
        let error = fenced_write(&db.pool, &replaced_claim).await.expect_err("claim");
        ensure!(refused(&error) == Some(WriteRefused::BackendChanged));

        let mut other_namespace = record(ENV_A, POD_1);
        other_namespace.namespace = "other-sandboxes".into();
        let error = fenced_write(&db.pool, &other_namespace).await.expect_err("namespace");
        ensure!(refused(&error) == Some(WriteRefused::BackendChanged));

        sqlx::query(
            "UPDATE sandbox_environment_backend SET workspace_pvc_uid = $2 WHERE environment_id = $1",
        )
        .bind(ENV_A)
        .bind(OTHER_PVC)
        .execute(&db.pool)
        .await?;
        let error = fenced_write(&db.pool, &record(ENV_A, POD_1))
            .await
            .expect_err("a substituted PVC was bound");
        ensure!(refused(&error) == Some(WriteRefused::PvcMismatch));
        ensure!(pointer(&db.pool, ENV_A).await? == (None, false, Some(OTHER_PVC.into())));
        ensure!(bindings(&db.pool).await?.is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_first_workspace_pvc_uid_is_recorded_once() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        sqlx::query(
            "UPDATE environments SET state = 'stopped', desired_state = 'stopped' WHERE id = $1",
        )
        .bind(ENV_A)
        .execute(&db.pool)
        .await?;
        let write = |pvc: &'static str, claim: String| {
            let pool = db.pool.clone();
            async move {
                let authority = ActivityAuthority::capture(&pool, ENV_A, GENERATION).await?;
                let mut guard = authority.begin_external_mutation(&["stopped"]).await?;
                let outcome =
                    write_first_workspace_pvc(guard.transaction(), ENV_A, &claim, pvc).await?;
                guard.commit().await?;
                Ok::<_, anyhow::Error>(outcome)
            }
        };
        ensure!(write(PVC, claim_uid(ENV_B)).await? == WriteOutcome::Unchanged);
        ensure!(pointer(&db.pool, ENV_A).await?.2.is_none());
        ensure!(write(PVC, claim_uid(ENV_A)).await? == WriteOutcome::Recorded);
        // Only the restore adoption path may move a recorded UID.
        ensure!(write(OTHER_PVC, claim_uid(ENV_A)).await? == WriteOutcome::Unchanged);
        ensure!(pointer(&db.pool, ENV_A).await?.2.as_deref() == Some(PVC));
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_bind_lookup_applies_every_bindability_condition() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let store = PgBindingStore::from_pool(db.pool.clone());
        let pod_name = format!("sandbox-{ENV_A}");
        ensure!(
            store
                .live_binding(POD_1, NAMESPACE, &pod_name)
                .await?
                .is_none()
        );
        fenced_write(&db.pool, &record(ENV_A, POD_1)).await?;
        let binding = store
            .live_binding(POD_1, NAMESPACE, &pod_name)
            .await?
            .expect("recorded binding");
        ensure!(binding.environment_id == ENV_A && binding.sandbox_uid == sandbox_uid(ENV_A));
        ensure!(
            binding.claim_uid == claim_uid(ENV_A) && binding.operation_generation == GENERATION
        );
        ensure!(binding.credential_scope == WorkspaceCredentialScope::Environment);

        // The reviewed coordinates must match exactly.
        ensure!(
            store
                .live_binding(POD_1, "other", &pod_name)
                .await?
                .is_none()
        );
        ensure!(
            store
                .live_binding(POD_1, NAMESPACE, "other")
                .await?
                .is_none()
        );

        // An environment that is not bindable reads as nothing recorded.
        for (column, value) in [
            ("state", "'stopping'"),
            ("desired_state", "'stopped'"),
            ("deletion_requested_at", "now()"),
        ] {
            sqlx::query(&format!(
                "UPDATE environments SET {column} = {value} WHERE id = $1"
            ))
            .bind(ENV_A)
            .execute(&db.pool)
            .await?;
            ensure!(
                store
                    .live_binding(POD_1, NAMESPACE, &pod_name)
                    .await?
                    .is_none(),
                "{column}"
            );
            sqlx::query(
                "UPDATE environments SET state = 'running', desired_state = 'started', \
                 deletion_requested_at = NULL WHERE id = $1",
            )
            .bind(ENV_A)
            .execute(&db.pool)
            .await?;
        }
        ensure!(
            store
                .live_binding(POD_1, NAMESPACE, &pod_name)
                .await?
                .is_some()
        );

        // A replacement releases the old binding and moves the pointer.
        fenced_write(&db.pool, &record(ENV_A, POD_2)).await?;
        ensure!(
            store
                .live_binding(POD_1, NAMESPACE, &pod_name)
                .await?
                .is_none()
        );
        ensure!(
            store
                .live_binding(POD_2, NAMESPACE, &pod_name)
                .await?
                .is_some()
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_backfill_rotation_reaches_every_environment() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        // Twenty more unbound running environments than one batch holds.
        let ids: Vec<String> = (0..20)
            .map(|index| format!("7a3b0c1d-0000-4000-8000-{index:012}"))
            .collect();
        for id in &ids {
            sqlx::query(
                "INSERT INTO environments \
                 (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
                  environment_operation_generation) \
                 VALUES ($1,$2,$3,$4,'sandbox','running','started', \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,1)",
            )
            .bind(id)
            .bind(ORGANIZATION)
            .bind(CREATOR)
            .bind(PRESET)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO sandbox_environment_backend \
                 (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid) VALUES ($1,$2,$3,$4)",
            )
            .bind(id)
            .bind(NAMESPACE)
            .bind(format!("sandbox-{id}"))
            .bind(claim_uid(id))
            .execute(&db.pool)
            .await?;
        }
        // ENV_A and ENV_B are unbound too: 22 in all. Taking every turn in
        // batches of 16 reaches all 22 before any environment repeats, even
        // when every one of them keeps failing.
        let mut cursor = None;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..2 {
            for id in rotate(&db.pool, UNBOUND_RUNNING, &mut cursor, BACKFILL_BATCH).await? {
                ensure!(seen.insert(id.clone()), "{id} repeated before every environment had a turn");
                cursor = Some(id);
            }
        }
        ensure!(seen.len() == 22, "{} environments reached", seen.len());
        // Then it wraps to the start.
        let again = rotate(&db.pool, UNBOUND_RUNNING, &mut cursor, BACKFILL_BATCH).await?;
        ensure!(again.first().map(String::as_str) == seen.iter().next().map(String::as_str));

        // A bound environment leaves the unbound rotation and joins the bound one.
        fenced_write(&db.pool, &record(ENV_A, POD_1)).await?;
        let mut unbound_cursor = None;
        let mut bound_cursor = None;
        let unbound = rotate(&db.pool, UNBOUND_RUNNING, &mut unbound_cursor, 64).await?;
        let bound = rotate(&db.pool, BOUND_RUNNING, &mut bound_cursor, 64).await?;
        ensure!(unbound.len() == 21 && !unbound.contains(&ENV_A.to_owned()));
        ensure!(bound == vec![ENV_A.to_owned()]);
        Ok(())
    }
    .await;
    db.finish(result).await
}

// ------------------------------------------------- enforced recorder (B2)

/// A path-routed synthetic Kubernetes API holding the exact objects one
/// binding attempt reads. It records every request and serves a DELETE by
/// removing the object, so tests observe the UID-preconditioned deletion.
#[derive(Clone, Default)]
struct FakeKube {
    objects: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>,
    requests: std::sync::Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>>,
}

const SANDBOXES_API: &str = "/apis/agents.x-k8s.io/v1beta1/namespaces";
const CLAIMS_API: &str = "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces";
const CORE_API: &str = "/api/v1/namespaces";
const WORKSPACE_IMAGE: &str = "registry.example.test/codewire/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const DIND_IMAGE: &str = "docker.io/library/docker:28-dind";

fn pod_path(environment: &str) -> String {
    format!("{CORE_API}/{NAMESPACE}/pods/sandbox-{environment}")
}

fn pvc_path(environment: &str) -> String {
    format!("{CORE_API}/{NAMESPACE}/persistentvolumeclaims/workspace-sandbox-{environment}")
}

impl FakeKube {
    fn put(&self, path: String, object: serde_json::Value) {
        self.objects.lock().unwrap().insert(path, object);
    }

    fn update(&self, path: &str, edit: impl FnOnce(&mut serde_json::Value)) {
        edit(
            self.objects
                .lock()
                .unwrap()
                .get_mut(path)
                .expect("fixture object"),
        );
    }

    fn deletes(&self) -> Vec<(String, serde_json::Value)> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _, _)| method == "DELETE")
            .map(|(_, path, body)| (path.clone(), body.clone()))
            .collect()
    }

    /// The object this fake serves at `path`.
    fn object(&self, path: &str) -> serde_json::Value {
        self.objects.lock().unwrap()[path].clone()
    }

    /// GET requests served so far.
    fn gets(&self) -> usize {
        self.requests()
            .iter()
            .filter(|(method, _)| method == "GET")
            .count()
    }

    /// Every request served so far, as method and path.
    fn requests(&self) -> Vec<(String, String)> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|(method, path, _)| (method.clone(), path.clone()))
            .collect()
    }

    /// The Kubernetes driver over this fake's API.
    fn driver(&self) -> std::sync::Arc<dyn crate::runtime::RuntimeDriver> {
        self.driver_with(&pool_cfg())
    }

    fn driver_with(
        &self,
        cfg: &SandboxWorkerCfg,
    ) -> std::sync::Arc<dyn crate::runtime::RuntimeDriver> {
        crate::runtime::kubernetes::KubernetesDriver::shared(self.client(), cfg.into())
    }

    fn client(&self) -> kube::Client {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, Response, StatusCode};
        let fake = self.clone();
        let service = axum::Router::new().fallback(move |request: Request<Body>| {
            let fake = fake.clone();
            async move {
                let method = request.method().to_string();
                let path = request.uri().path().to_owned();
                let bytes = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
                let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                fake.requests
                    .lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), body));
                let found = match method.as_str() {
                    "GET" => fake.objects.lock().unwrap().get(&path).cloned(),
                    "DELETE" => fake.objects.lock().unwrap().remove(&path),
                    _ => None,
                };
                let (status, body) = match found {
                    Some(object) => (StatusCode::OK, object),
                    None => (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion":"v1","kind":"Status","status":"Failure",
                               "reason":"NotFound","code":404}),
                    ),
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        kube::Client::new(service, "default")
    }

    /// A converged, Ready Claim → Sandbox → Pod chain with a Bound PVC for
    /// `environment`. `scope` picks how the Pod was rendered.
    fn runtime(environment: &str, pod_uid: &str, scope: WorkspaceCredentialScope) -> Self {
        let fake = Self::default();
        let name = format!("sandbox-{environment}");
        let sandbox_labels = crate::sandbox::runtime_identity_labels(
            environment,
            ORGANIZATION,
            GENERATION,
            "sandbox",
        );
        let workspace_labels = crate::sandbox::runtime_identity_labels(
            environment,
            ORGANIZATION,
            GENERATION,
            "workspace",
        );
        fake.put(
            format!("{CLAIMS_API}/{NAMESPACE}/sandboxclaims/{name}"),
            json!({
                "apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxClaim",
                "metadata": {"name": name, "namespace": NAMESPACE, "uid": claim_uid(environment),
                    "resourceVersion": "5", "labels": sandbox_labels},
                "spec": {"additionalPodMetadata": {"labels": workspace_labels}},
                "status": {"sandbox": {"name": name},
                    "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}]},
            }),
        );
        fake.put(
            format!("{SANDBOXES_API}/{NAMESPACE}/sandboxes/{name}"),
            json!({
                "apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
                "metadata": {"name": name, "namespace": NAMESPACE, "uid": sandbox_uid(environment),
                    "generation": 2,
                    "ownerReferences": [{"apiVersion": "extensions.agents.x-k8s.io/v1beta1",
                        "kind": "SandboxClaim", "name": name, "uid": claim_uid(environment),
                        "controller": true}]},
                "spec": {
                    "podTemplate": {"metadata": {"labels": workspace_labels},
                        "spec": {"containers": [
                            {"name": "workspace", "image": WORKSPACE_IMAGE},
                            {"name": "dind", "image": DIND_IMAGE}]}},
                    "volumeClaimTemplates": [{"metadata": {"name": "workspace"}}]},
                "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}]},
            }),
        );
        let (workspace_env, extra_volume) = match scope {
            WorkspaceCredentialScope::Environment => (
                json!([{"name": "CODEWIRE_DAEMON_AUTH_TOKEN", "value": "synthetic-environment-token"}]),
                json!(null),
            ),
            WorkspaceCredentialScope::Pod => (
                json!([]),
                json!({"name": WORKSPACE_BINDING_VOLUME, "projected": {"sources": [
                    {"serviceAccountToken": {"audience": WORKSPACE_BINDING_TOKEN_AUDIENCE,
                        "expirationSeconds": 600, "path": "token"}}]}}),
            ),
        };
        let mut volumes = vec![json!({"name": "workspace",
            "persistentVolumeClaim": {"claimName": format!("workspace-{name}")}})];
        if !extra_volume.is_null() {
            volumes.push(extra_volume);
        }
        fake.put(
            pod_path(environment),
            json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": name, "namespace": NAMESPACE, "uid": pod_uid,
                    "labels": workspace_labels,
                    "ownerReferences": [{"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
                        "name": name, "uid": sandbox_uid(environment), "controller": true}]},
                "spec": {"serviceAccountName": "codewire-sandbox",
                    "containers": [
                        {"name": "workspace", "image": WORKSPACE_IMAGE, "env": workspace_env},
                        {"name": "dind", "image": DIND_IMAGE}],
                    "volumes": volumes},
                "status": {"phase": "Running",
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "containerStatuses": [
                        {"name": "workspace", "image": WORKSPACE_IMAGE, "imageID":
                            "registry.example.test/codewire/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                         "ready": true, "started": true, "restartCount": 0},
                        {"name": "dind", "image": DIND_IMAGE, "imageID": "docker.io/library/docker@sha256:aaaa",
                         "ready": true, "started": true, "restartCount": 0}]},
            }),
        );
        fake.put(
            pvc_path(environment),
            json!({
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": format!("workspace-{name}"), "namespace": NAMESPACE, "uid": PVC,
                    "ownerReferences": [{"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
                        "name": name, "uid": sandbox_uid(environment), "controller": true}]},
                "spec": {"accessModes": ["ReadWriteOnce"]},
                "status": {"phase": "Bound"},
            }),
        );
        fake
    }
}

/// The pool a pool-born environment's member comes from, as the driver
/// renders it.
fn pool_rendering(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
) -> Result<crate::sandbox::warm_pool::WarmPoolObjects> {
    Ok(crate::runtime::kubernetes::warm_pools::render_pool(
        &cfg.into(),
        NAMESPACE,
        &pool_born::pool_born_rendering(
            cfg,
            env,
            &crate::egress::own_mode::SandboxMode {
                name: String::new(),
                broker: cfg.hosted_egress.enabled,
            },
        )?
        .0,
    )?
    .objects)
}

fn observed(environment: &str, pod_uid: &str) -> crate::runtime::VerifiedChain {
    crate::runtime::VerifiedChain::for_test(
        &sandbox_uid(environment),
        &format!("sandbox-{environment}"),
        pod_uid,
    )
}

async fn set_state(pool: &PgPool, environment: &str, state: &str) -> Result<()> {
    sqlx::query("UPDATE environments SET state = $2 WHERE id = $1")
        .bind(environment)
        .bind(state)
        .execute(pool)
        .await?;
    Ok(())
}

async fn enforced(
    pool: &PgPool,
    fake: &FakeKube,
    environment: &str,
    pod_uid: &str,
    states: &[&str],
) -> Result<WriteOutcome> {
    let env = load_environment(pool, environment).await?;
    let backend = crate::worker::env_data::load_backend_row(pool, environment).await?;
    let authority = ActivityAuthority::capture(pool, environment, GENERATION).await?;
    record_workspace_binding(
        fake.driver().as_ref(),
        None,
        &env,
        &backend,
        &authority,
        states,
        &observed(environment, pod_uid),
        None,
    )
    .await
    .map(|(outcome, _)| outcome)
}

fn bind_refused(error: &anyhow::Error) -> Option<BindRefused> {
    error.downcast_ref::<BindRefused>().copied()
}

/// Design §10 and §16: the enforced recorder binds the exact observed Pod on
/// create (`creating`) and start (`starting`), records the PVC on first
/// resolution, and is idempotent for the same Pod. A legacy Pod records its
/// environment scope; an identity-free Pod records `pod` with the captured
/// environment row.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_enforced_recorder_binds_the_observed_pod_on_create_and_start() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        let legacy = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Environment);
        ensure!(
            enforced(&db.pool, &legacy, ENV_A, POD_1, &["creating"]).await?
                == WriteOutcome::Recorded
        );
        ensure!(pointer(&db.pool, ENV_A).await? == (Some(POD_1.into()), true, Some(PVC.into())));
        ensure!(
            enforced(&db.pool, &legacy, ENV_A, POD_1, &["creating"]).await?
                == WriteOutcome::Unchanged
        );
        ensure!(legacy.deletes().is_empty());

        set_state(&db.pool, ENV_B, "starting").await?;
        let identity_free = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        ensure!(
            enforced(&db.pool, &identity_free, ENV_B, POD_2, &["starting"]).await?
                == WriteOutcome::Recorded
        );
        let scope: (String, i64, Option<String>) = sqlx::query_as(
            "SELECT credential_scope, operation_generation, projection_selection_sha256 \
               FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(POD_2)
        .fetch_one(&db.pool)
        .await?;
        ensure!(scope == ("pod".into(), GENERATION, None));
        let live = live_environment_binding(&db.pool, ENV_B).await?;
        ensure!(
            live.as_ref().is_some_and(|live| live.pod_uid == POD_2
                && live.credential_scope == WorkspaceCredentialScope::Pod)
        );

        // Only lifecycle states can bind: a stopped environment refuses.
        set_state(&db.pool, ENV_B, "stopped").await?;
        let error = enforced(&db.pool, &identity_free, ENV_B, POD_2, &["running"])
            .await
            .expect_err("a stopped environment was bound");
        ensure!(is_authority_lost(&error), "{error:#}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Design §5.6: a failed check fails the activity. An unbound identity-free
/// Pod is deleted with a UID precondition so it never serves; a legacy Pod
/// keeps its rendered token and is never deleted here.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_failed_check_deletes_only_an_unbound_identity_free_pod() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        let identity_free = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        identity_free.update(&pod_path(ENV_A), |pod| {
            pod["status"]["containerStatuses"][0]["imageID"] =
                json!("registry.example.test/codewire/workspace@sha256:9999999999999999999999999999999999999999999999999999999999999999");
        });
        let error = enforced(&db.pool, &identity_free, ENV_A, POD_1, &["creating"])
            .await
            .expect_err("a digest mismatch was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::Denied("images")));
        let deletes = identity_free.deletes();
        ensure!(deletes.len() == 1, "{deletes:?}");
        ensure!(deletes[0].0 == pod_path(ENV_A));
        ensure!(deletes[0].1["preconditions"]["uid"] == POD_1, "{:?}", deletes[0].1);
        ensure!(bindings(&db.pool).await?.is_empty());
        ensure!(pointer(&db.pool, ENV_A).await?.0.is_none());

        set_state(&db.pool, ENV_B, "creating").await?;
        let legacy = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Environment);
        legacy.update(&pod_path(ENV_B), |pod| {
            pod["spec"]["containers"][1]["image"] = json!("docker.io/library/docker:other");
        });
        let error = enforced(&db.pool, &legacy, ENV_B, POD_2, &["creating"])
            .await
            .expect_err("an image mismatch was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::Denied("images")));
        ensure!(legacy.deletes().is_empty(), "a legacy Pod was deleted");

        // A PVC substitute under the same name fails the PVC check.
        let substitute = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        sqlx::query("UPDATE sandbox_environment_backend SET workspace_pvc_uid = $2 WHERE environment_id = $1")
            .bind(ENV_B)
            .bind(OTHER_PVC)
            .execute(&db.pool)
            .await?;
        let error = enforced(&db.pool, &substitute, ENV_B, POD_2, &["creating"])
            .await
            .expect_err("a substituted PVC was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::Denied("workspace PVC")));
        // A resolution error may be an API failure: refused, never deleted.
        ensure!(substitute.deletes().is_empty());
        // A Pod that mounts another claim than the resolved PVC is deleted.
        let mounts_other = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        sqlx::query("UPDATE sandbox_environment_backend SET workspace_pvc_uid = NULL WHERE environment_id = $1")
            .bind(ENV_B)
            .execute(&db.pool)
            .await?;
        mounts_other.update(&pod_path(ENV_B), |pod| {
            pod["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"] = json!("workspace-other");
        });
        let error = enforced(&db.pool, &mounts_other, ENV_B, POD_2, &["creating"])
            .await
            .expect_err("a Pod mounting another claim was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::Denied("workspace volume")));
        ensure!(mounts_other.deletes().len() == 1);
        // An unreadable chain (here: no Claim at all) refuses without deleting.
        let unreadable = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        unreadable
            .objects
            .lock()
            .unwrap()
            .retain(|path, _| !path.contains("sandboxclaims"));
        let error = enforced(&db.pool, &unreadable, ENV_B, POD_2, &["creating"])
            .await
            .expect_err("an unreadable chain was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::ChainUnverified));
        ensure!(unreadable.deletes().is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// §14 "Double bind" and "Adoption lag": a Pod bound to another environment
/// is never taken or deleted; a Pod whose labels have not converged, or that
/// was replaced since the observation, is refused without a write or delete.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pod_bound_elsewhere_or_not_converged_is_never_bound_or_deleted() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        // POD_1 is already ENV_A's.
        fenced_write(&db.pool, &record(ENV_A, POD_1)).await?;
        set_state(&db.pool, ENV_B, "creating").await?;
        let stolen = FakeKube::runtime(ENV_B, POD_1, WorkspaceCredentialScope::Pod);
        let error = enforced(&db.pool, &stolen, ENV_B, POD_1, &["creating"])
            .await
            .expect_err("a Pod bound elsewhere was taken");
        ensure!(
            bind_refused(&error) == Some(BindRefused::BoundElsewhere),
            "{error:#}"
        );
        ensure!(
            stolen.deletes().is_empty(),
            "another environment's Pod was deleted"
        );
        ensure!(pointer(&db.pool, ENV_B).await?.0.is_none());

        let lagging = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        lagging.update(&pod_path(ENV_B), |pod| {
            pod["metadata"]["labels"]["codewire.sh/environment-operation-generation"] = json!("2");
        });
        let error = enforced(&db.pool, &lagging, ENV_B, POD_2, &["creating"])
            .await
            .expect_err("a Pod with stale labels was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::NotConverged));
        ensure!(lagging.deletes().is_empty());

        let replaced = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        let error = enforced(
            &db.pool,
            &replaced,
            ENV_B,
            "1d2e3f4a-5b6c-4d7e-8f90-a1b2c3d4e5f6",
            &["creating"],
        )
        .await
        .expect_err("a replaced Pod was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::PodChanged));
        ensure!(replaced.deletes().is_empty());

        let terminating = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        terminating.update(&pod_path(ENV_B), |pod| {
            pod["metadata"]["deletionTimestamp"] = json!("2026-10-02T00:00:00Z");
        });
        let error = enforced(&db.pool, &terminating, ENV_B, POD_2, &["creating"])
            .await
            .expect_err("a terminating Pod was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::ChainUnverified));
        ensure!(terminating.deletes().is_empty());
        ensure!(bindings(&db.pool).await? == vec![(POD_1.into(), ENV_A.into(), false)]);
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Stop, a restart before resume and destroy release the binding only once
/// its Pod is observed absent, and clear the pointer; the lookups the
/// listener, gateway and daemon credential use then find nothing live.
/// Release is idempotent and fenced.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_release_clears_the_pointer_and_every_live_lookup() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let mut pod_scope = record(ENV_A, POD_1);
        pod_scope.credential_scope = WorkspaceCredentialScope::Pod;
        fenced_write(&db.pool, &pod_scope).await?;
        let secret = "synthetic-session-secret";
        ensure!(
            environment_daemon_credential(&db.pool, None, secret, ENV_A).await?
                == crate::worker::environment_auth::issue_workspace_daemon_credential(
                    secret, ENV_A, POD_1
                )?
        );

        set_state(&db.pool, ENV_A, "stopping").await?;
        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        // Design §10: never while the bound Pod is present, even terminating.
        let present = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        present.update(&pod_path(ENV_A), |pod| {
            pod["metadata"]["deletionTimestamp"] = json!("2026-10-02T00:00:00Z");
        });
        let error = release_workspace_binding(present.driver().as_ref(), &authority, &["stopping"])
            .await
            .expect_err("a binding was released while its Pod was present");
        ensure!(
            error.downcast_ref::<BoundPodPresent>().is_some(),
            "{error:#}"
        );
        ensure!(pointer(&db.pool, ENV_A).await?.0.as_deref() == Some(POD_1));
        ensure!(live_environment_binding(&db.pool, ENV_A).await?.is_some());
        // The same name on another Pod UID means the bound Pod is gone.
        let replaced = FakeKube::runtime(ENV_A, POD_2, WorkspaceCredentialScope::Pod);
        ensure!(
            release_workspace_binding(replaced.driver().as_ref(), &authority, &["stopping"])
                .await?
        );
        let absent = FakeKube::default().driver();
        ensure!(!release_workspace_binding(absent.as_ref(), &authority, &["stopping"]).await?);
        ensure!(present.deletes().is_empty() && replaced.deletes().is_empty());
        ensure!(pointer(&db.pool, ENV_A).await? == (None, false, Some(PVC.into())));
        ensure!(bindings(&db.pool).await? == vec![(POD_1.into(), ENV_A.into(), true)]);
        ensure!(live_environment_binding(&db.pool, ENV_A).await?.is_none());
        // With no live binding only a legacy current Pod receives the
        // environment token (review L4). An unbound identity-free Pod, an
        // unreadable Pod, or no Kubernetes client gets no credential at all.
        let legacy = FakeKube::runtime(ENV_A, POD_2, WorkspaceCredentialScope::Environment);
        ensure!(
            environment_daemon_credential(&db.pool, Some(legacy.driver().as_ref()), secret, ENV_A)
                .await?
                == crate::worker::environment_auth::issue_token(
                    secret,
                    ENV_A,
                    crate::worker::environment_auth::SCOPE_DAEMON
                )?
        );
        let unbound = FakeKube::runtime(ENV_A, POD_2, WorkspaceCredentialScope::Pod);
        for kube in [
            Some(unbound.driver()),
            Some(FakeKube::default().driver()),
            None,
        ] {
            let error = environment_daemon_credential(&db.pool, kube.as_deref(), secret, ENV_A)
                .await
                .expect_err("an unbound non-legacy Pod received the environment token");
            ensure!(
                error.downcast_ref::<DaemonNotBound>().is_some(),
                "{error:#}"
            );
        }
        let store = PgBindingStore::from_pool(db.pool.clone());
        ensure!(
            store
                .live_binding(POD_1, NAMESPACE, &format!("sandbox-{ENV_A}"))
                .await?
                .is_none()
        );

        // A stale authority releases nothing.
        fenced_write(&db.pool, &record(ENV_B, POD_2)).await?;
        let stale = ActivityAuthority::capture(&db.pool, ENV_B, GENERATION).await?;
        sqlx::query("UPDATE environments SET environment_operation_generation = $2 WHERE id = $1")
            .bind(ENV_B)
            .bind(GENERATION + 1)
            .execute(&db.pool)
            .await?;
        let error = release_workspace_binding(absent.as_ref(), &stale, &RUNNING)
            .await
            .expect_err("a stale authority released a binding");
        ensure!(is_authority_lost(&error));
        ensure!(pointer(&db.pool, ENV_B).await?.0.as_deref() == Some(POD_2));
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Design §12: a restore adoption is the one path that moves the recorded
/// PVC UID. It needs no live binding, a PVC that resolves by the new UID
/// through the adoption window, and the generation fence.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_restore_adoption_moves_the_pvc_uid_only_when_unbound_and_resolvable() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        sqlx::query("UPDATE sandbox_environment_backend SET workspace_pvc_uid = $2 WHERE environment_id = $1")
            .bind(ENV_A)
            .bind(PVC)
            .execute(&db.pool)
            .await?;
        set_state(&db.pool, ENV_A, "starting").await?;
        let fake = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        let sandbox_name = format!("sandbox-{ENV_A}");
        let restored = |labels: serde_json::Value| {
            json!({
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": format!("workspace-{sandbox_name}"), "namespace": NAMESPACE,
                    "uid": OTHER_PVC, "labels": labels},
                "spec": {"accessModes": ["ReadWriteOnce"],
                    "dataSource": {"apiGroup": "snapshot.storage.k8s.io",
                        "kind": "VolumeSnapshot", "name": "workspace-backup"}},
                "status": {"phase": "Pending"},
            })
        };
        let backend = crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?;
        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;

        // A same-name PVC without this Sandbox's tracking label never adopts.
        fake.put(pvc_path(ENV_A), restored(json!({"agents.x-k8s.io/sandbox-name-hash": "0123abcd"})));
        let error = adopt_restored_workspace_pvc(fake.driver().as_ref(), &authority, &["starting"], &backend, OTHER_PVC)
            .await
            .expect_err("an untracked PVC was adopted");
        ensure!(error.downcast_ref::<AdoptionRefused>() == Some(&AdoptionRefused::NotResolvable));
        let error = adopt_restored_workspace_pvc(fake.driver().as_ref(), &authority, &["starting"], &backend, "not-a-uid")
            .await
            .expect_err("a malformed UID was adopted");
        ensure!(error.downcast_ref::<AdoptionRefused>() == Some(&AdoptionRefused::InvalidUid));

        let tracked = restored(json!({
            "agents.x-k8s.io/sandbox-name-hash": crate::sandbox::client::sandbox_name_hash(&sandbox_name),
        }));
        fake.put(pvc_path(ENV_A), tracked);
        // A live binding blocks adoption: the PVC changes only between stop
        // and resume.
        set_state(&db.pool, ENV_A, "running").await?;
        fenced_write(&db.pool, &record(ENV_A, POD_1)).await?;
        set_state(&db.pool, ENV_A, "starting").await?;
        let error = adopt_restored_workspace_pvc(fake.driver().as_ref(), &authority, &["starting"], &backend, OTHER_PVC)
            .await
            .expect_err("a bound environment adopted a PVC");
        ensure!(error.downcast_ref::<AdoptionRefused>() == Some(&AdoptionRefused::Bound));
        // Stopped: the Pod is gone, so its binding is released.
        fake.objects.lock().unwrap().remove(&pod_path(ENV_A));
        ensure!(release_workspace_binding(fake.driver().as_ref(), &authority, &["starting"]).await?);
        adopt_restored_workspace_pvc(fake.driver().as_ref(), &authority, &["starting"], &backend, OTHER_PVC).await?;
        ensure!(pointer(&db.pool, ENV_A).await? == (None, false, Some(OTHER_PVC.into())));
        // The resolver now accepts the restored PVC by its adopted UID.
        let anchor = crate::worker::env_data::workspace_pvc_anchor(
            &crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?,
        );
        let resolved = SandboxClient::new(fake.client(), NAMESPACE)
            .resolve_anchored_workspace_pvc(&anchor)
            .await?;
        ensure!(matches!(resolved, Some((_, WorkspacePvc::Claim { ref uid, .. })) if uid == OTHER_PVC));

        // A stale authority adopts nothing.
        sqlx::query("UPDATE environments SET environment_operation_generation = $2 WHERE id = $1")
            .bind(ENV_A)
            .bind(GENERATION + 1)
            .execute(&db.pool)
            .await?;
        let error = adopt_restored_workspace_pvc(fake.driver().as_ref(), &authority, &["starting"], &backend, OTHER_PVC)
            .await
            .expect_err("a stale authority adopted a PVC");
        ensure!(is_authority_lost(&error));
        ensure!(pointer(&db.pool, ENV_A).await?.2.as_deref() == Some(OTHER_PVC));
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Design §10's release rule in the backfill: a live binding whose
/// environment is not stably running (destroyed, stopped) is released once
/// its Pod is observed absent, which also frees bindings an earlier binary
/// left live. A present or terminating Pod keeps its binding, a running
/// environment is left to its liveness rebind, and nothing is ever deleted.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_release_sweep_frees_only_bindings_whose_pod_is_absent() -> Result<()> {
    const ENV_C: &str = "0f1e2d3c-4b5a-4968-8776-655443322110";
    const POD_3: &str = "2b3c4d5e-6f70-4182-93a4-b5c6d7e8f901";
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        sqlx::query(
            "INSERT INTO environments \
             (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
              environment_operation_generation) \
             VALUES ($1,$2,$3,$4,'sandbox','running','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,$5)",
        )
        .bind(ENV_C)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .bind(GENERATION)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend \
             (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid) VALUES ($1,$2,$3,$4)",
        )
        .bind(ENV_C)
        .bind(NAMESPACE)
        .bind(format!("sandbox-{ENV_C}"))
        .bind(claim_uid(ENV_C))
        .execute(&db.pool)
        .await?;
        for (environment, pod) in [(ENV_A, POD_1), (ENV_B, POD_2), (ENV_C, POD_3)] {
            fenced_write(&db.pool, &record(environment, pod)).await?;
        }
        // A destroyed environment whose cleanup removed its backend row, as
        // on Dev before B2, and a stopped one whose Pod is still present.
        sqlx::query(
            "UPDATE environments SET state='destroyed', desired_state='destroyed' WHERE id=$1",
        )
        .bind(ENV_A)
        .execute(&db.pool)
        .await?;
        sqlx::query("DELETE FROM sandbox_environment_backend WHERE environment_id = $1")
            .bind(ENV_A)
            .execute(&db.pool)
            .await?;
        sqlx::query("UPDATE environments SET state='stopped', desired_state='stopped' WHERE id=$1")
            .bind(ENV_B)
            .execute(&db.pool)
            .await?;

        // The running environment is not a sweep candidate even with no Pod.
        let mut cursor = None;
        let candidates = rotate(&db.pool, UNRELEASED_INACTIVE, &mut cursor, 64).await?;
        let mut expected = vec![POD_1.to_owned(), POD_2.to_owned()];
        expected.sort();
        ensure!(candidates == expected, "{candidates:?}");

        let kube = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        kube.update(&pod_path(ENV_B), |pod| {
            pod["metadata"]["deletionTimestamp"] = json!("2026-10-02T00:00:00Z");
        });
        let client = kube.driver();
        let client = client.as_ref();
        ensure!(
            release_binding_if_pod_absent(&db.pool, client, POD_1).await? == RecordResult::Recorded
        );
        ensure!(
            release_binding_if_pod_absent(&db.pool, client, POD_2).await?
                == RecordResult::Unchanged
        );
        ensure!(
            release_binding_if_pod_absent(&db.pool, client, POD_1).await?
                == RecordResult::Unchanged
        );
        ensure!(live_environment_binding(&db.pool, ENV_A).await?.is_none());
        ensure!(pointer(&db.pool, ENV_B).await?.0.as_deref() == Some(POD_2));

        // The stopped environment's Pod is replaced under the same name.
        let replaced = FakeKube::runtime(ENV_B, POD_3, WorkspaceCredentialScope::Pod);
        ensure!(
            release_binding_if_pod_absent(&db.pool, replaced.driver().as_ref(), POD_2).await?
                == RecordResult::Recorded
        );
        ensure!(pointer(&db.pool, ENV_B).await? == (None, false, Some(PVC.into())));

        let rows = bindings(&db.pool).await?;
        ensure!(rows.len() == 3, "a binding row was deleted: {rows:?}");
        ensure!(rows.contains(&(POD_1.into(), ENV_A.into(), true)));
        ensure!(rows.contains(&(POD_2.into(), ENV_B.into(), true)));
        ensure!(rows.contains(&(POD_3.into(), ENV_C.into(), false)));
        ensure!(kube.deletes().is_empty() && replaced.deletes().is_empty());
        let mut cursor = None;
        ensure!(
            rotate(&db.pool, UNRELEASED_INACTIVE, &mut cursor, 64)
                .await?
                .is_empty()
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Review M1: the backfill never records a Pod-scope binding, which the 8087
/// listener and the gateway RPC would serve without the enforced path's
/// locked re-check. It leaves an identity-free Pod `NotReady`, unbound and
/// undeleted, and still records a legacy Pod's environment scope.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_backfill_never_records_a_pod_scope_binding() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let identity_free = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        ensure!(
            record_backfill(
                &db.pool,
                crate::runtime::kubernetes::KubernetesDriver::shared(
                    identity_free.client(),
                    Default::default()
                )
                .as_ref(),
                ENV_A
            )
            .await?
                == RecordResult::NotReady
        );
        ensure!(bindings(&db.pool).await?.is_empty());
        ensure!(pointer(&db.pool, ENV_A).await?.0.is_none());
        ensure!(identity_free.deletes().is_empty());

        let legacy = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Environment);
        ensure!(
            record_backfill(
                &db.pool,
                crate::runtime::kubernetes::KubernetesDriver::shared(
                    legacy.client(),
                    Default::default()
                )
                .as_ref(),
                ENV_B
            )
            .await?
                == RecordResult::Recorded
        );
        let scope: String = sqlx::query_scalar(
            "SELECT credential_scope FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(POD_2)
        .fetch_one(&db.pool)
        .await?;
        ensure!(scope == "environment");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #3628 PR 5a: each backfill check, failing on its own, records nothing: a
/// chain that has not converged waits, a failed check is denied, and a
/// Pod-scope Pod is left to the enforced path before any check can deny it.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_each_failed_backfill_check_records_nothing() -> Result<()> {
    let pod = pod_path(ENV_B);
    let digest = |o: &mut serde_json::Value| {
        o["status"]["containerStatuses"][0]["imageID"] = json!(
            "registry.example.test/codewire/workspace@sha256:9999999999999999999999999999999999999999999999999999999999999999"
        )
    };
    type Case = (
        &'static str,
        WorkspaceCredentialScope,
        fn(&mut serde_json::Value),
        RecordResult,
    );
    let cases: Vec<Case> = vec![
        (
            "Pod not Ready",
            WorkspaceCredentialScope::Environment,
            |o| o["status"]["conditions"][0]["status"] = json!("False"),
            RecordResult::NotReady,
        ),
        (
            "Pod with another service account",
            WorkspaceCredentialScope::Environment,
            |o| o["spec"]["serviceAccountName"] = json!("default"),
            RecordResult::Denied,
        ),
        (
            "image digest",
            WorkspaceCredentialScope::Environment,
            digest,
            RecordResult::Denied,
        ),
        (
            "Pod mounting another claim",
            WorkspaceCredentialScope::Environment,
            |o| {
                o["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"] =
                    json!("workspace-other")
            },
            RecordResult::Denied,
        ),
        (
            "Pod-scope Pod with another image digest",
            WorkspaceCredentialScope::Pod,
            digest,
            RecordResult::NotReady,
        ),
    ];
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        for (label, scope, change, expected) in &cases {
            let fake = FakeKube::runtime(ENV_B, POD_2, *scope);
            fake.update(&pod, *change);
            let outcome = record_backfill(&db.pool, fake.driver().as_ref(), ENV_B).await?;
            ensure!(outcome == *expected, "{label}: {outcome:?}");
            ensure!(
                bindings(&db.pool).await?.is_empty(),
                "{label}: a binding was recorded"
            );
            ensure!(fake.deletes().is_empty(), "{label}: deleted");
        }
        // With every check passing it records.
        let fake = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Environment);
        ensure!(
            record_backfill(&db.pool, fake.driver().as_ref(), ENV_B).await?
                == RecordResult::Recorded
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A Claim → Sandbox → Pod chain that is bind-ready but not Ready: DinD's
/// Docker daemon is still starting, so the DinD container has started but is
/// not ready, the Pod is not Ready, and neither the Sandbox nor the Claim is
/// Ready, while the Sandbox status reports its current generation.
fn dind_starting(environment: &str, pod_uid: &str, scope: WorkspaceCredentialScope) -> FakeKube {
    let fake = FakeKube::runtime(environment, pod_uid, scope);
    let name = format!("sandbox-{environment}");
    fake.update(
        &format!("{CLAIMS_API}/{NAMESPACE}/sandboxclaims/{name}"),
        |claim| {
            claim["status"]["conditions"][0]["status"] = json!("False");
        },
    );
    fake.update(
        &format!("{SANDBOXES_API}/{NAMESPACE}/sandboxes/{name}"),
        |sandbox| {
            sandbox["status"]["conditions"][0]["status"] = json!("False");
        },
    );
    fake.update(&pod_path(environment), |pod| {
        pod["status"]["conditions"][0]["status"] = json!("False");
        pod["status"]["containerStatuses"][1]["ready"] = json!(false);
        pod["status"]["containerStatuses"][1]["state"] = json!({"running": {}});
    });
    fake
}

/// Design §10 (amended): an identity-free Pod is bound while DinD is still
/// starting, before any Claim, Sandbox or Pod readiness, through the same
/// enforced recorder. A legacy Pod is left to the post-ready path.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_bind_happens_while_dind_is_still_starting() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        let starting = dind_starting(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        let bound = tokio::time::timeout(
            Duration::from_secs(5),
            bind_before_ready(starting.driver().as_ref(), None, &authority, &["creating"]),
        )
        .await??;
        ensure!(bound.is_some(), "the early bind did not record");
        ensure!(pointer(&db.pool, ENV_A).await?.0.as_deref() == Some(POD_1));
        let live = live_environment_binding(&db.pool, ENV_A).await?;
        ensure!(live.is_some_and(|live| live.credential_scope == WorkspaceCredentialScope::Pod));
        // Already bound: the post-ready bind and a second early bind change nothing.
        ensure!(
            enforced(
                &db.pool,
                &FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod),
                ENV_A,
                POD_1,
                &["creating"]
            )
            .await?
                == WriteOutcome::Unchanged
        );
        ensure!(
            tokio::time::timeout(
                Duration::from_secs(5),
                bind_before_ready(starting.driver().as_ref(), None, &authority, &["creating"]),
            )
            .await??
            .is_none()
        );
        ensure!(starting.deletes().is_empty());

        set_state(&db.pool, ENV_B, "starting").await?;
        let legacy = dind_starting(ENV_B, POD_2, WorkspaceCredentialScope::Environment);
        let authority = ActivityAuthority::capture(&db.pool, ENV_B, GENERATION).await?;
        ensure!(
            tokio::time::timeout(
                Duration::from_secs(5),
                bind_before_ready(legacy.driver().as_ref(), None, &authority, &["starting"]),
            )
            .await??
            .is_none()
        );
        ensure!(pointer(&db.pool, ENV_B).await?.0.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Design §10 (amended): each bind-ready condition, missing on its own,
/// refuses the bind and records nothing. The chain and readiness conditions
/// refuse without deleting; a definitive check failure on the unbound
/// identity-free Pod deletes it, as before.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_each_missing_bind_condition_refuses_the_bind() -> Result<()> {
    type Mutation = Box<dyn Fn(&FakeKube)>;
    let name = format!("sandbox-{ENV_A}");
    let claim = format!("{CLAIMS_API}/{NAMESPACE}/sandboxclaims/{name}");
    let sandbox = format!("{SANDBOXES_API}/{NAMESPACE}/sandboxes/{name}");
    let pod = pod_path(ENV_A);
    let pvc = pvc_path(ENV_A);
    let edit = |path: &String, change: fn(&mut serde_json::Value)| -> Mutation {
        let path = path.clone();
        Box::new(move |fake: &FakeKube| fake.update(&path, change))
    };
    let cases: Vec<(&str, Mutation, BindRefused, bool)> = vec![
        (
            "Claim labels",
            edit(&claim, |o| {
                o["metadata"]["labels"]["codewire.sh/environment-operation-generation"] = json!("2")
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "Claim Pod labels",
            edit(&claim, |o| {
                o["spec"]["additionalPodMetadata"]["labels"]["codewire.sh/environment-operation-generation"] =
                    json!("2")
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "Sandbox template labels",
            edit(&sandbox, |o| {
                o["spec"]["podTemplate"]["metadata"]["labels"]["codewire.sh/environment-operation-generation"] =
                    json!("2")
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "Pod labels",
            edit(&pod, |o| {
                o["metadata"]["labels"]["codewire.sh/environment-operation-generation"] = json!("2")
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "stale Sandbox status",
            edit(&sandbox, |o| {
                o["status"]["conditions"][0]["observedGeneration"] = json!(1)
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "no Sandbox condition",
            edit(&sandbox, |o| o["status"]["conditions"] = json!([])),
            BindRefused::NotConverged,
            false,
        ),
        (
            "Pod not Running",
            edit(&pod, |o| o["status"]["phase"] = json!("Pending")),
            BindRefused::NotConverged,
            false,
        ),
        (
            "container not started",
            edit(&pod, |o| {
                o["status"]["containerStatuses"][1]["started"] = json!(false)
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "container without imageID",
            edit(&pod, |o| {
                o["status"]["containerStatuses"][1]["imageID"] = json!("")
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "container without status",
            edit(&pod, |o| {
                o["status"]["containerStatuses"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "init container not finished",
            edit(&pod, |o| {
                o["spec"]["initContainers"] = json!([{"name": "daemon-init", "image": DIND_IMAGE}]);
                o["status"]["initContainerStatuses"] = json!([{"name": "daemon-init", "image": DIND_IMAGE,
                "imageID": "docker.io/library/docker@sha256:aaaa", "ready": false, "started": false,
                "restartCount": 0, "state": {"waiting": {"reason": "PodInitializing"}}}]);
            }),
            BindRefused::NotConverged,
            false,
        ),
        (
            "Claim deleting",
            edit(&claim, |o| {
                o["metadata"]["deletionTimestamp"] = json!("2026-10-02T00:00:00Z")
            }),
            BindRefused::ChainUnverified,
            false,
        ),
        (
            "Sandbox deleting",
            edit(&sandbox, |o| {
                o["metadata"]["deletionTimestamp"] = json!("2026-10-02T00:00:00Z")
            }),
            BindRefused::ChainUnverified,
            false,
        ),
        (
            "Pod deleting",
            edit(&pod, |o| {
                o["metadata"]["deletionTimestamp"] = json!("2026-10-02T00:00:00Z")
            }),
            BindRefused::ChainUnverified,
            false,
        ),
        (
            "Claim not bound to the Sandbox",
            edit(&claim, |o| {
                o["status"]["sandbox"]["name"] = json!("sandbox-other")
            }),
            BindRefused::ChainUnverified,
            false,
        ),
        (
            "Sandbox controlled by another Claim",
            edit(&sandbox, |o| {
                o["metadata"]["ownerReferences"][0]["uid"] =
                    json!("3f2b1c0d-1111-4a2b-8c3d-4e5f6a7b8c9d")
            }),
            BindRefused::ChainUnverified,
            false,
        ),
        (
            "Pod controlled by another Sandbox",
            edit(&pod, |o| {
                o["metadata"]["ownerReferences"][0]["uid"] =
                    json!("3f2b1c0d-1111-4a2b-8c3d-4e5f6a7b8c9d")
            }),
            BindRefused::ChainUnverified,
            false,
        ),
        (
            "Pod with a second controller",
            edit(&pod, |o| {
                o["metadata"]["ownerReferences"].as_array_mut().unwrap().push(json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "other", "uid": "3f2b1c0d-1111-4a2b-8c3d-4e5f6a7b8c9d", "controller": true}));
            }),
            BindRefused::ChainUnverified,
            false,
        ),
        (
            "Pod with another service account",
            edit(&pod, |o| o["spec"]["serviceAccountName"] = json!("default")),
            BindRefused::PodChanged,
            false,
        ),
        (
            "image digest",
            edit(&pod, |o| {
                o["status"]["containerStatuses"][0]["imageID"] = json!(
                    "registry.example.test/codewire/workspace@sha256:9999999999999999999999999999999999999999999999999999999999999999"
                )
            }),
            BindRefused::Denied("images"),
            true,
        ),
        (
            "PVC not Bound",
            edit(&pvc, |o| o["status"]["phase"] = json!("Pending")),
            BindRefused::Denied("workspace volume"),
            true,
        ),
        (
            "ambiguous credential scope",
            edit(
                &pod,
                |o| {
                    o["spec"]["containers"][0]["env"] =
                        json!([{"name": "CODEWIRE_DAEMON_AUTH_TOKEN", "value": "synthetic"}])
                },
            ),
            BindRefused::Denied("credential scope"),
            true,
        ),
    ];
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        for (label, mutate, expected, deletes) in &cases {
            let fake = dind_starting(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
            mutate(&fake);
            let error = enforced(&db.pool, &fake, ENV_A, POD_1, &["creating"])
                .await
                .err()
                .ok_or_else(|| anyhow::anyhow!("{label}: the bind was recorded"))?;
            ensure!(
                bind_refused(&error) == Some(*expected),
                "{label}: {error:#}"
            );
            ensure!(
                bindings(&db.pool).await?.is_empty(),
                "{label}: a binding was recorded"
            );
            ensure!(
                fake.deletes().is_empty() != *deletes,
                "{label}: deletes {:?}",
                fake.deletes()
            );
        }

        // The chain the caller observed must be the one read now, link for
        // link: the same Pod under another Sandbox is refused.
        let fake = dind_starting(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        let env = load_environment(&db.pool, ENV_A).await?;
        let backend = crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?;
        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        let error = record_workspace_binding(
            fake.driver().as_ref(),
            None,
            &env,
            &backend,
            &authority,
            &["creating"],
            &crate::runtime::VerifiedChain::for_test(OTHER_PVC, &format!("sandbox-{ENV_A}"), POD_1),
            None,
        )
        .await
        .expect_err("a chain under another Sandbox was bound");
        ensure!(
            bind_refused(&error) == Some(BindRefused::PodChanged),
            "{error:#}"
        );
        ensure!(bindings(&db.pool).await?.is_empty() && fake.deletes().is_empty());

        // The environment must be authoritative: a non-bindable state.
        set_state(&db.pool, ENV_A, "stopped").await?;
        let fake = dind_starting(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        let error = enforced(&db.pool, &fake, ENV_A, POD_1, &["running"])
            .await
            .expect_err("a stopped environment was bound");
        ensure!(is_authority_lost(&error), "{error:#}");
        set_state(&db.pool, ENV_A, "creating").await?;

        // A changed backend row.
        let env = load_environment(&db.pool, ENV_A).await?;
        let mut backend = crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?;
        backend.claim_uid = OTHER_PVC.into();
        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        let error = record_workspace_binding(
            fake.driver().as_ref(),
            None,
            &env,
            &backend,
            &authority,
            &["creating"],
            &observed(ENV_A, POD_1),
            None,
        )
        .await
        .expect_err("a changed backend row was bound");
        ensure!(
            error.to_string().contains("backend association changed"),
            "{error:#}"
        );

        // Pod-scope values captured before the lock must still match the
        // environment row the fenced transaction locked.
        let mut stale = load_environment(&db.pool, ENV_A).await?;
        stale.managed_credential_clients =
            Ok(codewire_access::ManagedCredentialClients::from_profile_slots(["codex"])?);
        let backend = crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?;
        let error = record_workspace_binding(
            fake.driver().as_ref(),
            None,
            &stale,
            &backend,
            &authority,
            &["creating"],
            &observed(ENV_A, POD_1),
            None,
        )
        .await
        .expect_err("a stale Pod-scope capture was bound");
        ensure!(is_authority_lost(&error), "{error:#}");
        ensure!(bindings(&db.pool).await?.is_empty());

        // With every condition present it binds.
        ensure!(
            enforced(&db.pool, &fake, ENV_A, POD_1, &["creating"]).await? == WriteOutcome::Recorded
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A Dev-shaped commodity configuration whose pool shape is environment A's
/// once [`pool_shape`] sizes it.
fn pool_cfg() -> SandboxWorkerCfg {
    SandboxWorkerCfg {
        sandbox_namespace: NAMESPACE.into(),
        credential_runtime: Some(
            crate::sandbox::template::CredentialRuntimeTemplateConfig::synthetic(NAMESPACE),
        ),
        daemon_image: "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        dind_image: "docker.io/library/docker:29.7.1-dind@sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_GVISOR.into(),
        docker_mode: crate::sandbox::template::DOCKER_MODE_PROFILE_DEFAULT.into(),
        workspace_storage_class: "linstor-local".into(),
        network_policy_management: "Managed".into(),
        kata_agent_policy_enabled: true,
        api_base_url: "https://codewire-dev.sh".into(),
        coordinator_url: "http://codewire-coordinator.dev.svc.cluster.local:8090".into(),
        pod_namespace: "dev".into(),
        warm_pool_shapes: "1000m/4096Mi/10Gi=2".into(),
        ..Default::default()
    }
}

async fn pool_shape(pool: &PgPool, environment: &str) -> Result<()> {
    sqlx::query(
        "UPDATE environments SET cpu_millicores = 1000, memory_mb = 4096, disk_gb = 10 \
          WHERE id = $1",
    )
    .bind(environment)
    .execute(pool)
    .await?;
    Ok(())
}

/// The converged chain of [`FakeKube::runtime`], made pool-born: the Claim
/// selects the shared pool and the Sandbox is that pool's rendering (as the
/// controller copies it, with the identity labels adoption adds); the Pod
/// runs the rendered images, its workspace container booted from the pool
/// revision.
fn pool_born(
    environment: &str,
    pod_uid: &str,
    objects: &crate::sandbox::warm_pool::WarmPoolObjects,
    warm: bool,
) -> FakeKube {
    let rendering = &objects.template;
    let fake = FakeKube::runtime(environment, pod_uid, WorkspaceCredentialScope::Pod);
    let name = format!("sandbox-{environment}");
    fake.update(
        &format!("{CLAIMS_API}/{NAMESPACE}/sandboxclaims/{name}"),
        |claim| claim["spec"]["warmPoolRef"] = json!({ "name": objects.name }),
    );
    let images_of = |field: &str| -> Vec<(String, String)> {
        rendering["spec"]["podTemplate"]["spec"][field]
            .as_array()
            .map(|containers| {
                containers
                    .iter()
                    .map(|container| {
                        (
                            container["name"].as_str().unwrap().to_owned(),
                            container["image"].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let images = images_of("containers");
    // The Pod runs the rendering's init containers too (the Docker data init
    // since #3611), and the bind checks their images like the containers'.
    let init_images = images_of("initContainers");
    fake.update(
        &format!("{SANDBOXES_API}/{NAMESPACE}/sandboxes/{name}"),
        |sandbox| {
            let labels = sandbox["spec"]["podTemplate"]["metadata"]["labels"].clone();
            // As the controller stores it: canonical quantities, no empty values.
            sandbox["spec"] = crate::sandbox::warm_pool::controller_copy(rendering)["spec"].clone();
            for (key, value) in labels.as_object().unwrap() {
                sandbox["spec"]["podTemplate"]["metadata"]["labels"][key] = value.clone();
            }
            if warm {
                sandbox["metadata"]["labels"] = json!({ "agents.x-k8s.io/launch-type": "warm" });
            }
        },
    );
    fake.update(&pod_path(environment), |pod| {
        // A member's Pod is its Sandbox's template as the controller stored
        // it, plus the workspace claim it mounts: the rendering's containers,
        // security contexts, volumes and revision marker, exactly.
        let mut spec = crate::sandbox::warm_pool::controller_copy(rendering)["spec"]["podTemplate"]
            ["spec"]
            .clone();
        spec["volumes"].as_array_mut().unwrap().push(json!({
            "name": "workspace",
            "persistentVolumeClaim": { "claimName": format!("workspace-{name}") },
        }));
        pod["spec"] = spec;
        pod["status"]["containerStatuses"] = json!(
            images
                .iter()
                .map(|(name, image)| json!({
                    "name": name, "image": image, "imageID": image, "ready": true,
                    "started": true, "restartCount": 0,
                }))
                .collect::<Vec<_>>()
        );
        if !init_images.is_empty() {
            pod["status"]["initContainerStatuses"] = json!(
                init_images
                    .iter()
                    .map(|(name, image)| json!({
                        "name": name, "image": image, "imageID": image, "ready": true,
                        "restartCount": 0,
                        "state": { "terminated": { "exitCode": 0, "reason": "Completed" } },
                    }))
                    .collect::<Vec<_>>()
            );
        }
    });
    fake
}

async fn enforced_with(
    pool: &PgPool,
    fake: &FakeKube,
    cfg: Option<&SandboxWorkerCfg>,
    environment: &str,
    pod_uid: &str,
    states: &[&str],
) -> Result<(WriteOutcome, StartPath)> {
    let env = load_environment(pool, environment).await?;
    let backend = crate::worker::env_data::load_backend_row(pool, environment).await?;
    let authority = ActivityAuthority::capture(pool, environment, GENERATION).await?;
    record_workspace_binding(
        fake.driver().as_ref(),
        cfg,
        &env,
        &backend,
        &authority,
        states,
        &observed(environment, pod_uid),
        None,
    )
    .await
}

/// Program #2238 C3: a pool-born Sandbox's first bind requires its Claim to
/// name the environment's own pool, its spec to be exactly that pool's
/// rendering, and its Pod to have booted from that pool revision (review
/// M1: an annotation-only change cannot pass). Without the configuration to
/// render it the bind is refused and nothing is deleted; an altered member
/// is a definitive failure whose unbound Pod is deleted by UID.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pool_born_first_bind_refuses_anything_but_its_rendering() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        pool_shape(&db.pool, ENV_A).await?;
        let cfg = pool_cfg();
        let env = load_environment(&db.pool, ENV_A).await?;
        let rendering = pool_rendering(&cfg, &env)?;

        let unverifiable = pool_born(ENV_A, POD_1, &rendering, true);
        let error = enforced_with(&db.pool, &unverifiable, None, ENV_A, POD_1, &["creating"])
            .await
            .expect_err("a pool-born bind without a rendering was recorded");
        ensure!(bind_refused(&error) == Some(BindRefused::Denied("pool rendering unverified")));
        ensure!(!definitive_refusal(&error));
        ensure!(unverifiable.deletes().is_empty());

        for (label, change) in [
            ("host network", json!(true)),
            ("environment token", json!("synthetic")),
            ("stale Pod revision", json!("0".repeat(64))),
            ("other pool", json!("cw-pool-1000m-4096mi-10gi-0a1b2c3d")),
            // Only the member's own Pod: the isolation check refuses it,
            // whatever the pool verdict (#3628 PR 5c condition 3).
            ("automounted token on the Pod", json!(true)),
        ] {
            let altered = pool_born(ENV_A, POD_1, &rendering, true);
            match label {
                "stale Pod revision" => altered.update(&pod_path(ENV_A), |pod| {
                    let workspace = pod["spec"]["containers"]
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|container| container["name"] == "workspace")
                        .unwrap();
                    let marker = workspace["env"]
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|entry| entry["name"] == crate::sandbox::warm_pool::POOL_REVISION_ENV)
                        .unwrap();
                    marker["value"] = change.clone();
                }),
                "automounted token on the Pod" => altered.update(&pod_path(ENV_A), |pod| {
                    pod["spec"]["automountServiceAccountToken"] = change.clone();
                }),
                "other pool" => altered.update(
                    &format!("{CLAIMS_API}/{NAMESPACE}/sandboxclaims/sandbox-{ENV_A}"),
                    |claim| claim["spec"]["warmPoolRef"]["name"] = change.clone(),
                ),
                _ => altered.update(
                    &format!("{SANDBOXES_API}/{NAMESPACE}/sandboxes/sandbox-{ENV_A}"),
                    |sandbox| match label {
                        "host network" => {
                            sandbox["spec"]["podTemplate"]["spec"]["hostNetwork"] = change.clone()
                        }
                        _ => sandbox["spec"]["podTemplate"]["spec"]["containers"][0]["env"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!({ "name": "CODEWIRE_DAEMON_AUTH_TOKEN", "value": change })),
                    },
                ),
            }
            let error = enforced_with(&db.pool, &altered, Some(&cfg), ENV_A, POD_1, &["creating"])
                .await
                .expect_err("an altered pool-born member was bound");
            ensure!(
                bind_refused(&error) == Some(BindRefused::Denied("pool rendering")),
                "{label}: {error:#}"
            );
            ensure!(definitive_refusal(&error), "{label}");
            let deletes = altered.deletes();
            ensure!(
                deletes.len() == 1 && deletes[0].0 == pod_path(ENV_A),
                "{label}: {deletes:?}"
            );
            ensure!(deletes[0].1["preconditions"]["uid"] == POD_1, "{label}");
        }
        // Another environment shape's rendering is not this environment's.
        sqlx::query("UPDATE environments SET cpu_millicores = 2000 WHERE id = $1")
            .bind(ENV_A)
            .execute(&db.pool)
            .await?;
        let resized = pool_born(ENV_A, POD_1, &rendering, true);
        let error = enforced_with(&db.pool, &resized, Some(&cfg), ENV_A, POD_1, &["creating"])
            .await
            .expect_err("another shape's member was bound");
        ensure!(bind_refused(&error) == Some(BindRefused::Denied("pool rendering")));
        ensure!(bindings(&db.pool).await?.is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Program #2238 C3: the exact rendering binds, and an adopted member binds
/// as a warm start. Once the environment bound the Sandbox, a later Pod of it
/// (here after a resize changed the Sandbox) is no longer held to the pool
/// rendering.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_pool_born_sandbox_binds_as_its_rendering_and_then_as_its_own() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        pool_shape(&db.pool, ENV_A).await?;
        let cfg = pool_cfg();
        let env = load_environment(&db.pool, ENV_A).await?;
        let rendering = pool_rendering(&cfg, &env)?;

        let adopted = pool_born(ENV_A, POD_1, &rendering, true);
        let (outcome, path) =
            enforced_with(&db.pool, &adopted, Some(&cfg), ENV_A, POD_1, &["creating"]).await?;
        ensure!(outcome == WriteOutcome::Recorded && path == StartPath::Warm);
        ensure!(adopted.deletes().is_empty());
        ensure!(sandbox_ever_bound(&db.pool, ENV_A, &sandbox_uid(ENV_A)).await?);

        // A cold Sandbox the controller created from the shared template
        // (no ready member) binds as a cold start.
        set_state(&db.pool, ENV_B, "creating").await?;
        pool_shape(&db.pool, ENV_B).await?;
        let env_b = load_environment(&db.pool, ENV_B).await?;
        let cold = pool_born(ENV_B, POD_2, &pool_rendering(&cfg, &env_b)?, false);
        let (outcome, path) =
            enforced_with(&db.pool, &cold, Some(&cfg), ENV_B, POD_2, &["creating"]).await?;
        ensure!(outcome == WriteOutcome::Recorded && path == StartPath::Cold);

        // Running, resized in place, and its Pod replaced: the replacement
        // binds although the Sandbox no longer equals the pool rendering.
        set_state(&db.pool, ENV_A, "running").await?;
        let replacement_uid = "0b8e3f2a-5c4d-4e6f-9a1b-2c3d4e5f6a7b";
        let replaced = pool_born(ENV_A, replacement_uid, &rendering, true);
        replaced.update(
            &format!("{SANDBOXES_API}/{NAMESPACE}/sandboxes/sandbox-{ENV_A}"),
            |sandbox| {
                sandbox["spec"]["podTemplate"]["spec"]["containers"][0]["resources"]["limits"]
                    ["cpu"] = json!("1500m");
            },
        );
        let (outcome, path) = enforced_with(
            &db.pool,
            &replaced,
            None,
            ENV_A,
            replacement_uid,
            &["running"],
        )
        .await?;
        // Review L2: the adopted Sandbox keeps its launch-type label, but
        // only its first bind is a warm start.
        ensure!(outcome == WriteOutcome::Recorded && path == StartPath::Cold);
        ensure!(pointer(&db.pool, ENV_A).await?.0.as_deref() == Some(replacement_uid));
        Ok(())
    }
    .await;
    db.finish(result).await
}

async fn workspace_bind_logs(pool: &PgPool, environment: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM environment_logs \
          WHERE environment_id = $1 AND phase = 'workspace_bind'",
    )
    .bind(environment)
    .fetch_one(pool)
    .await?)
}

/// #3629: an early bind reads the Claim → Sandbox → Pod chain once and hands
/// that read to the recorder's §5.1 check. The check still re-reads the Pod
/// (§5.2) and resolves the PVC through the Claim and the Sandbox (§5.4).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_an_early_bind_reads_the_chain_once() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        pool_shape(&db.pool, ENV_A).await?;
        let cfg = pool_cfg();
        let env = load_environment(&db.pool, ENV_A).await?;
        let rendering = pool_rendering(&cfg, &env)?;
        let adopted = pool_born(ENV_A, POD_1, &rendering, true);
        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        let driver = adopted.driver_with(&cfg);
        let early = tokio::time::timeout(
            Duration::from_secs(5),
            bind_before_ready(driver.as_ref(), Some(&cfg), &authority, &["creating"]),
        )
        .await??
        .ok_or_else(|| anyhow::anyhow!("the early bind did not record"))?;
        ensure!(early.recorded.path == StartPath::Warm);
        let name = format!("sandbox-{ENV_A}");
        let requests = adopted.requests();
        let gets = |suffix: String| {
            requests
                .iter()
                .filter(|(method, path)| method == "GET" && path.ends_with(&suffix))
                .count()
        };
        let counts = (
            gets(format!("/sandboxclaims/{name}")),
            gets(format!("/sandboxes/{name}")),
            gets(format!("/pods/{name}")),
        );
        // The chain read, then the PVC resolve; the chain read, then §5.2.
        ensure!(counts == (2, 2, 2), "{counts:?} {requests:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// #3628 PR 5a: each call site makes exactly the reads it made before the
/// driver: the bind 7 (chain 3, Pod 1, PVC 3), the backfill 7, an early bind
/// that records 3 then 4, and the daemon credential 3. No call site reads a
/// method's object twice.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_each_call_site_makes_the_reads_it_made_before() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        let bind = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        ensure!(
            enforced(&db.pool, &bind, ENV_A, POD_1, &["creating"]).await? == WriteOutcome::Recorded
        );
        ensure!(bind.gets() == 7, "the bind: {:?}", bind.requests());

        let backfill = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Environment);
        ensure!(
            record_backfill(&db.pool, backfill.driver().as_ref(), ENV_B).await?
                == RecordResult::Recorded
        );
        ensure!(
            backfill.gets() == 7,
            "the backfill: {:?}",
            backfill.requests()
        );

        let db_b = TestDatabase::create().await?;
        let early = async {
            seed(&db_b).await?;
            set_state(&db_b.pool, ENV_A, "creating").await?;
            let early = dind_starting(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
            let authority = ActivityAuthority::capture(&db_b.pool, ENV_A, GENERATION).await?;
            tokio::time::timeout(
                Duration::from_secs(5),
                bind_before_ready(early.driver().as_ref(), None, &authority, &["creating"]),
            )
            .await??
            .ok_or_else(|| anyhow::anyhow!("the early bind did not record"))?;
            ensure!(
                early.gets() == 3 + 4,
                "the early bind: {:?}",
                early.requests()
            );

            // With no live binding, a legacy current Pod's credential.
            set_state(&db_b.pool, ENV_B, "running").await?;
            let legacy = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Environment);
            environment_daemon_credential(
                &db_b.pool,
                Some(legacy.driver().as_ref()),
                "synthetic-session-secret",
                ENV_B,
            )
            .await?;
            ensure!(
                legacy.gets() == 3,
                "the credential: {:?}",
                legacy.requests()
            );
            Ok(())
        }
        .await;
        db_b.finish(early).await
    }
    .await;
    db.finish(result).await
}

/// #3627: a fresh warm bind, then the create loop's first ready action. The
/// early bind hands back exactly what it checked, the ready action observes
/// that same runtime, and the bootstrap the full reconcile would check is
/// current, so the action only confirms convergence and publishes the Pod's
/// address: reads and one fenced update, with no second bind, no access
/// stack write and no access probe. A replaced Pod takes the full reconcile,
/// and the confirmation itself refuses it.
fn standard_pool_cfg() -> SandboxWorkerCfg {
    let mut cfg = pool_cfg();
    cfg.runtime_profile = crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into();
    let canonical = crate::sandbox::canonical_workspace_runtime_image();
    let (_, digest) = canonical.rsplit_once('@').unwrap();
    cfg.standard_runtime = Some(
        crate::sandbox::template::StandardRuntime::parse(
            "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                 3333333333333333333333333333333333333333333333333333333333333333 \
                 44444444444444444444444444444444 \
                 registry.example.invalid/codewire/workspace@{digest}"
            ),
        )
        .unwrap()
        .unwrap()
        .with_arbitrary_images(true),
    );
    crate::egress::gateway_check::assume_verified();
    cfg.hosted_egress =
        crate::egress::own_mode::HostedEgress::on(crate::sandbox::template::HostedEgressTemplate {
            stream_addr: "10.44.0.89:8089".into(),
            binding_addr: "10.44.0.87:8087".into(),
            fence_revision: "2".into(),
            gateway: crate::sandbox::template::GatewayPeer {
                namespace: "gateway-proxies".into(),
                gateway_name: "public".into(),
                gateway_namespace: "gateway".into(),
                port: 10443,
            },
            derp_tls_port: 8443,
            gateway_addr: "10.44.0.43:443".into(),
            derp_addr: "derp.example.test=10.44.0.84:8443".into(),
            cluster_dns_ip: "10.44.0.10".into(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
        });
    cfg
}

#[tokio::test]
async fn standard_pool_born_fixture_passes_born_of_its_pool() {
    let cfg = standard_pool_cfg();
    let mut env = pool_env();
    env.runtime_profile = crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into();
    let rendering = pool_rendering(&cfg, &env).unwrap();
    let adopted = pool_born(ENV_A, POD_1, &rendering, true);
    let driver = adopted.driver_with(&cfg);
    let placement = Placement::new(NAMESPACE);
    let observation = driver.observe(&bind_claim(ENV_A)).await.unwrap();
    pool_born::born_of_its_pool(
        driver.as_ref(),
        Some(&cfg),
        &env,
        &placement,
        &observation,
        &observation.member,
    )
    .await
    .unwrap();
    crate::worker::create::environment_template_opts(
        &cfg,
        "registry.example.test/codewire/workspace:synthetic",
        "workspace",
        &env,
        GENERATION,
    )
    .unwrap();
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_fresh_warm_bind_is_confirmed_without_binding_or_applying_access_again() -> Result<()>
{
    use crate::worker::create::{
        FreshWarmBind, ReconciledRuntime, RuntimeIdentityStep, confirm_fresh_warm_bind_with,
        environment_template_opts, runtime_identity_step,
    };
    let db = TestDatabase::create().await?;
    let result = async {
        seed_with_profiles(&db, [(ENV_A, "standard"), (ENV_B, "standard")]).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        pool_shape(&db.pool, ENV_A).await?;
        let cfg = standard_pool_cfg();
        let env = load_environment(&db.pool, ENV_A).await?;
        let rendering = pool_rendering(&cfg, &env)?;
        let adopted = pool_born(ENV_A, POD_1, &rendering, true);
        adopted.update(&pod_path(ENV_A), |pod| {
            pod["status"]["podIP"] = json!("10.0.0.5");
        });
        let kube = adopted.client();
        let authority = ActivityAuthority::capture(&db.pool, ENV_A, GENERATION).await?;
        let driver = adopted.driver_with(&cfg);
        let early = tokio::time::timeout(
            Duration::from_secs(5),
            bind_before_ready(driver.as_ref(), Some(&cfg), &authority, &["creating"]),
        )
        .await??
        .ok_or_else(|| anyhow::anyhow!("the early bind did not record"))?;
        ensure!(early.recorded.path == StartPath::Warm);
        ensure!(
            early.chain.observation() == observed(ENV_A, POD_1).observation()
                && early.pod_ip == "10.0.0.5"
        );
        let fresh = FreshWarmBind::from_early_bind(early)
            .ok_or_else(|| anyhow::anyhow!("a warm bind did not qualify"))?;

        // The create loop's next pass.
        let env = load_environment(&db.pool, ENV_A).await?;
        let backend = crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?;
        let client = SandboxClient::new(kube.clone(), NAMESPACE);
        let probe = client.probe_environment(ENV_A).await?;
        let observation = ReconciledRuntime::observe(&env, &backend, &probe);
        // What the skipped reconcile would have found: a current bootstrap.
        environment_template_opts(
            &cfg,
            "registry.example.test/codewire/workspace:synthetic",
            "workspace",
            &env,
            GENERATION,
        )?;
        let opts = crate::worker::create::environment_rendering_intent(
            "registry.example.test/codewire/workspace:synthetic",
            "workspace",
            &env,
            GENERATION,
        )?;
        let live = live_environment_binding(&db.pool, ENV_A).await?;
        ensure!(
            workspace_bootstrap_current(
                driver.as_ref(),
                &Placement::new(NAMESPACE),
                &opts,
                observed(ENV_A, POD_1).member(),
                live.as_ref()
            )
            .await?
        );
        let RuntimeIdentityStep::Confirm(fresh) =
            runtime_identity_step(None, Some(fresh), &observation, &backend)
        else {
            anyhow::bail!("the freshly bound runtime was not confirmed");
        };

        let binds = workspace_bind_logs(&db.pool, ENV_A).await?;
        ensure!(binds == 1, "{binds}");
        let served = adopted.requests().len();
        confirm_fresh_warm_bind_with(
            adopted.driver().as_ref(),
            &env,
            &backend,
            &authority,
            &[env.state.as_str()],
            &probe,
            &fresh,
        )
        .await?;
        let requests = adopted.requests().split_off(served);
        ensure!(!requests.is_empty());
        ensure!(
            requests.iter().all(|(method, path)| method == "GET"
                && !path.contains("/services")
                && !path.contains("/networkpolicies")),
            "{requests:?}"
        );
        ensure!(workspace_bind_logs(&db.pool, ENV_A).await? == binds);
        ensure!(pointer(&db.pool, ENV_A).await?.0.as_deref() == Some(POD_1));
        let stored = crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?;
        ensure!(stored.pod_ip == "10.0.0.5" && stored.pod_name == format!("sandbox-{ENV_A}"));

        // The Pod was replaced after the bind: the ready action reconciles,
        // and a confirmation of the old observation is refused.
        let replaced = pool_born(ENV_A, POD_2, &rendering, true);
        replaced.update(&pod_path(ENV_A), |pod| {
            pod["status"]["podIP"] = json!("10.0.0.5");
        });
        let replaced_client = SandboxClient::new(replaced.client(), NAMESPACE);
        let replaced_probe = replaced_client.probe_environment(ENV_A).await?;
        ensure!(replaced_probe.pod_uid == POD_2);
        let stale = || {
            FreshWarmBind::from_early_bind(EarlyBind {
                recorded: RecordedBind {
                    elapsed: Duration::from_millis(80),
                    path: StartPath::Warm,
                    sandbox_uid: sandbox_uid(ENV_A),
                },
                environment: env.clone(),
                backend: backend.clone(),
                chain: observed(ENV_A, POD_1),
                pod_ip: "10.0.0.5".into(),
            })
            .unwrap()
        };
        ensure!(
            runtime_identity_step(
                None,
                Some(stale()),
                &ReconciledRuntime::observe(&env, &backend, &replaced_probe),
                &backend,
            ) == RuntimeIdentityStep::Reconcile
        );
        ensure!(
            confirm_fresh_warm_bind_with(
                replaced.driver().as_ref(),
                &env,
                &backend,
                &authority,
                &[env.state.as_str()],
                &replaced_probe,
                &stale(),
            )
            .await
            .is_err()
        );
        ensure!(replaced.deletes().is_empty());
        Ok(())
    }
    .await;
    db.finish(result).await
}

fn claim_path(environment: &str) -> String {
    format!("{CLAIMS_API}/{NAMESPACE}/sandboxclaims/sandbox-{environment}")
}

fn runtime_path(environment: &str) -> String {
    format!("{SANDBOXES_API}/{NAMESPACE}/sandboxes/sandbox-{environment}")
}

fn bind_claim(environment: &str) -> crate::runtime::ClaimRef {
    crate::runtime::ClaimRef {
        placement: Placement::new(NAMESPACE),
        environment_id: environment.into(),
        organization_id: ORGANIZATION.into(),
        operation_generation: GENERATION,
        name: format!("sandbox-{environment}"),
        uid: claim_uid(environment),
    }
}

/// #3628 PR 5a: every fact of an observation is the objects' own, field by
/// field, as the checks read them before.
#[tokio::test]
async fn an_observation_carries_each_fact_as_the_objects_hold_it() {
    let fake = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
    fake.update(&pod_path(ENV_A), |pod| {
        pod["metadata"]["labels"][crate::sandbox::template::SANDBOX_UID_LABEL] =
            json!(sandbox_uid(ENV_A));
        pod["status"]["podIP"] = json!("10.0.0.9");
        pod["status"]["podIPs"] = json!([{"ip": "10.0.0.9"}, {"ip": "fd00::9"}]);
        pod["spec"]["nodeName"] = json!("node-a");
        pod["spec"]["containers"][0]["env"] = json!([
            {"name": "LITERAL", "value": "1"},
            {"name": "SOURCED", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
        ]);
    });
    let observation = fake.driver().observe(&bind_claim(ENV_A)).await.unwrap();
    let pod = fake.object(&pod_path(ENV_A));
    let runtime = fake.object(&runtime_path(ENV_A));

    // The chain, as the chain read verified it.
    let chain = &observation.chain;
    assert_eq!(chain.claim_uid(), claim_uid(ENV_A));
    assert_eq!(chain.runtime_uid(), sandbox_uid(ENV_A));
    assert_eq!(chain.member().name, format!("sandbox-{ENV_A}"));
    assert_eq!(chain.member().uid, POD_1);
    assert_eq!(chain.birth_runtime_uid(), Some(sandbox_uid(ENV_A).as_str()));

    // The incarnation.
    let member = &observation.member;
    assert_eq!(member.name.as_deref(), pod["metadata"]["name"].as_str());
    assert_eq!(member.namespace.as_deref(), Some(NAMESPACE));
    assert_eq!(member.uid.as_deref(), Some(POD_1));
    assert!(!member.terminating);
    assert_eq!(
        member.service_account.as_deref(),
        pod["spec"]["serviceAccountName"].as_str()
    );
    assert_eq!(
        member.controllers,
        [crate::runtime::ControllerFact {
            api_version: "agents.x-k8s.io/v1beta1".into(),
            kind: "Sandbox".into(),
            name: format!("sandbox-{ENV_A}"),
            uid: sandbox_uid(ENV_A),
        }]
    );
    assert_eq!(
        serde_json::to_value(&member.labels).unwrap(),
        pod["metadata"]["labels"]
    );
    assert!(member.has_spec);
    let volume = |name: &str| {
        member
            .volumes
            .iter()
            .find(|volume| volume.name == name)
            .unwrap()
            .clone()
    };
    assert_eq!(
        volume("workspace").claim_name,
        Some(format!("workspace-sandbox-{ENV_A}"))
    );
    assert_eq!(
        volume(WORKSPACE_BINDING_VOLUME).token_audiences,
        [WORKSPACE_BINDING_TOKEN_AUDIENCE]
    );
    let containers: Vec<(String, Option<String>)> = member
        .containers
        .iter()
        .map(|container| (container.name.clone(), container.image.clone()))
        .collect();
    assert_eq!(
        containers,
        [
            ("workspace".to_owned(), Some(WORKSPACE_IMAGE.to_owned())),
            ("dind".to_owned(), Some(DIND_IMAGE.to_owned())),
        ]
    );
    assert_eq!(
        member.containers[0].env,
        [
            crate::runtime::EnvFact {
                name: "LITERAL".into(),
                value: Some("1".into()),
                from_source: false,
            },
            crate::runtime::EnvFact {
                name: "SOURCED".into(),
                value: None,
                from_source: true,
            },
        ]
    );
    assert!(member.containers[1].env.is_empty());
    assert!(member.init_containers.is_empty());
    let statuses = pod["status"]["containerStatuses"].as_array().unwrap();
    assert_eq!(
        member.image_ids,
        statuses
            .iter()
            .map(|status| (
                status["name"].as_str().unwrap().to_owned(),
                status["imageID"].as_str().unwrap().to_owned()
            ))
            .collect::<Vec<_>>()
    );
    assert_eq!(member.ip, "10.0.0.9");
    assert_eq!(member.ips, ["10.0.0.9", "10.0.0.9", "fd00::9"]);
    assert_eq!(member.phase.as_deref(), Some("Running"));
    assert_eq!(member.node_name.as_deref(), Some("node-a"));
    assert_eq!(member.spec_json, pod["spec"]);

    // The runtime it belongs to.
    let facts = &observation.runtime;
    assert_eq!(
        facts.api_version.as_deref(),
        Some("agents.x-k8s.io/v1beta1")
    );
    assert_eq!(facts.kind.as_deref(), Some("Sandbox"));
    assert_eq!(facts.name, Some(format!("sandbox-{ENV_A}")));
    assert_eq!(facts.namespace.as_deref(), Some(NAMESPACE));
    assert_eq!(facts.uid, Some(sandbox_uid(ENV_A)));
    assert!(!facts.terminating);
    assert_eq!(
        facts.controllers,
        [crate::runtime::ControllerFact {
            api_version: "extensions.agents.x-k8s.io/v1beta1".into(),
            kind: "SandboxClaim".into(),
            name: format!("sandbox-{ENV_A}"),
            uid: claim_uid(ENV_A),
        }]
    );
    assert_eq!(
        observation.runtime.template_containers.as_ref(),
        Some(&runtime["spec"]["podTemplate"]["spec"]["containers"])
    );
    assert_eq!(observation.runtime.template_init_containers, None);
    assert!(observation.runtime.labels.is_empty());
    assert_eq!(
        observation.runtime.json["metadata"]["uid"],
        runtime["metadata"]["uid"]
    );
    assert_eq!(observation.runtime.json["spec"], runtime["spec"]);
    assert_eq!(observation.pool, "");
}

/// #3628 PR 5a: each observation method makes exactly the reads its call
/// site made before, so the bind makes 7 (chain 3, Pod 1, volume 3).
#[tokio::test]
async fn each_observation_method_makes_the_reads_it_made_before() {
    let fake = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
    let driver = fake.driver();
    let placement = Placement::new(NAMESPACE);
    let mut before = fake.gets();
    let mut reads = |fake: &FakeKube| {
        let now = fake.gets();
        let made = now - before;
        before = now;
        made
    };
    driver.observe(&bind_claim(ENV_A)).await.unwrap();
    assert_eq!(reads(&fake), 3, "the chain");
    driver
        .observe_member(&placement, &format!("sandbox-{ENV_A}"))
        .await
        .unwrap();
    assert_eq!(reads(&fake), 1, "the incarnation again");
    let volume = crate::runtime::VolumeRef {
        claim_name: format!("sandbox-{ENV_A}"),
        claim_uid: claim_uid(ENV_A),
        recorded_pvc_name: None,
        recorded_pvc_uid: Some(PVC.into()),
    };
    driver.workspace_volume(&placement, &volume).await.unwrap();
    assert_eq!(reads(&fake), 3, "the volume");
    driver
        .current_member_facts(&placement, ENV_A)
        .await
        .unwrap();
    assert_eq!(reads(&fake), 3, "the current incarnation");
    bound_pod_absent(
        driver.as_ref(),
        NAMESPACE,
        &format!("sandbox-{ENV_A}"),
        POD_1,
    )
    .await
    .unwrap();
    assert_eq!(reads(&fake), 1, "an absent bound incarnation");
    assert!(
        fake.requests().iter().all(|(method, _)| method == "GET"),
        "observing writes nothing"
    );
}

/// #3628 PR 5a, #2034 invariant 2: a terminating, foreign or doubled link
/// never yields an observation, so never a binding.
#[tokio::test]
async fn every_link_of_the_chain_is_refused_where_it_was_before() {
    fn terminating(object: &mut serde_json::Value) {
        object["metadata"]["deletionTimestamp"] = json!("2026-11-11T00:00:00Z");
    }
    fn foreign_controller(object: &mut serde_json::Value) {
        object["metadata"]["ownerReferences"][0]["uid"] = json!(OTHER_PVC);
    }
    fn second_controller(object: &mut serde_json::Value) {
        let mut second = object["metadata"]["ownerReferences"][0].clone();
        second["name"] = json!("another");
        object["metadata"]["ownerReferences"]
            .as_array_mut()
            .unwrap()
            .push(second);
    }
    type Edit = fn(&mut serde_json::Value);
    // Every link is refused by the chain read itself: a terminating object
    // is not current (`runtime_object_uid`), and each controller reference
    // must be the single expected one.
    let refused: [(&str, String, Edit); 7] = [
        ("terminating claim", claim_path(ENV_A), terminating),
        ("terminating runtime", runtime_path(ENV_A), terminating),
        ("terminating incarnation", pod_path(ENV_A), terminating),
        (
            "runtime of another claim",
            runtime_path(ENV_A),
            foreign_controller,
        ),
        (
            "runtime with two controllers",
            runtime_path(ENV_A),
            second_controller,
        ),
        (
            "incarnation of another runtime",
            pod_path(ENV_A),
            foreign_controller,
        ),
        (
            "incarnation with two controllers",
            pod_path(ENV_A),
            second_controller,
        ),
    ];
    for (case, path, edit) in refused {
        let fake = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        fake.update(&path, edit);
        assert!(
            fake.driver().observe(&bind_claim(ENV_A)).await.is_err(),
            "{case} must fail the chain read"
        );
    }
    // The fixture itself binds.
    let fake = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
    assert!(
        fake.driver()
            .observe(&bind_claim(ENV_A))
            .await
            .unwrap()
            .bind_ready
    );
}

/// The pool a 1000m/4096Mi/10Gi pool-born member of [`pool_cfg`] is wanted as.
fn wanted_pool() -> crate::runtime::WantedPool {
    let shape = crate::sandbox::warm_pool::WorkspaceShape {
        cpu_millicores: 1000,
        memory_mib: 4096,
        disk_gib: 10,
    };
    crate::runtime::WantedPool {
        configured: crate::sandbox::warm_pool::ConfiguredShape { shape, members: 0 },
        profile: None,
        prewarm_browser: false,
        allow_unpinned_images: false,
    }
}

/// A standard environment of [`wanted_pool`]'s shape, as intent.
fn pool_intent() -> crate::runtime::RenderingIntent {
    crate::runtime::RenderingIntent {
        image: crate::sandbox::canonical_workspace_runtime_image().into(),
        template_base: "workspace".into(),
        isolation: crate::runtime::Isolation::Standard,
        dedicated_cpu: false,
        systemd_workspace: false,
        systemd_opted_in: false,
        prewarm_browser: false,
        runtime_profile: "commodity".into(),
        shape: wanted_pool().configured.shape,
        identity: crate::runtime::RenderingIdentity {
            environment_id: ENV_A.into(),
            organization_id: String::new(),
            operation_generation: GENERATION,
            projection_selection_sha256: None,
            earlier_projection_selection_sha256: Vec::new(),
            managed_credential_clients: Default::default(),
            source_snapshot_id: None,
            source_capture_kind: None,
            vm_restore_generation: None,
            confidential_storage_manifest_uri: String::new(),
        },
    }
}

/// #3628 PR 5c, cw-confidential's conditions 1 and 2: the driver's pool
/// verdict compares a member with the pool's own rendering, the one the pool
/// was made from. Untouched it is `Ok`; any single difference, or anything
/// missing or unreadable, is `Err` naming where.
#[tokio::test]
async fn a_pool_birth_is_ok_only_for_the_pools_own_rendering() {
    let wanted = wanted_pool();
    let objects = crate::runtime::kubernetes::warm_pools::render_pool(
        &(&pool_cfg()).into(),
        NAMESPACE,
        &wanted,
    )
    .unwrap()
    .objects;
    // The same render function makes the pool the controller keeps.
    assert_eq!(
        objects,
        crate::worker::create::render_configured_warm_pool(&pool_cfg(), wanted.configured.shape, 0)
            .unwrap()
    );
    let placement = Placement::new(NAMESPACE);
    let birth = |fake: FakeKube| {
        let wanted = wanted.clone();
        let placement = placement.clone();
        async move {
            let driver = fake.driver();
            let observation = driver.observe(&bind_claim(ENV_A)).await.unwrap();
            driver.pool_birth(&placement, &wanted, &observation).await
        }
    };
    assert_eq!(birth(pool_born(ENV_A, POD_1, &objects, true)).await, Ok(()));

    type Change = fn(&mut serde_json::Value);
    let sandbox: [(&str, Change); 6] = [
        ("/spec/podTemplate/spec/runtimeClassName", |o| {
            o["spec"]["podTemplate"]["spec"]["runtimeClassName"] = json!("runc")
        }),
        ("/spec/podTemplate/spec/hostNetwork", |o| {
            o["spec"]["podTemplate"]["spec"]["hostNetwork"] = json!(true)
        }),
        ("/spec/podTemplate/spec/automountServiceAccountToken", |o| {
            o["spec"]["podTemplate"]["spec"]["automountServiceAccountToken"] = json!(true)
        }),
        (
            "/spec/podTemplate/metadata/annotations/codewire.sh/extra",
            |o| {
                o["spec"]["podTemplate"]["metadata"]["annotations"]["codewire.sh/extra"] =
                    json!("x")
            },
        ),
        ("/spec/volumeClaimTemplates", |o| {
            o["spec"]["volumeClaimTemplates"] = json!(null)
        }),
        ("/spec/podTemplate/spec", |o| {
            o["spec"].as_object_mut().unwrap().remove("podTemplate");
        }),
    ];
    for (path, change) in sandbox {
        let fake = pool_born(ENV_A, POD_1, &objects, true);
        fake.update(&runtime_path(ENV_A), change);
        let refused = birth(fake).await.expect_err(path);
        assert!(refused.starts_with(path), "{path}: {refused}");
    }
    let other_pool = pool_born(ENV_A, POD_1, &objects, true);
    other_pool.update(&claim_path(ENV_A), |claim| {
        claim["spec"]["warmPoolRef"]["name"] = json!("cw-pool-1000m-4096mi-10gi-0a1b2c3d")
    });
    assert_eq!(
        birth(other_pool).await,
        Err("/spec/warmPoolRef/name".to_owned())
    );
    // A Pod without the revision marker is not of this revision.
    let unmarked = pool_born(ENV_A, POD_1, &objects, true);
    unmarked.update(&pod_path(ENV_A), |pod| {
        for container in pod["spec"]["containers"].as_array_mut().unwrap() {
            if let Some(env) = container["env"].as_array_mut() {
                env.retain(|entry| entry["name"] != crate::sandbox::warm_pool::POOL_REVISION_ENV);
            }
        }
    });
    assert_eq!(
        birth(unmarked).await,
        Err("pod /spec/containers/workspace/env".to_owned())
    );
    // A pool its driver cannot render, here under a diagnostic runtime it
    // doesn't allow, vouches for nothing.
    let diagnostic = SandboxWorkerCfg {
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_RUNC.into(),
        ..pool_cfg()
    };
    let driver = crate::runtime::kubernetes::KubernetesDriver::shared(
        pool_born(ENV_A, POD_1, &objects, true).client(),
        (&diagnostic).into(),
    );
    let observation = driver.observe(&bind_claim(ENV_A)).await.unwrap();
    let refused = driver
        .pool_birth(&placement, &wanted, &observation)
        .await
        .unwrap_err();
    assert!(refused.starts_with("pool rendering"), "{refused}");
}

/// [`pool_cfg`] with the hosted egress switch as given and the broker
/// settings kept (#6070).
fn pool_cfg_egress(enabled: bool) -> SandboxWorkerCfg {
    crate::egress::gateway_check::assume_verified();
    SandboxWorkerCfg {
        hosted_egress: crate::egress::own_mode::HostedEgress {
            enabled,
            broker: Some(crate::sandbox::template::HostedEgressTemplate {
                stream_addr: "10.44.0.89:8089".into(),
                binding_addr: "10.44.0.87:8087".into(),
                fence_revision: "4".into(),
                gateway: crate::sandbox::template::GatewayPeer {
                    namespace: "gateway-proxies".into(),
                    gateway_name: "public".into(),
                    gateway_namespace: "gateway".into(),
                    port: 10443,
                },
                derp_tls_port: 8443,
                gateway_addr: "10.44.0.43:443".into(),
                derp_addr: "derp.example.test=10.44.0.84:8443".into(),
                cluster_dns_ip: "10.44.0.10".into(),
                udp_relay_peers: Vec::new(),
                oci_mirror_addr: None,
            }),
        },
        ..pool_cfg()
    }
}

/// #6070, cw-security's amendment 1: the driver judges a member claimed
/// before a switch and bound after it by its own pool revision, in its own
/// mode, both ways (the worker then refuses a direct one while the switch is
/// on, as the test below shows). A whole broker member whose pool
/// revision wasn't broker is refused, and so is a broker member without the
/// broker settings.
#[tokio::test]
async fn a_pool_birth_is_judged_by_the_members_own_pool_revision_across_a_switch() {
    let wanted = wanted_pool();
    let placement = Placement::new(NAMESPACE);
    let objects = |enabled| {
        crate::runtime::kubernetes::warm_pools::render_pool(
            &(&pool_cfg_egress(enabled)).into(),
            NAMESPACE,
            &wanted,
        )
        .unwrap()
        .objects
    };
    let birth = |fake: FakeKube, cfg: SandboxWorkerCfg| {
        let wanted = wanted.clone();
        let placement = placement.clone();
        async move {
            let driver =
                crate::runtime::kubernetes::KubernetesDriver::shared(fake.client(), (&cfg).into());
            let observation = driver.observe(&bind_claim(ENV_A)).await.unwrap();
            driver.pool_birth(&placement, &wanted, &observation).await
        }
    };
    let (broker, direct) = (objects(true), objects(false));
    assert_ne!(broker.name, direct.name);
    for (born_on, pool) in [(true, &broker), (false, &direct)] {
        for now_on in [true, false] {
            assert_eq!(
                birth(pool_born(ENV_A, POD_1, pool, true), pool_cfg_egress(now_on)).await,
                Ok(()),
                "born with the switch {born_on}, bound with it {now_on}"
            );
        }
    }
    // A whole broker Sandbox in a pool whose template was direct.
    let mismatched = pool_born(ENV_A, POD_1, &direct, true);
    mismatched.update(&runtime_path(ENV_A), |sandbox| {
        let template = &mut sandbox["spec"]["podTemplate"];
        template["metadata"]["labels"]["codewire.sh/egress"] = json!("broker");
        template["metadata"]["annotations"]["codewire.sh/egress-fence-revision"] = json!("4");
        template["spec"]["initContainers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "hosted-egress-tun"}));
    });
    for now_on in [true, false] {
        assert_eq!(
            birth(mismatched.clone(), pool_cfg_egress(now_on)).await,
            Err("/spec/warmPoolRef/name".to_owned()),
            "{now_on}"
        );
    }
    // A broker member without the broker settings vouches for nothing.
    let refused = birth(pool_born(ENV_A, POD_1, &broker, true), pool_cfg())
        .await
        .unwrap_err();
    assert!(refused.starts_with("pool rendering"), "{refused}");
}

/// A standard environment of [`wanted_pool`]'s shape, as its row reads.
fn pool_env() -> EnvironmentRow {
    EnvironmentRow {
        id: ENV_A.into(),
        org_id: "76169e1f-3bbf-46be-96e0-cac68e0ac910".into(),
        preset_id: None,
        env_type: "sandbox".into(),
        state: "creating".into(),
        desired_state: "started".into(),
        isolation_tier: "standard".into(),
        dedicated_cpu: false,
        systemd_workspace: false,
        systemd_environments_enabled: false,
        runtime_profile: "commodity".into(),
        never_ran: false,
        external_cleanup_completed_at: None,
        cpu_millicores: 1000,
        memory_mb: 4096,
        disk_gb: 10,
        source_snapshot_id: None,
        ttl_seconds: None,
        project_spec: Default::default(),
        operation_generation: GENERATION,
        projection_selection: Ok(None),
        managed_credential_clients: Ok(Default::default()),
    }
}

/// #6070: a pool-born member's first bind, as the worker judges it. A broker
/// member binds with the switch on, and with it off while the broker
/// settings are kept. A direct member binds with the switch off, but with it
/// on, as after a switch-on, it is refused definitively, so it is deleted and
/// the create claimed again cold, which renders broker. A broker member
/// without the broker settings is refused definitively too: it has never
/// served, and the cold claim is a new create.
#[tokio::test]
async fn a_pool_born_first_bind_is_refused_definitively_where_the_create_must_be_claimed_again() {
    let objects = |cfg: &SandboxWorkerCfg| {
        crate::runtime::kubernetes::warm_pools::render_pool(&cfg.into(), NAMESPACE, &wanted_pool())
            .unwrap()
            .objects
    };
    let broker = objects(&pool_cfg_egress(true));
    let direct = objects(&pool_cfg_egress(false));
    for (what, pool, cfg, expected) in [
        ("broker, on", &broker, pool_cfg_egress(true), Ok(())),
        (
            "broker, off with the settings",
            &broker,
            pool_cfg_egress(false),
            Ok(()),
        ),
        ("direct, off", &direct, pool_cfg_egress(false), Ok(())),
        (
            "direct, off without the settings",
            &direct,
            pool_cfg(),
            Ok(()),
        ),
        (
            "direct, on",
            &direct,
            pool_cfg_egress(true),
            Err((DENIED_POOL_RENDERING, true)),
        ),
        (
            "broker, without the settings",
            &broker,
            pool_cfg(),
            Err((DENIED_POOL_RENDERING, true)),
        ),
    ] {
        let fake = pool_born(ENV_A, POD_1, pool, true);
        let driver =
            crate::runtime::kubernetes::KubernetesDriver::shared(fake.client(), (&cfg).into());
        let observation = driver.observe(&bind_claim(ENV_A)).await.unwrap();
        let verdict = pool_born::born_of_its_pool(
            driver.as_ref(),
            Some(&cfg),
            &pool_env(),
            &Placement::new(NAMESPACE),
            &observation,
            &observation.member,
        )
        .await;
        assert_eq!(verdict, expected, "{what}");
        if let Err((reason, true)) = verdict {
            // A definitive refusal is what deletes the member and claims the
            // create again cold.
            assert!(
                definitive_refusal(&anyhow::Error::new(BindRefused::Denied(reason))),
                "{what}"
            );
        }
    }
}

/// #6070, a create-path refusal of a pool-born member's first bind: the
/// refusal is definitive, the member's Pod is deleted by its exact UID, and
/// the create's cold re-claim then withdraws the Claim and the Sandbox, each
/// by its exact UID, as `create::try_reclaim_cold` does through the driver.
async fn refused_and_reclaimed_cold(
    db: &TestDatabase,
    member: &FakeKube,
    cfg: &SandboxWorkerCfg,
) -> Result<()> {
    let error = enforced_with(&db.pool, member, Some(cfg), ENV_A, POD_1, &["creating"])
        .await
        .expect_err("the member was bound");
    ensure!(
        bind_refused(&error) == Some(BindRefused::Denied(DENIED_POOL_RENDERING)),
        "{error:#}"
    );
    ensure!(definitive_refusal(&error), "{error:#}");
    let deletes = member.deletes();
    ensure!(
        deletes.len() == 1 && deletes[0].0 == pod_path(ENV_A),
        "{deletes:?}"
    );
    ensure!(deletes[0].1["preconditions"]["uid"] == POD_1, "{deletes:?}");

    // The cold re-claim, as the create runs it on that refusal.
    let backend = crate::worker::env_data::load_backend_row(&db.pool, ENV_A).await?;
    let driver = member.driver();
    let placement = Placement::new(NAMESPACE);
    let observed = driver
        .pool_born_claim(&placement, ENV_A, &backend.claim_uid)
        .await?
        .expect("the pool-born Claim");
    let (_, sandbox_uid) = observed.sandbox.clone().expect("its Sandbox");
    ensure!(!sandbox_bound_by_any(&db.pool, &sandbox_uid).await?);
    driver
        .withdraw_pool_born_claim(&placement, ENV_A, &observed, Duration::from_secs(5))
        .await?;
    let deletes = member.deletes();
    let by_uid = |path: &str, uid: &str| {
        deletes
            .iter()
            .any(|(at, body)| at == path && body["preconditions"]["uid"] == uid)
    };
    ensure!(
        by_uid(&claim_path(ENV_A), &backend.claim_uid),
        "{deletes:?}"
    );
    ensure!(by_uid(&runtime_path(ENV_A), &sandbox_uid), "{deletes:?}");
    Ok(())
}

/// #6070: with the switch on, a direct pool-born member, claimed before the
/// switch, is refused at its first bind and deleted by UID, and its create
/// is claimed again cold, so it ends up broker.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_direct_member_bound_with_the_switch_on_is_deleted_and_reclaimed_cold() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        pool_shape(&db.pool, ENV_A).await?;
        let direct = crate::runtime::kubernetes::warm_pools::render_pool(
            &(&pool_cfg_egress(false)).into(),
            NAMESPACE,
            &wanted_pool(),
        )?
        .objects;
        refused_and_reclaimed_cold(
            &db,
            &pool_born(ENV_A, POD_1, &direct, true),
            &pool_cfg_egress(true),
        )
        .await
    }
    .await;
    db.finish(result).await
}

/// #6070: a broker pool-born member whose first bind finds no broker
/// settings is refused and deleted by UID, and its create is claimed again
/// cold, which then renders direct: it never served, so that is a new
/// create.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_broker_member_bound_without_the_settings_is_deleted_and_reclaimed_cold() -> Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        pool_shape(&db.pool, ENV_A).await?;
        let broker = crate::runtime::kubernetes::warm_pools::render_pool(
            &(&pool_cfg_egress(true)).into(),
            NAMESPACE,
            &wanted_pool(),
        )?
        .objects;
        refused_and_reclaimed_cold(&db, &pool_born(ENV_A, POD_1, &broker, true), &pool_cfg()).await
    }
    .await;
    db.finish(result).await
}

/// #3628 PR 5c, cw-billing's condition 1: a driver without pools routes every
/// create cold and vouches for no pool-born member, so its first bind is
/// refused rather than waved through.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_placement_without_pools_refuses_a_pool_born_first_bind() -> Result<()> {
    use crate::runtime::RuntimePools;

    let no_pools = crate::runtime::fake::FakeRuntimeDriver::default();
    let wanted = wanted_pool();
    assert_eq!(
        no_pools
            .pool_state(&Placement::new(NAMESPACE), &wanted, &pool_intent())
            .await?,
        crate::runtime::PoolState::NoPools
    );
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        set_state(&db.pool, ENV_A, "creating").await?;
        pool_shape(&db.pool, ENV_A).await?;
        let cfg = pool_cfg();
        let env = load_environment(&db.pool, ENV_A).await?;
        let objects = pool_rendering(&cfg, &env)?;
        // The chain and the Pod as a pool-born member's; only the pool verdict
        // comes from a placement without pools.
        let member = pool_born(ENV_A, POD_1, &objects, true);
        let driver = member.driver();
        let observation = driver.observe(&bind_claim(ENV_A)).await?;
        let refused = no_pools
            .pool_birth(&Placement::new(NAMESPACE), &wanted, &observation)
            .await
            .expect_err("a placement without pools vouched for a member");
        ensure!(refused == "this placement has no pools", "{refused}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

async fn seed_with_profiles(db: &TestDatabase, profiles: [(&str, &str); 2]) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Binding','binding', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .execute(&db.pool)
    .await?;
    for (environment, runtime_profile) in profiles {
        let isolation_tier = if runtime_profile == "gvisor" {
            "gvisor"
        } else {
            "standard"
        };
        sqlx::query(
            "INSERT INTO environments \
             (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
              environment_operation_generation,isolation_tier,runtime_profile) \
             VALUES ($1,$2,$3,$4,'sandbox','running','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,$5,$6,$7)",
        )
        .bind(environment)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .bind(GENERATION)
        .bind(isolation_tier)
        .bind(runtime_profile)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend \
             (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid) \
             VALUES ($1,$2,$3,$4)",
        )
        .bind(environment)
        .bind(NAMESPACE)
        .bind(format!("sandbox-{environment}"))
        .bind(claim_uid(environment))
        .execute(&db.pool)
        .await?;
    }
    Ok(())
}

/// #6718: when an adopted `standard` warm-pool Pod re-pauses after
/// `WriteOutcome::Recorded` (for example during an orchestration rollout),
/// retrying/reconciling the binding during create or start returns
/// `WriteOutcome::Unchanged` and still dispatches the port 7777 wake knock.
/// An unchanged reconcile on a `running` (potentially suspended) Sandbox or a
/// `commodity` Sandbox never dispatches a wake knock.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_standard_warm_wake_fires_on_unchanged_create_and_start_but_not_running() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed_with_profiles(&db, [(ENV_A, "standard"), (ENV_B, "commodity")]).await?;

        let standard = FakeKube::runtime(ENV_A, POD_1, WorkspaceCredentialScope::Pod);
        standard.update(&pod_path(ENV_A), |pod| {
            pod["status"]["podIP"] = json!("10.244.0.15");
        });
        let expected_target = std::net::SocketAddr::from((std::net::Ipv4Addr::new(10, 244, 0, 15), 7777));

        // 1. Initial bind on create records the binding and fires the wake knock.
        set_state(&db.pool, ENV_A, "creating").await?;
        let (outcome, knocks) = wake::capture_wake_knocks(enforced(
            &db.pool,
            &standard,
            ENV_A,
            POD_1,
            &["creating"],
        ))
        .await;
        ensure!(outcome? == WriteOutcome::Recorded);
        ensure!(knocks == vec![(ENV_A.to_owned(), expected_target)]);

        // 2. Retry/reconcile on create, pending and start returns Unchanged and
        //    still fires the wake knock.
        for (state, states) in [
            ("creating", &["creating"][..]),
            ("creating", &["pending", "creating", "starting"][..]),
            ("pending", &["pending"][..]),
            ("starting", &["starting"][..]),
        ] {
            set_state(&db.pool, ENV_A, state).await?;
            let (outcome, knocks) = wake::capture_wake_knocks(enforced(
                &db.pool,
                &standard,
                ENV_A,
                POD_1,
                states,
            ))
            .await;
            ensure!(outcome? == WriteOutcome::Unchanged);
            ensure!(
                knocks == vec![(ENV_A.to_owned(), expected_target)],
                "expected wake knock on Unchanged for state={state} states={states:?}, got {knocks:?}"
            );
        }

        // 3. Reconciling an already-bound `running` Sandbox (including a
        //    suspended one) returns Unchanged and never wakes it.
        set_state(&db.pool, ENV_A, "running").await?;
        sqlx::query("UPDATE environments SET suspended_at = NOW() WHERE id = $1")
            .bind(ENV_A)
            .execute(&db.pool)
            .await?;
        let (outcome, knocks) = wake::capture_wake_knocks(enforced(
            &db.pool,
            &standard,
            ENV_A,
            POD_1,
            &["running"],
        ))
        .await;
        ensure!(outcome? == WriteOutcome::Unchanged);
        ensure!(
            knocks.is_empty(),
            "running suspended sandbox must not be woken on Unchanged: {knocks:?}"
        );

        // 4. A commodity Sandbox never receives a wake knock on Recorded or Unchanged.
        let commodity = FakeKube::runtime(ENV_B, POD_2, WorkspaceCredentialScope::Pod);
        commodity.update(&pod_path(ENV_B), |pod| {
            pod["status"]["podIP"] = json!("10.244.0.16");
        });
        set_state(&db.pool, ENV_B, "creating").await?;
        let (outcome, knocks) = wake::capture_wake_knocks(enforced(
            &db.pool,
            &commodity,
            ENV_B,
            POD_2,
            &["creating"],
        ))
        .await;
        ensure!(outcome? == WriteOutcome::Recorded);
        ensure!(knocks.is_empty());
        let (outcome, knocks) = wake::capture_wake_knocks(enforced(
            &db.pool,
            &commodity,
            ENV_B,
            POD_2,
            &["creating"],
        ))
        .await;
        ensure!(outcome? == WriteOutcome::Unchanged);
        ensure!(knocks.is_empty());

        Ok(())
    }
    .await;
    db.finish(result).await
}
