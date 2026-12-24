//! Disposable-PostgreSQL proof for the daemon access store: SSH host keys
//! write-once per Pod and trusted only for the environment's bound Pod, the
//! generation the live binding carries, enabled transport zones, application
//! ports and identity token files. Only synthetic rows in an isolated test
//! database are used.

use anyhow::{Result, ensure};

use super::*;
use crate::test_database_support::TestDatabase;

const CREATOR: &str = "host-key-creator";
const ORGANIZATION: &str = "host-key-organization";
const OTHER_ORGANIZATION: &str = "identity-files-other-organization";
const PRESET: &str = "host-key-preset";
const NAMESPACE: &str = "binding-sandboxes";
const ENV: &str = "550e8400-e29b-41d4-a716-446655440000";
const POD: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
const NEXT_POD: &str = "a1560db3-8899-40c9-b521-500f223b04fb";
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const OTHER_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHoVDsBGpvXjHq1Mc3BJ6ANWjUtpnGxFp1yfCaeHRu3T";

async fn seed(db: &TestDatabase, generation: i64) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Host key','host-key', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments \
         (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
          environment_operation_generation) \
         VALUES ($1,$2,$3,$4,'sandbox','running','started', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,$5)",
    )
    .bind(ENV)
    .bind(ORGANIZATION)
    .bind(CREATOR)
    .bind(PRESET)
    .bind(generation)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn set_generation(db: &TestDatabase, generation: i64) -> Result<()> {
    sqlx::query("UPDATE environments SET environment_operation_generation = $2 WHERE id = $1")
        .bind(ENV)
        .bind(generation)
        .execute(&db.pool)
        .await?;
    Ok(())
}

async fn stored(db: &TestDatabase) -> Result<Vec<(i64, String, String)>> {
    Ok(sqlx::query_as(
        "SELECT operation_generation, pod_uid, public_key FROM sandbox_ssh_host_keys \
         WHERE environment_id = $1 ORDER BY 1",
    )
    .bind(ENV)
    .fetch_all(&db.pool)
    .await?)
}

/// Bind `pod` at `generation` and point the environment's backend at it, as
/// a claim-time bind does.
async fn bind(db: &TestDatabase, pod: &str, generation: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO sandbox_workspace_bindings \
         (pod_uid,environment_id,namespace,pod_name,claim_uid,sandbox_uid, \
          operation_generation,managed_credential_clients,credential_scope) \
         VALUES ($1,$2,$3,$4,'c0ffee00-e29b-41d4-a716-446655440000', \
         '5a4db0c5-e29b-41d4-a716-446655440000',$5,'','pod')",
    )
    .bind(pod)
    .bind(ENV)
    .bind(NAMESPACE)
    .bind(format!("sandbox-{pod}"))
    .bind(generation)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_environment_backend \
         (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid,pod_uid,bound_at) \
         VALUES ($1,$2,$3,'c0ffee00-e29b-41d4-a716-446655440000',$4,now()) \
         ON CONFLICT (environment_id) DO UPDATE \
         SET pod_uid = EXCLUDED.pod_uid, bound_at = EXCLUDED.bound_at",
    )
    .bind(ENV)
    .bind(NAMESPACE)
    .bind(format!("sandbox-{ENV}"))
    .bind(pod)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn release(db: &TestDatabase, pod: &str) -> Result<()> {
    sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
        .bind(pod)
        .execute(&db.pool)
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_host_keys_are_write_once_per_pod_and_trusted_only_for_the_bound_pod() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 3).await?;
        let store = PgBindingStore::from_pool(db.pool.clone());
        ensure!(current_host_key(&db.pool, ENV).await?.is_none());
        bind(&db, POD, 3).await?;
        ensure!(current_host_key(&db.pool, ENV).await?.is_none());

        let record = |generation, pod, key| store.record_host_key(ENV, generation, pod, key);
        ensure!(record(3, POD, KEY).await? == HostKeyRecord::Recorded);
        ensure!(record(3, POD, KEY).await? == HostKeyRecord::Unchanged);
        ensure!(record(3, POD, OTHER_KEY).await? == HostKeyRecord::Conflict);
        ensure!(stored(&db).await? == vec![(3, POD.to_owned(), KEY.to_owned())]);
        ensure!(current_host_key(&db.pool, ENV).await? == Some((3, KEY.to_owned())));

        // A Pod replaced within the same generation records its own key, and
        // the released Pod's key is never served again.
        release(&db, POD).await?;
        bind(&db, NEXT_POD, 3).await?;
        ensure!(current_host_key(&db.pool, ENV).await?.is_none());
        ensure!(record(3, NEXT_POD, OTHER_KEY).await? == HostKeyRecord::Recorded);
        ensure!(current_host_key(&db.pool, ENV).await? == Some((3, OTHER_KEY.to_owned())));
        // Recording pruned the released binding's key.
        ensure!(stored(&db).await? == vec![(3, NEXT_POD.to_owned(), OTHER_KEY.to_owned())]);

        // The same Pod keeps its key across a generation it lives through
        // (a live resize), and stays trusted.
        set_generation(&db, 4).await?;
        ensure!(record(4, NEXT_POD, OTHER_KEY).await? == HostKeyRecord::Unchanged);
        ensure!(record(4, NEXT_POD, KEY).await? == HostKeyRecord::Conflict);
        ensure!(current_host_key(&db.pool, ENV).await? == Some((3, OTHER_KEY.to_owned())));

        // A late record from the released Pod never displaces the bound Pod's
        // key, and a released binding with no successor serves nothing.
        ensure!(record(3, POD, KEY).await? == HostKeyRecord::Recorded);
        ensure!(current_host_key(&db.pool, ENV).await? == Some((3, OTHER_KEY.to_owned())));
        release(&db, NEXT_POD).await?;
        ensure!(current_host_key(&db.pool, ENV).await?.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A Pod's interception is stored once, by its first bind, and every later
/// bind reads it back whatever it would decide now (#4001). A released or
/// unknown Pod has none to record, and the live binding carries it.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_interception_is_recorded_once_by_the_first_bind() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 3).await?;
        let store = PgBindingStore::from_pool(db.pool.clone());
        bind(&db, POD, 3).await?;
        let pod_name = format!("sandbox-{POD}");
        let live = || store.live_binding(POD, NAMESPACE, &pod_name);
        ensure!(live().await?.map(|binding| binding.interception) == Some(None));
        ensure!(store.record_interception(POD, true, &[]).await?);
        ensure!(store.record_interception(POD, false, &[]).await?);
        ensure!(live().await?.map(|binding| binding.interception) == Some(Some(true)));

        release(&db, POD).await?;
        bind(&db, NEXT_POD, 3).await?;
        ensure!(!store.record_interception(NEXT_POD, false, &[]).await?);
        ensure!(!store.record_interception(NEXT_POD, true, &[]).await?);
        ensure!(store.record_interception(POD, false, &[]).await.is_err());
        ensure!(
            store
                .record_interception("unknown-pod", false, &[])
                .await
                .is_err()
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_live_binding_carries_the_environment_generation() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 5).await?;
        let pod_name = format!("sandbox-{ENV}");
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings \
             (pod_uid,environment_id,namespace,pod_name,claim_uid,sandbox_uid, \
              operation_generation,managed_credential_clients,credential_scope) \
             VALUES ($1,$2,$3,$4,'c0ffee00-e29b-41d4-a716-446655440000', \
             '5a4db0c5-e29b-41d4-a716-446655440000',3,'','pod')",
        )
        .bind(POD)
        .bind(ENV)
        .bind(NAMESPACE)
        .bind(&pod_name)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend \
             (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid,pod_uid,bound_at) \
             VALUES ($1,$2,$3,'c0ffee00-e29b-41d4-a716-446655440000',$4,now())",
        )
        .bind(ENV)
        .bind(NAMESPACE)
        .bind(&pod_name)
        .bind(POD)
        .execute(&db.pool)
        .await?;
        let store = PgBindingStore::from_pool(db.pool.clone());
        let binding = store
            .live_binding(POD, NAMESPACE, &pod_name)
            .await?
            .expect("a live binding");
        // The binding's own generation, and the environment's current one
        // that peer tokens and host keys are bound to.
        ensure!(binding.operation_generation == 3 && binding.environment_generation == 5);
        // The environment's declared working directory travels with it.
        ensure!(binding.working_directory == "/workspace");
        set_generation(&db, 6).await?;
        let binding = store
            .live_binding(POD, NAMESPACE, &pod_name)
            .await?
            .expect("a live binding");
        ensure!(binding.environment_generation == 6);
        // Nothing saved: an empty environment, and the creator's account as
        // the Git author.
        let defaults = binding.defaults.expect("defaults");
        ensure!(defaults.environment.is_empty());
        ensure!(defaults.git.is_some());
        // The saved project and the creator's own Git author, read on the
        // next bind.
        sqlx::query(
            "UPDATE environments SET project_spec = project_spec || \
             '{\"environment\":{\"REGION\":\"synthetic-region\"}}'::jsonb WHERE id = $1",
        )
        .bind(ENV)
        .execute(&db.pool)
        .await?;
        sqlx::query("UPDATE users SET git_name = 'Synthetic Dev', git_email = $2 WHERE id = $1")
            .bind(CREATOR)
            .bind("dev@example.test")
            .execute(&db.pool)
            .await?;
        let defaults = store
            .live_binding(POD, NAMESPACE, &pod_name)
            .await?
            .expect("a live binding")
            .defaults
            .expect("defaults");
        ensure!(defaults.environment["REGION"] == "synthetic-region");
        ensure!(defaults.git == Some(("dev@example.test".into(), "Synthetic Dev".into())));
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_only_enabled_transport_zones_are_read() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        crate::runtime_transport::sync_catalog_json(
            &db.pool,
            r#"{"version":1,"zones":[
                {"name":"dev-hel1","runtime_region":"hel1","peer_relay":{
                    "public_endpoints":["198.51.100.4:41641"],
                    "allocator_url":"https://codewire-udp-relay:8097/internal/udp-relay/allocations",
                    "bind_addrs":["10.0.0.4:41641"]}},
                {"name":"dev-off","runtime_region":"hel1","enabled":false}
            ]}"#,
        )
        .await?;
        let store = PgBindingStore::from_pool(db.pool.clone());
        let zone = store.transport_zone("dev-hel1").await?.expect("enabled zone");
        let relay = zone.peer_relay.expect("peer relay");
        ensure!(relay.public_endpoints == vec!["198.51.100.4:41641".to_owned()]);
        ensure!(relay.allocator_url.ends_with("/internal/udp-relay/allocations"));
        ensure!(store.transport_zone("dev-off").await?.is_none());
        ensure!(store.transport_zone("unknown").await?.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_app_ports_follow_expose_and_unexpose() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 3).await?;
        let store = PgBindingStore::from_pool(db.pool.clone());
        let expose = |port: i32, label: &'static str| {
            sqlx::query(
                "INSERT INTO environment_ports (environment_id, port, label, access) \
                 VALUES ($1, $2, $3, 'creator')",
            )
            .bind(ENV)
            .bind(port)
            .bind(label)
            .execute(&db.pool)
        };
        ensure!(store.app_ports(ENV).await?.is_empty());
        // Exposed ports are the grant's and the push's set, ascending.
        expose(5173, "vite").await?;
        expose(3000, "web").await?;
        // A row published before the desktop's port was reserved: the
        // tailnet and Mesh are never told to serve it.
        expose(5901, "desktop").await?;
        expose(9222, "devtools").await?;
        ensure!(store.app_ports(ENV).await? == vec![3000, 5173]);
        ensure!(exposed_app_ports(&db.pool, ENV).await? == vec![3000, 5173]);
        // An unexposed port leaves the set at once, while its DNS cleanup is
        // still pending.
        sqlx::query(
            "UPDATE environment_ports SET deletion_requested_at = NOW() \
             WHERE environment_id = $1 AND port = 5173",
        )
        .bind(ENV)
        .execute(&db.pool)
        .await?;
        ensure!(store.app_ports(ENV).await? == vec![3000]);
        // Another environment's ports never appear.
        ensure!(
            store
                .app_ports("6f1c1e2a-0000-4000-8000-000000000000")
                .await?
                .is_empty()
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_identity_files_are_the_environments_own_organizations_by_file_name() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 3).await?;
        db.organization(OTHER_ORGANIZATION).await?;
        let store = PgBindingStore::from_pool(db.pool.clone());
        let register =
            |org: &'static str, audience: &'static str, file_name: Option<&'static str>| {
                sqlx::query(
                    "INSERT INTO identity_audiences (org_id, audience, file_name, created_by) \
                 VALUES ($1, $2, $3, $4)",
                )
                .bind(org)
                .bind(audience)
                .bind(file_name)
                .bind(CREATOR)
                .execute(&db.pool)
            };
        let row = |audience: &str, file_name: &str| IdentityFileRow {
            audience: audience.into(),
            file_name: file_name.into(),
        };
        ensure!(store.identity_files(ENV).await?.is_empty());
        register(ORGANIZATION, "https://k8s.example", Some("k8s")).await?;
        register(ORGANIZATION, "https://bao.example", Some("bao")).await?;
        // An audience without a file is the socket's only.
        register(ORGANIZATION, "https://socket.example", None).await?;
        // Another organization's file audience, under the same file name.
        register(OTHER_ORGANIZATION, "https://other.example", Some("k8s")).await?;
        let files = store.identity_files(ENV).await?;
        ensure!(
            files
                == vec![
                    row("https://bao.example", "bao"),
                    row("https://k8s.example", "k8s")
                ],
            "{files:?}"
        );
        ensure!(
            store
                .identity_files("6f1c1e2a-0000-4000-8000-000000000000")
                .await?
                .is_empty()
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_standard_direct_slot_survives_pause_disconnect_and_stale_parked_window() -> Result<()> {
    use crate::sandbox::direct_pool::store::{
        NewWarmPoolSlot, clear_daemon_parked, has_ready_parked_slot, insert_warming_slot,
        lease_ready_slot_in_tx, promote_slot_ready, record_daemon_parked,
    };

    const REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 1).await?;
        let pool = &db.pool;

        let std_uid = "10000000-0000-0000-0000-000000000001";
        let gvisor_uid = "10000000-0000-0000-0000-000000000002";
        let unparked_std_uid = "10000000-0000-0000-0000-000000000003";

        for (uid, profile, name, pvc, pvc_uid) in [
            (
                std_uid,
                "standard",
                "cw-dpool-std-1",
                "cw-dpool-std-1-workspace",
                "20000000-0000-0000-0000-000000000001",
            ),
            (
                gvisor_uid,
                "gvisor",
                "cw-dpool-gv-1",
                "cw-dpool-gv-1-workspace",
                "20000000-0000-0000-0000-000000000002",
            ),
            (
                unparked_std_uid,
                "standard",
                "cw-dpool-std-unparked",
                "cw-dpool-std-unparked-workspace",
                "20000000-0000-0000-0000-000000000003",
            ),
        ] {
            insert_warming_slot(
                pool,
                &NewWarmPoolSlot {
                    pod_uid: uid,
                    namespace: "dev-sandboxes",
                    pod_name: name,
                    pod_ip: "10.244.0.10",
                    node_name: "",
                    pool_name: "cw-pool-1000m-4096mi-120gi-test",
                    pool_revision: REV,
                    rollout_family: "",
                    shape: "1000m-4096mi-120gi",
                    runtime_profile: profile,
                    workspace_pvc_name: pvc,
                    workspace_pvc_uid: pvc_uid,
                    storage_layout: "filesystem",
                },
            )
            .await?;
            ensure!(promote_slot_ready(pool, uid, "10.244.0.10", "").await?);
        }

        // Unparked standard slot (daemon_parked_at IS NULL) must NOT be claimable.
        ensure!(
            !has_ready_parked_slot(
                pool,
                "1000m-4096mi-120gi",
                "standard",
                "cw-pool-1000m-4096mi-120gi-test",
                REV,
                "",
                "",
            )
            .await?
        );

        let std_parked = record_daemon_parked(pool, std_uid).await?;
        let gv_parked = record_daemon_parked(pool, gvisor_uid).await?;
        ensure!(std_parked.is_some() && gv_parked.is_some());

        // Simulating BindWorkspace disconnect: standard keeps daemon_parked_at; gvisor clears it.
        ensure!(!clear_daemon_parked(pool, std_uid, std_parked).await?);
        ensure!(clear_daemon_parked(pool, gvisor_uid, gv_parked).await?);
        ensure!(
            !has_ready_parked_slot(
                pool,
                "1000m-4096mi-120gi",
                "gvisor",
                "cw-pool-1000m-4096mi-120gi-test",
                REV,
                "",
                "",
            )
            .await?
        );

        // Age both slots past the 45-second non-standard heartbeat window.
        sqlx::query(
            "UPDATE warm_pool_slots
                SET daemon_parked_at = now() - interval '10 minutes'
              WHERE pod_uid IN ($1, $2)",
        )
        .bind(std_uid)
        .bind(gvisor_uid)
        .execute(pool)
        .await?;

        // Stale gvisor slot must NOT be claimable; paused standard slot MUST be claimable.
        ensure!(
            !has_ready_parked_slot(
                pool,
                "1000m-4096mi-120gi",
                "gvisor",
                "cw-pool-1000m-4096mi-120gi-test",
                REV,
                "",
                "",
            )
            .await?
        );
        ensure!(
            has_ready_parked_slot(
                pool,
                "1000m-4096mi-120gi",
                "standard",
                "cw-pool-1000m-4096mi-120gi-test",
                REV,
                "",
                "",
            )
            .await?
        );

        let mut tx = pool.begin().await?;
        let leased = lease_ready_slot_in_tx(
            &mut tx,
            "1000m-4096mi-120gi",
            "standard",
            "cw-pool-1000m-4096mi-120gi-test",
            REV,
            "",
            "",
            ENV,
            ORGANIZATION,
        )
        .await?;
        tx.commit().await?;
        ensure!(
            leased.as_ref().map(|s| s.pod_uid.as_str()) == Some(std_uid),
            "paused standard slot must be leased"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_warm_pool_rollout_family_fallback_and_immutability() -> Result<()> {
    use crate::sandbox::direct_pool::store::{
        NewWarmPoolSlot, has_ready_parked_slot, insert_warming_slot, lease_ready_slot_in_tx,
        promote_slot_ready, record_daemon_parked,
    };

    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 1).await?;
        let pool = &db.pool;
        let shape = "1000m-4096mi-120gi";
        let profile = "standard";
        let old_pool = "cw-pool-1000m-4096mi-120gi-oldrev01";
        let old_rev = "1111111111111111111111111111111111111111111111111111111111111111";
        let new_pool = "cw-pool-1000m-4096mi-120gi-newrev02";
        let new_rev = "2222222222222222222222222222222222222222222222222222222222222222";
        let family_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let family_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let insert_ready = |uid: &'static str,
                            pod: &'static str,
                            pvc: &'static str,
                            pvc_uid: &'static str,
                            pool_name: &'static str,
                            rev: &'static str,
                            family: &'static str,
                            ip: &'static str| async move {
            insert_warming_slot(
                pool,
                &NewWarmPoolSlot {
                    pod_uid: uid,
                    namespace: "dev-sandboxes",
                    pod_name: pod,
                    pod_ip: "",
                    node_name: "",
                    pool_name,
                    pool_revision: rev,
                    rollout_family: family,
                    shape,
                    runtime_profile: profile,
                    workspace_pvc_name: pvc,
                    workspace_pvc_uid: pvc_uid,
                    storage_layout: if rev == new_rev {
                        "block"
                    } else {
                        "filesystem"
                    },
                },
            )
            .await?;
            promote_slot_ready(pool, uid, ip, "").await?;
            record_daemon_parked(pool, uid).await?;
            Ok::<(), anyhow::Error>(())
        };

        let env2 = "22222222-2222-4222-8222-222222222222";
        sqlx::query(
            "INSERT INTO environments \
             (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
              environment_operation_generation) \
             VALUES ($1,$2,$3,$4,'sandbox','creating','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,1)",
        )
        .bind(env2)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .execute(pool)
        .await?;

        let uid_old_compat = "10000000-0000-4000-8000-000000000001";
        let uid_old_other = "10000000-0000-4000-8000-000000000002";
        let uid_old_strict = "10000000-0000-4000-8000-000000000003";
        let uid_new_exact = "10000000-0000-4000-8000-000000000004";

        // Seed: 1 old-rev compatible slot (family_a), 1 old-rev incompatible slot (family_b),
        // 1 old-rev strict/no-fallback slot (""), and 1 new-rev exact slot (family_a).
        insert_ready(
            uid_old_compat,
            "pod-old-compat",
            "pvc-old-compat",
            "20000000-0000-4000-8000-000000000001",
            old_pool,
            old_rev,
            family_a,
            "10.0.1.1",
        )
        .await?;
        insert_ready(
            uid_old_other,
            "pod-old-other-family",
            "pvc-old-other-family",
            "20000000-0000-4000-8000-000000000002",
            old_pool,
            old_rev,
            family_b,
            "10.0.1.2",
        )
        .await?;
        insert_ready(
            uid_old_strict,
            "pod-old-strict",
            "pvc-old-strict",
            "20000000-0000-4000-8000-000000000003",
            old_pool,
            old_rev,
            "",
            "10.0.1.3",
        )
        .await?;
        insert_ready(
            uid_new_exact,
            "pod-new-exact",
            "pvc-new-exact",
            "20000000-0000-4000-8000-000000000004",
            new_pool,
            new_rev,
            family_a,
            "10.0.1.4",
        )
        .await?;

        // Trigger must forbid mutating rollout_family after insert.
        let mutate_err =
            sqlx::query("UPDATE warm_pool_slots SET rollout_family = $1 WHERE pod_uid = $2")
                .bind(family_b)
                .bind(uid_old_compat)
                .execute(pool)
                .await
                .expect_err("rollout_family must be immutable");
        ensure!(
            format!("{mutate_err}").contains("immutable"),
            "expected immutability trigger error, got: {mutate_err}"
        );

        // 1. First lease for new_rev + family_a MUST prefer the exact new_rev slot.
        let mut tx = pool.begin().await?;
        let first = lease_ready_slot_in_tx(
            &mut tx,
            shape,
            profile,
            new_pool,
            new_rev,
            family_a,
            "",
            ENV,
            ORGANIZATION,
        )
        .await?;
        tx.commit().await?;
        ensure!(
            first.as_ref().map(|s| s.pod_uid.as_str()) == Some(uid_new_exact),
            "exact pool_revision slot must be preferred over N-1 rollout_family slot"
        );
        ensure!(
            first.as_ref().map(|s| s.storage_layout.as_str()) == Some("block"),
            "exact new_rev slot must return its recorded block storage_layout"
        );

        // 2. With 0 exact new_rev slots left, has_ready_parked_slot + lease_ready_slot_in_tx
        //    MUST fall back to the compatible N-1 family_a slot.
        ensure!(
            has_ready_parked_slot(pool, shape, profile, new_pool, new_rev, family_a, "").await?,
            "compatible N-1 slot must count as ready"
        );
        let mut tx = pool.begin().await?;
        let second = lease_ready_slot_in_tx(
            &mut tx,
            shape,
            profile,
            new_pool,
            new_rev,
            family_a,
            "",
            env2,
            ORGANIZATION,
        )
        .await?;
        tx.commit().await?;
        ensure!(
            second.as_ref().map(|s| s.pod_uid.as_str()) == Some(uid_old_compat),
            "compatible N-1 slot must be leased when 0 exact-revision slots remain"
        );
        ensure!(
            second.as_ref().map(|s| s.storage_layout.as_str()) == Some("filesystem"),
            "N-1 fallback slot must return its recorded filesystem storage_layout"
        );

        // 3. Remaining old slots (family_b and strict "") must NOT satisfy family_a or strict "",
        //    but family_b MUST be claimable when passed as previous_rollout_family.
        ensure!(
            !has_ready_parked_slot(pool, shape, profile, new_pool, new_rev, family_a, "").await?,
            "incompatible family_b and strict slots must not match family_a"
        );
        ensure!(
            has_ready_parked_slot(pool, shape, profile, new_pool, new_rev, family_a, family_b)
                .await?,
            "previous_rollout_family slot must remain claimable during family migration"
        );
        ensure!(
            !has_ready_parked_slot(pool, shape, profile, new_pool, new_rev, "", "").await?,
            "empty rollout_family (strict/confidential) must never match across revisions"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_access_grant_inputs_matches_individual_reads() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 1).await?;
        let store = PgBindingStore::from_pool(db.pool.clone());

        let empty = store.access_grant_inputs(ENV, true, true).await?;
        ensure!(empty.app_ports.is_empty());
        ensure!(empty.mesh.is_none());
        ensure!(empty.identity_files.is_empty());
        ensure!(empty.tailscale.is_none());

        sqlx::query(
            "INSERT INTO environment_ports (environment_id, port, label, access) \
             VALUES ($1, 8080, 'web', 'creator'), ($1, 3000, 'app', 'creator'), \
                    ($1, 5901, 'desktop', 'creator')",
        )
        .bind(ENV)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO identity_audiences (org_id, audience, file_name, created_by) \
             VALUES ($1, 'https://bao.example', 'bao', $2)",
        )
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO environment_mesh_attachments \
                 (environment_id, org_id, network_id, node_name, attached_by_user_id) \
             VALUES ($1, $2, 'net-1', 'node-1', $3)",
        )
        .bind(ENV)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .execute(&db.pool)
        .await?;

        let disabled = store.access_grant_inputs(ENV, false, false).await?;
        ensure!(disabled.app_ports == vec![3000, 8080]);
        ensure!(disabled.mesh.is_none());
        ensure!(disabled.identity_files.is_empty());
        ensure!(disabled.tailscale.is_none());

        let full = store.access_grant_inputs(ENV, true, true).await?;
        ensure!(full.app_ports == store.app_ports(ENV).await?);
        ensure!(full.identity_files == store.identity_files(ENV).await?);
        let expected_mesh = store.mesh_attachment(ENV).await?;
        ensure!(
            full.mesh
                .as_ref()
                .map(|m| (&m.org_id, &m.network_id, &m.node_name))
                == expected_mesh
                    .as_ref()
                    .map(|m| (&m.org_id, &m.network_id, &m.node_name))
        );
        ensure!(full.tailscale.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_record_daemon_restarted_records_only_running_unleased_sandbox_and_enqueues_notice()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 1).await?;
        let store = PgBindingStore::from_pool(db.pool.clone());

        // While creating, an in-place daemon restart is not an unplanned
        // restart of a running Sandbox.
        sqlx::query("UPDATE environments SET state = 'creating' WHERE id = $1")
            .bind(ENV)
            .execute(&db.pool)
            .await?;
        ensure!(!store.record_daemon_restarted(ENV).await?);
        let (cause, notices): (Option<String>, i64) = sqlx::query_as(
            "SELECT e.restart_cause, \
                    (SELECT COUNT(*) FROM sandbox_restart_notices n WHERE n.environment_id = e.id) \
               FROM environments e WHERE e.id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(cause.is_none());
        ensure!(notices == 0);

        // Mark running and hold an active runtime-dispatch mutation lease
        // (e.g. an intentional restart/repair): must suppress recording.
        sqlx::query("UPDATE environments SET state = 'running', desired_state = 'started' WHERE id = $1")
            .bind(ENV)
            .execute(&db.pool)
            .await?;
        sqlx::query(
            "INSERT INTO organization_mutation_leases \
                 (id, organization_id, mutation_class, deadline_at, environment_id) \
             VALUES ('lease-6096', $1, 'environment_runtime_dispatch', NOW() + INTERVAL '5 minutes', $2)",
        )
        .bind(ORGANIZATION)
        .bind(ENV)
        .execute(&db.pool)
        .await?;
        ensure!(!store.record_daemon_restarted(ENV).await?);

        // Release the lease: now an in-place daemon restart records
        // `daemon_restarted`, logs the checkpoint, and enqueues the owner notice.
        sqlx::query(
            "UPDATE organization_mutation_leases \
                SET state = 'released', released_at = NOW() \
              WHERE id = 'lease-6096'",
        )
        .execute(&db.pool)
        .await?;
        ensure!(store.record_daemon_restarted(ENV).await?);

        let (error_code, error_reason, restart_cause, has_restarted_at): (
            Option<String>,
            Option<String>,
            Option<String>,
            bool,
        ) = sqlx::query_as(
            "SELECT error_code, error_reason, restart_cause, restarted_at IS NOT NULL \
               FROM environments WHERE id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(error_code.as_deref() == Some("sandbox_restarted"));
        ensure!(restart_cause.as_deref() == Some("daemon_restarted"));
        ensure!(has_restarted_at);
        ensure!(
            error_reason
                .as_deref()
                .is_some_and(|r| r.contains("after the environment daemon restarted. Running processes were lost.")),
            "unexpected error_reason: {error_reason:?}"
        );

        let log_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM environment_logs \
              WHERE environment_id = $1 \
                AND phase = 'lifecycle_checkpoint' \
                AND status = 'completed' \
                AND message = 'unplanned restart recorded (daemon_restarted)'",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(log_count == 1);

        let journal_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM environment_lifecycle_journal \
              WHERE environment_id = $1 \
                AND kind = 'checkpoint' \
                AND checkpoint = 'unplanned_restart' \
                AND reason = 'unplanned restart recorded (daemon_restarted)'",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(journal_count == 1);

        let notice_cause: String = sqlx::query_scalar(
            "SELECT cause FROM sandbox_restart_notices WHERE environment_id = $1",
        )
        .bind(ENV)
        .fetch_one(&db.pool)
        .await?;
        ensure!(notice_cause == "daemon_restarted");

        // Enqueue failure is non-blocking via savepoint: environments still updates.
        sqlx::query(
            "CREATE OR REPLACE FUNCTION fail_restart_notice_insert() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'simulated notice failure'; END; $$ LANGUAGE plpgsql",
        )
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "CREATE TRIGGER fail_restart_notice_insert_trg \
               BEFORE INSERT ON sandbox_restart_notices \
               FOR EACH ROW EXECUTE FUNCTION fail_restart_notice_insert()",
        )
        .execute(&db.pool)
        .await?;
        ensure!(store.record_daemon_restarted(ENV).await?);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_list_destroyed_leased_slots_decodes_rollout_family() -> Result<()> {
    use crate::sandbox::direct_pool::store::{
        NewWarmPoolSlot, insert_warming_slot, lease_ready_slot_in_tx, list_destroyed_leased_slots,
        promote_slot_ready, record_daemon_parked,
    };

    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 1).await?;
        let pool = &db.pool;
        let rev = "3333333333333333333333333333333333333333333333333333333333333333";
        let family = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let destroyed_env = "33333333-3333-4333-8333-333333333333";
        sqlx::query(
            "INSERT INTO environments \
             (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
              environment_operation_generation,external_cleanup_completed_at) \
             VALUES ($1,$2,$3,$4,'sandbox','destroyed','destroyed', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,1,now())",
        )
        .bind(destroyed_env)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .execute(pool)
        .await?;

        for (uid, pod, pvc, pvc_uid, env_id) in [
            (
                "30000000-0000-4000-8000-000000000001",
                "cw-dpool-destroyed-1",
                "cw-dpool-destroyed-1-ws",
                "40000000-0000-4000-8000-000000000001",
                destroyed_env,
            ),
            (
                "30000000-0000-4000-8000-000000000002",
                "cw-dpool-active-1",
                "cw-dpool-active-1-ws",
                "40000000-0000-4000-8000-000000000002",
                ENV,
            ),
        ] {
            insert_warming_slot(
                pool,
                &NewWarmPoolSlot {
                    pod_uid: uid,
                    namespace: "dev-sandboxes",
                    pod_name: pod,
                    pod_ip: "",
                    node_name: "",
                    pool_name: "cw-pool-1000m-4096mi-120gi-rev3",
                    pool_revision: rev,
                    rollout_family: family,
                    shape: "1000m-4096mi-120gi",
                    runtime_profile: "standard",
                    workspace_pvc_name: pvc,
                    workspace_pvc_uid: pvc_uid,
                    storage_layout: "filesystem",
                },
            )
            .await?;
            promote_slot_ready(pool, uid, "10.0.2.1", "").await?;
            record_daemon_parked(pool, uid).await?;
            let mut tx = pool.begin().await?;
            let leased = lease_ready_slot_in_tx(
                &mut tx,
                "1000m-4096mi-120gi",
                "standard",
                "cw-pool-1000m-4096mi-120gi-rev3",
                rev,
                family,
                "",
                env_id,
                ORGANIZATION,
            )
            .await?;
            ensure!(leased.is_some(), "expected slot to lease for {env_id}");
            tx.commit().await?;
        }

        let destroyed = list_destroyed_leased_slots(pool, "dev-sandboxes", 16).await?;
        ensure!(
            destroyed.len() == 1,
            "expected exactly 1 destroyed leased slot, got {}",
            destroyed.len()
        );
        ensure!(destroyed[0].leased_environment_id.as_deref() == Some(destroyed_env));
        ensure!(destroyed[0].rollout_family == family);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn warm_pool_lease_spreads_same_org_across_hosts_and_packs_single_host() -> anyhow::Result<()>
{
    use crate::sandbox::direct_pool::store::{
        NewWarmPoolSlot, insert_warming_slot, lease_ready_slot_in_tx, promote_slot_ready,
        record_daemon_parked,
    };

    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db, 1).await?;
        db.organization(OTHER_ORGANIZATION).await?;
        let pool = &db.pool;
        let shape = "1000m-4096mi-120gi";
        let profile = "standard";
        let pool_name = "cw-pool-1000m-4096mi-120gi-spread";
        let rev = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        // Seed a second org with active sandboxes on host-a to verify spreading is
        // strictly org-scoped (other orgs' load on host-a does not bias ORGANIZATION).
        for idx in 1..=2 {
            let env_other = format!("00000000-0000-4000-8000-00000000090{idx}");
            sqlx::query(
                "INSERT INTO environments \
                 (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
                  environment_operation_generation) \
                 VALUES ($1,$2,$3,$4,'sandbox','running','started', \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,1)",
            )
            .bind(&env_other)
            .bind(OTHER_ORGANIZATION)
            .bind(CREATOR)
            .bind(PRESET)
            .execute(pool)
            .await?;
            sqlx::query(
                "INSERT INTO sandbox_environment_backend (environment_id, namespace, node_name) \
                 VALUES ($1, 'dev-sandboxes', 'host-a')",
            )
            .bind(&env_other)
            .execute(pool)
            .await?;
        }

        // Seed 2 slots on host-b FIRST (older daemon_parked_at) and 2 slots on host-a
        // SECOND (newer daemon_parked_at) so pure LIFO would pile onto host-a.
        let slots = [
            (
                "10000000-0000-4000-8000-000000000101",
                "20000000-0000-4000-8000-000000000101",
                "cw-dpool-spread-b1",
                "host-b",
                "10.0.10.1",
                -10_i64,
            ),
            (
                "10000000-0000-4000-8000-000000000102",
                "20000000-0000-4000-8000-000000000102",
                "cw-dpool-spread-b2",
                "host-b",
                "10.0.10.2",
                -9_i64,
            ),
            (
                "10000000-0000-4000-8000-000000000103",
                "20000000-0000-4000-8000-000000000103",
                "cw-dpool-spread-a1",
                "host-a",
                "10.0.10.3",
                -2_i64,
            ),
            (
                "10000000-0000-4000-8000-000000000104",
                "20000000-0000-4000-8000-000000000104",
                "cw-dpool-spread-a2",
                "host-a",
                "10.0.10.4",
                -1_i64,
            ),
        ];
        for (pod_uid, pvc_uid, pod_name, node_name, pod_ip, offset_secs) in slots {
            insert_warming_slot(
                pool,
                &NewWarmPoolSlot {
                    pod_uid,
                    namespace: "dev-sandboxes",
                    pod_name,
                    pod_ip: "",
                    node_name: "",
                    pool_name,
                    pool_revision: rev,
                    rollout_family: "",
                    shape,
                    runtime_profile: profile,
                    workspace_pvc_name: &format!("{pod_name}-workspace"),
                    workspace_pvc_uid: pvc_uid,
                    storage_layout: "filesystem",
                },
            )
            .await?;
            ensure!(promote_slot_ready(pool, pod_uid, pod_ip, node_name).await?);
            record_daemon_parked(pool, pod_uid).await?;
            sqlx::query(
                "UPDATE warm_pool_slots \
                    SET daemon_parked_at = now() + make_interval(secs => $2::double precision) \
                  WHERE pod_uid = $1",
            )
            .bind(pod_uid)
            .bind(offset_secs)
            .execute(pool)
            .await?;
        }

        // Consecutive leases for ORGANIZATION must alternate host-a, host-b, host-a, host-b.
        let mut leased_nodes = Vec::new();
        for idx in 1..=4 {
            let env_id = format!("30000000-0000-4000-8000-00000000010{idx}");
            sqlx::query(
                "INSERT INTO environments \
                 (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
                  environment_operation_generation) \
                 VALUES ($1,$2,$3,$4,'sandbox','creating','started', \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,1)",
            )
            .bind(&env_id)
            .bind(ORGANIZATION)
            .bind(CREATOR)
            .bind(PRESET)
            .execute(pool)
            .await?;

            let mut tx = pool.begin().await?;
            let slot = lease_ready_slot_in_tx(
                &mut tx,
                shape,
                profile,
                pool_name,
                rev,
                "",
                "",
                &env_id,
                ORGANIZATION,
            )
            .await?
            .expect("expected warm slot to lease");
            sqlx::query(
                "INSERT INTO sandbox_environment_backend (environment_id, namespace, node_name) \
                 VALUES ($1, 'dev-sandboxes', NULLIF($2, ''))",
            )
            .bind(&env_id)
            .bind(&slot.node_name)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            leased_nodes.push(slot.node_name);
        }
        ensure!(
            leased_nodes == vec!["host-a", "host-b", "host-a", "host-b"],
            "expected org-spread alternation across hosts, got {leased_nodes:?}"
        );

        // Single-host packing: when only host-a has a ready slot, ORGANIZATION still leases it.
        let extra_pod = "10000000-0000-4000-8000-000000000105";
        let extra_pvc = "20000000-0000-4000-8000-000000000105";
        insert_warming_slot(
            pool,
            &NewWarmPoolSlot {
                pod_uid: extra_pod,
                namespace: "dev-sandboxes",
                pod_name: "cw-dpool-spread-a3",
                pod_ip: "",
                node_name: "",
                pool_name,
                pool_revision: rev,
                rollout_family: "",
                shape,
                runtime_profile: profile,
                workspace_pvc_name: "cw-dpool-spread-a3-workspace",
                workspace_pvc_uid: extra_pvc,
                storage_layout: "filesystem",
            },
        )
        .await?;
        ensure!(promote_slot_ready(pool, extra_pod, "10.0.10.5", "host-a").await?);
        record_daemon_parked(pool, extra_pod).await?;

        let env5 = "30000000-0000-4000-8000-000000000105";
        sqlx::query(
            "INSERT INTO environments \
             (id,org_id,created_by,preset_id,type,state,desired_state,project_spec, \
              environment_operation_generation) \
             VALUES ($1,$2,$3,$4,'sandbox','creating','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb,1)",
        )
        .bind(env5)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .execute(pool)
        .await?;
        let mut tx = pool.begin().await?;
        let packed = lease_ready_slot_in_tx(
            &mut tx,
            shape,
            profile,
            pool_name,
            rev,
            "",
            "",
            env5,
            ORGANIZATION,
        )
        .await?
        .expect("expected single-host slot to still lease when only host-a has capacity");
        tx.commit().await?;
        ensure!(packed.node_name == "host-a");
        Ok(())
    }
    .await;
    db.finish(result).await
}
