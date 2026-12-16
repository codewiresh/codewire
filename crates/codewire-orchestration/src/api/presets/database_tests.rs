use super::*;
use sqlx::postgres::PgPoolOptions;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_preset_source_and_runtime_projection_commit_atomically() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("user_preset_atomic_{suffix}");
    let org_id = format!("org_preset_atomic_{suffix}");
    let function_name = format!("cw_fail_preset_projection_{suffix}");
    let trigger_name = format!("cw_fail_preset_projection_{suffix}");
    let failing_image = format!("ghcr.io/example/failing-{suffix}:1");
    let original_image = format!("ghcr.io/example/original-{suffix}:1");

    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{user_id}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind(format!("Preset atomic {suffix}"))
        .bind(format!("preset-atomic-{suffix}"))
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"CREATE FUNCTION {function_name}() RETURNS trigger
           LANGUAGE plpgsql AS $function$
           BEGIN
               IF NEW.image_ref = '{failing_image}' THEN
                   RAISE EXCEPTION 'synthetic preset projection failure';
               END IF;
               RETURN NEW;
           END
           $function$"#,
    )))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"CREATE TRIGGER {trigger_name}
           BEFORE INSERT OR UPDATE ON sandbox_template_config
           FOR EACH ROW EXECUTE FUNCTION {function_name}()"#,
    )))
    .execute(&pool)
    .await
    .unwrap();

    let failing_spec = codewire_project::ProjectSpec {
        image: failing_image.clone(),
        ..Default::default()
    };
    let failing_body = CreatePresetBody {
        name: "Must roll back".to_owned(),
        project_spec: failing_spec.clone(),
        ..Default::default()
    };
    let serialized_failing = serde_json::to_value(&failing_spec).unwrap();
    let insert_error = insert_preset_db(
        &pool,
        &org_id,
        &failing_body.name,
        &failing_body,
        &serialized_failing,
    )
    .await
    .expect_err("projection failure must abort preset creation");
    let failed_insert_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM environment_presets WHERE org_id = $1 AND name = $2",
    )
    .bind(&org_id)
    .bind(&failing_body.name)
    .fetch_one(&pool)
    .await
    .unwrap();

    let original_spec = codewire_project::ProjectSpec {
        image: original_image.clone(),
        ..Default::default()
    };
    let original_body = CreatePresetBody {
        name: "Original".to_owned(),
        project_spec: original_spec.clone(),
        ..Default::default()
    };
    let original_json = serde_json::to_value(&original_spec).unwrap();
    let preset_id = insert_preset_db(
        &pool,
        &org_id,
        &original_body.name,
        &original_body,
        &original_json,
    )
    .await
    .unwrap();
    let update_error = update_preset_db(
        &pool,
        &preset_id,
        &UpdatePresetBody {
            name: Some("Must also roll back".to_owned()),
            project_spec: Some(failing_spec),
            ..Default::default()
        },
    )
    .await
    .expect_err("projection failure must abort preset update");
    let stored: (String, serde_json::Value, String) = sqlx::query_as(
        r#"SELECT ep.name, ep.project_spec, stc.image_ref
           FROM environment_presets ep
           JOIN sandbox_template_config stc ON stc.preset_id = ep.id
           WHERE ep.id = $1"#,
    )
    .bind(&preset_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER {trigger_name} ON sandbox_template_config",
    )))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP FUNCTION {function_name}()"
    )))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM environment_presets WHERE id = $1")
        .bind(&preset_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();

    assert!(
        insert_error
            .to_string()
            .contains("synthetic preset projection failure")
    );
    assert_eq!(failed_insert_count, 0);
    assert!(
        update_error
            .to_string()
            .contains("synthetic preset projection failure")
    );
    assert_eq!(stored.0, "Original");
    assert_eq!(stored.1, original_json);
    assert_eq!(stored.2, original_image);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_preset_listing_and_lookup_exclude_auto_saved_rows() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("user_preset_filter_{suffix}");
    let org_id = format!("org_preset_filter_{suffix}");
    let other_org_id = format!("org_preset_other_{suffix}");
    let auto_id = format!("preset_auto_{suffix}");
    let official_id = format!("preset_official_{suffix}");
    let other_org_preset_id = format!("preset_other_{suffix}");
    let auto_image = format!("ghcr.io/example/auto-{suffix}:1");
    let deliberate_image = format!("ghcr.io/example/deliberate-{suffix}:1");
    let official_image = format!("ghcr.io/example/official-{suffix}:1");

    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{user_id}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
    for (id, slug) in [
        (&org_id, format!("preset-filter-{suffix}")),
        (&other_org_id, format!("preset-other-{suffix}")),
    ] {
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(format!("Preset filter {id}"))
        .bind(slug)
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Deliberately saved org preset (auto_image_ref IS NULL).
    let deliberate_spec = codewire_project::ProjectSpec {
        image: deliberate_image,
        ..Default::default()
    };
    let deliberate_body = CreatePresetBody {
        name: "Deliberate Preset".to_owned(),
        slug: format!("deliberate-{suffix}"),
        project_spec: deliberate_spec.clone(),
        ..Default::default()
    };
    let deliberate_id = insert_preset_db(
        &pool,
        &org_id,
        &deliberate_body.name,
        &deliberate_body,
        &serde_json::to_value(&deliberate_spec).unwrap(),
    )
    .await
    .unwrap();

    // System default official preset (official = true, org_id IS NULL, auto_image_ref IS NULL).
    let official_spec = serde_json::to_value(codewire_project::ProjectSpec {
        image: official_image,
        ..Default::default()
    })
    .unwrap();
    sqlx::query(
        r#"INSERT INTO environment_presets (id, org_id, name, slug, official, project_spec)
           VALUES ($1, NULL, 'System Default', $2, true, $3)"#,
    )
    .bind(&official_id)
    .bind(format!("official-{suffix}"))
    .bind(&official_spec)
    .execute(&pool)
    .await
    .unwrap();

    // Historical auto-saved org preset (auto_image_ref IS NOT NULL).
    let auto_spec = serde_json::to_value(codewire_project::ProjectSpec {
        image: auto_image.clone(),
        ..Default::default()
    })
    .unwrap();
    sqlx::query(
        r#"INSERT INTO environment_presets
              (id, org_id, name, slug, official, project_spec, auto_image_ref)
           VALUES ($1, $2, 'auto-saved-img', $3, false, $4, $5)"#,
    )
    .bind(&auto_id)
    .bind(&org_id)
    .bind(format!("auto-{suffix}"))
    .bind(&auto_spec)
    .bind(&auto_image)
    .execute(&pool)
    .await
    .unwrap();

    // Another organization's deliberate preset must never leak into org_id's list.
    sqlx::query(
        r#"INSERT INTO environment_presets (id, org_id, name, slug, official, project_spec)
           VALUES ($1, $2, 'Other Org Preset', $3, false, $4)"#,
    )
    .bind(&other_org_preset_id)
    .bind(&other_org_id)
    .bind(format!("other-{suffix}"))
    .bind(&official_spec)
    .execute(&pool)
    .await
    .unwrap();

    let listed = list_presets(&pool, &org_id).await.unwrap();
    let listed_ids: Vec<&str> = listed.iter().map(|preset| preset.id.as_str()).collect();
    let wire_deliberate = get_preset_wire(&pool, &deliberate_id).await;
    let wire_official = get_preset_wire(&pool, &official_id).await;
    let wire_auto = get_preset_wire(&pool, &auto_id).await;

    let mut conn = pool.acquire().await.unwrap();
    let automation_auto =
        super::super::automations::load_visible_preset_spec_for_test(&mut conn, &org_id, &auto_id)
            .await;
    let automation_deliberate = super::super::automations::load_visible_preset_spec_for_test(
        &mut conn,
        &org_id,
        &deliberate_id,
    )
    .await;
    drop(conn);

    for id in [&deliberate_id, &official_id, &auto_id, &other_org_preset_id] {
        sqlx::query("DELETE FROM environment_presets WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    for id in [&org_id, &other_org_id] {
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();

    assert!(listed_ids.contains(&deliberate_id.as_str()));
    assert!(listed_ids.contains(&official_id.as_str()));
    assert!(!listed_ids.contains(&auto_id.as_str()));
    assert!(!listed_ids.contains(&other_org_preset_id.as_str()));
    assert!(wire_deliberate.is_ok());
    assert!(wire_official.is_ok());
    assert!(wire_auto.is_err());
    assert!(automation_deliberate.is_ok());
    assert!(matches!(
        automation_auto,
        Err(AppError::Coded {
            status: StatusCode::NOT_FOUND,
            code: "preset_not_found",
            ..
        })
    ));
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_preset_deletion_blocks_until_external_cleanup_completes() {
    let database_url =
        std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("user_preset_cleanup_{suffix}");
    let org_id = format!("org_preset_cleanup_{suffix}");
    let uncleaned_env_id = format!("env_uncleaned_{suffix}");
    let active_env_id = format!("env_active_{suffix}");

    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(format!("{user_id}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)")
        .bind(&org_id)
        .bind(format!("Preset cleanup {suffix}"))
        .bind(format!("preset-cleanup-{suffix}"))
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();

    let spec = codewire_project::ProjectSpec {
        image: format!("ghcr.io/example/cleanup-{suffix}:1"),
        ..Default::default()
    };
    let spec_json = serde_json::to_value(&spec).unwrap();
    let cleanup_preset_id = insert_preset_db(
        &pool,
        &org_id,
        "Cleanup Preset",
        &CreatePresetBody {
            name: "Cleanup Preset".to_owned(),
            project_spec: spec.clone(),
            ..Default::default()
        },
        &spec_json,
    )
    .await
    .unwrap();
    let active_preset_id = insert_preset_db(
        &pool,
        &org_id,
        "Active Preset",
        &CreatePresetBody {
            name: "Active Preset".to_owned(),
            project_spec: spec,
            ..Default::default()
        },
        &spec_json,
    )
    .await
    .unwrap();

    // 1. Historical destroyed environment lacking external_cleanup_completed_at
    //    plus CPV lifecycle metadata must block deletion and survive intact.
    sqlx::query(
        r#"INSERT INTO environments
              (id, org_id, created_by, type, preset_id, state, desired_state,
               isolation_tier, external_cleanup_completed_at, project_spec)
           VALUES ($1, $2, $3, 'sandbox', $4, 'destroyed', 'destroyed',
                   'confidential', NULL, $5)"#,
    )
    .bind(&uncleaned_env_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&cleanup_preset_id)
    .bind(&spec_json)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO confidential_storage_keys
              (environment_id, kbs_uri, openbao_path, state)
           VALUES ($1, $2, $3, 'deleting')"#,
    )
    .bind(&uncleaned_env_id)
    .bind(format!(
        "kbs:///default/codewire-workspace-luks/{uncleaned_env_id}"
    ))
    .bind(format!("confidential-storage/{uncleaned_env_id}"))
    .execute(&pool)
    .await
    .unwrap();

    let uncleaned_err = delete_preset_fenced(&pool, &org_id, &cleanup_preset_id)
        .await
        .expect_err("destroyed environment without cleanup proof must block preset deletion");
    assert!(matches!(
        uncleaned_err,
        AppError::Coded {
            status: StatusCode::CONFLICT,
            code: "preset_in_use",
            ..
        }
    ));
    let env_survived: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM environments WHERE id = $1")
        .bind(&uncleaned_env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let cpv_survived: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confidential_storage_keys WHERE environment_id = $1",
    )
    .bind(&uncleaned_env_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let preset_survived: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM environment_presets WHERE id = $1")
            .bind(&cleanup_preset_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(env_survived, 1);
    assert_eq!(cpv_survived, 1);
    assert_eq!(preset_survived, 1);

    // 2. Active environment still blocks preset deletion.
    sqlx::query(
        r#"INSERT INTO environments
              (id, org_id, created_by, type, preset_id, state, desired_state, project_spec)
           VALUES ($1, $2, $3, 'sandbox', $4, 'running', 'started', $5)"#,
    )
    .bind(&active_env_id)
    .bind(&org_id)
    .bind(&user_id)
    .bind(&active_preset_id)
    .bind(&spec_json)
    .execute(&pool)
    .await
    .unwrap();
    let active_err = delete_preset_fenced(&pool, &org_id, &active_preset_id)
        .await
        .expect_err("active environment must block preset deletion");
    assert!(matches!(
        active_err,
        AppError::Coded {
            status: StatusCode::CONFLICT,
            code: "preset_in_use",
            ..
        }
    ));

    // 3. Once external cleanup completes, preset deletion purges the
    //    destroyed environment (cascading its CPV metadata) and deletes the preset.
    sqlx::query("UPDATE environments SET external_cleanup_completed_at = NOW() WHERE id = $1")
        .bind(&uncleaned_env_id)
        .execute(&pool)
        .await
        .unwrap();
    delete_preset_fenced(&pool, &org_id, &cleanup_preset_id)
        .await
        .expect("preset deletion succeeds once external cleanup is complete");

    let env_remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM environments WHERE id = $1")
        .bind(&uncleaned_env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let cpv_remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confidential_storage_keys WHERE environment_id = $1",
    )
    .bind(&uncleaned_env_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let preset_remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM environment_presets WHERE id = $1")
            .bind(&cleanup_preset_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(env_remaining, 0);
    assert_eq!(cpv_remaining, 0);
    assert_eq!(preset_remaining, 0);

    // Clean up remaining synthetic rows.
    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(&active_env_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environment_presets WHERE id = $1")
        .bind(&active_preset_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
}
