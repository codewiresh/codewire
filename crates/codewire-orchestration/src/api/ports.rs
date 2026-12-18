//! Environment ports CRUD (#38 slice 4) — port of the port handlers
//! in `environment_routes.go`. DNS fan-out keeps Go's best-effort
//! `pg_notify('port_dns_events', …)` (the channel's listener story is
//! tracked in the Temporal cutover doc).

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgPool, Row};
use std::sync::atomic::{AtomicBool, Ordering};

use super::ApiState;
use super::environments::{
    EnvironmentPort, coded, coded_owned, compute_preview_url, fetch_env_summary, format_time,
    require_environment_access, require_org_member,
};
use crate::confidential_storage::require_confidential_access;

/// What refuses `port` as a preview or application port because it belongs to
/// one of the platform's own listeners in a hosted workload.
fn platform_listener_refusal(port: i32) -> Option<String> {
    u16::try_from(port)
        .ok()
        .and_then(codewire_daemon_proto::hosted_platform_listener_refusal)
}

/// What refuses `port` as a preview, a published port or a Mesh port: it is
/// the desktop's or the browser's debugging port
/// (`docs/dev/SANDBOX-DESKTOP.md`, "The reserved ports").
pub(crate) fn unpublished_port_refusal(port: i32) -> Option<&'static str> {
    u16::try_from(port)
        .ok()
        .and_then(codewire_daemon_proto::unpublished_port_refusal)
}

pub(crate) fn validate_preview_port(port: i32, label: &str, access: &str) -> AppResult<()> {
    if !(1..=65_535).contains(&port) {
        return Err(AppError::BadRequest(
            "port must be between 1 and 65535".into(),
        ));
    }
    if let Some(refusal) = platform_listener_refusal(port) {
        return Err(coded_owned(
            StatusCode::BAD_REQUEST,
            "port_reserved",
            refusal,
        ));
    }
    if let Some(refusal) = unpublished_port_refusal(port) {
        return Err(coded(StatusCode::BAD_REQUEST, "port_reserved", refusal));
    }
    let bytes = label.as_bytes();
    let edge = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    if !(2..=22).contains(&bytes.len())
        || !bytes.first().is_some_and(edge)
        || !bytes.last().is_some_and(edge)
        || !bytes.iter().all(|byte| edge(byte) || *byte == b'-')
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_port_label",
            "preview label must contain 2–22 lowercase letters, digits or hyphens and start and end with a letter or digit",
        ));
    }
    if !matches!(access, "" | "public" | "org_members" | "creator") {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_access",
            "access must be public, org_members, or creator",
        ));
    }
    Ok(())
}

pub(crate) fn validate_application_previews(spec: &codewire_project::ProjectSpec) -> AppResult<()> {
    let mut ports = std::collections::HashSet::new();
    let mut labels = std::collections::HashSet::new();
    for port in &spec.application_ports {
        validate_preview_port(i32::from(port.port), &port.label, &port.access)?;
        if !ports.insert(port.port) || !labels.insert(port.label.as_str()) {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "port_conflict",
                "application previews must use distinct internal ports and labels",
            ));
        }
    }
    Ok(())
}

trait PortDnsNotifier {
    async fn notify(&self, env_id: &str, action: &'static str) -> Result<(), sqlx::Error>;
}

struct PgPortDnsNotifier<'a>(&'a PgPool);

impl PortDnsNotifier for PgPortDnsNotifier<'_> {
    async fn notify(&self, env_id: &str, action: &'static str) -> Result<(), sqlx::Error> {
        let payload = format!(r#"{{"environment_id":"{env_id}","action":"{action}"}}"#);
        sqlx::query("SELECT pg_notify('port_dns_events', $1)")
            .bind(payload)
            .execute(self.0)
            .await?;
        Ok(())
    }
}

async fn notify_port_dns(
    notifier: &impl PortDnsNotifier,
    env_id: &str,
    action: &'static str,
) -> Result<(), sqlx::Error> {
    notifier.notify(env_id, action).await
}

async fn get_org_slug(pool: &PgPool, org_id: &str) -> String {
    sqlx::query_scalar("SELECT slug FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Mirrors `api.CreatePortBody`.
#[derive(Debug, Clone)]
pub struct CreatePortBody {
    pub port: i32,
    pub label: String,
    pub access: String,
}

pub(crate) async fn create_port_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    body: CreatePortBody,
) -> AppResult<EnvironmentPort> {
    let pool = &state.pool;
    require_org_member(pool, user, org_id).await?;
    require_environment_access(pool, user, env_id, org_id, "operator", "access denied").await?;
    let env = fetch_env_summary(pool, org_id, env_id).await?;
    require_confidential_access(
        pool,
        state.confidential_storage_flags,
        user,
        org_id,
        &env.isolation_tier,
    )
    .await?;

    validate_preview_port(body.port, &body.label, &body.access)?;

    let access = if body.access.is_empty() {
        "creator"
    } else {
        body.access.as_str()
    };
    if access != "public" && access != "org_members" && access != "creator" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_access",
            "access must be public, org_members, or creator",
        ));
    }

    let dispatch_ambiguous = AtomicBool::new(false);
    // The admitted operation outlives a dropped request, so it owns its inputs.
    let owned_access = access.to_owned();
    let owned_state = state.clone();
    let owned_org_id = org_id.to_owned();
    let created = run_environment_runtime_mutation(pool, org_id, env_id, async move {
        let (state, org_id, access) = (&owned_state, owned_org_id.as_str(), owned_access.as_str());
        let pool = &state.pool;
        let result: AppResult<EnvironmentPort> = async {
            let row = match sqlx::query(
                r#"INSERT INTO environment_ports (environment_id, port, label, access)
           VALUES ($1, $2, $3, $4)
           RETURNING id, environment_id, port, label, access, created_at"#,
            )
            .bind(&env.id)
            .bind(body.port)
            .bind(&body.label)
            .bind(access)
            .fetch_one(pool)
            .await
            {
                Ok(r) => r,
                Err(e)
                    if e.to_string().contains("duplicate key")
                        || e.to_string().contains("unique constraint") =>
                {
                    return Err(coded(
                        StatusCode::CONFLICT,
                        "port_conflict",
                        "port or label already registered for this environment",
                    ));
                }
                Err(e) => {
                    tracing::error!(error = %e, "insert port failed");
                    return Err(coded(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to register port",
                    ));
                }
            };

            let org_slug = get_org_slug(pool, org_id).await;
            let preview_base = state.regions.preview_base_domain_for(
                &env.region,
                &env.cell_id,
                &state.preview_base_domain,
            );
            let port = EnvironmentPort {
                id: row.try_get("id")?,
                environment_id: row.try_get("environment_id")?,
                port: row.try_get("port")?,
                label: row.try_get::<String, _>("label")?,
                access: row.try_get("access")?,
                preview_url: compute_preview_url(&body.label, &env.id, &org_slug, preview_base),
                created_at: format_time(row.try_get("created_at")?),
            };

            if notify_port_dns(&PgPortDnsNotifier(pool), &env.id, "create")
                .await
                .is_err()
            {
                dispatch_ambiguous.store(true, Ordering::Release);
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to dispatch port DNS creation",
                ));
            }

            Ok(port)
        }
        .await;
        match result {
            Ok(port) => Ok(port),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await;
    if created.is_ok() {
        state
            .preview_upstream
            .invalidate_environment(org_id, env_id);
        super::live::notify_preview_target_changed(&state.pool, org_id, Some(env_id)).await;
        spawn_app_ports_push(state, env_id);
    }
    created
}

pub(crate) async fn list_ports_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<Vec<EnvironmentPort>> {
    let pool = &state.pool;
    require_org_member(pool, user, org_id).await?;
    require_environment_access(pool, user, env_id, org_id, "viewer", "access denied").await?;
    let env = fetch_env_summary(pool, org_id, env_id).await?;
    require_confidential_access(
        pool,
        state.confidential_storage_flags,
        user,
        org_id,
        &env.isolation_tier,
    )
    .await?;

    let rows = sqlx::query(
        r#"SELECT id, environment_id, port, label, access, created_at
           FROM environment_ports
           WHERE environment_id = $1 AND deletion_requested_at IS NULL
           ORDER BY created_at"#,
    )
    .bind(env_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "list ports failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to list ports",
        )
    })?;

    let org_slug = get_org_slug(pool, org_id).await;
    let preview_base = state.regions.preview_base_domain_for(
        &env.region,
        &env.cell_id,
        &state.preview_base_domain,
    );
    let ports = rows
        .iter()
        .map(|r| -> Result<EnvironmentPort, sqlx::Error> {
            let label: String = r.try_get("label")?;
            Ok(EnvironmentPort {
                id: r.try_get("id")?,
                environment_id: r.try_get("environment_id")?,
                port: r.try_get("port")?,
                preview_url: compute_preview_url(&label, env_id, &org_slug, preview_base),
                label,
                access: r.try_get("access")?,
                created_at: format_time(r.try_get("created_at")?),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ports)
}

pub(crate) async fn delete_port_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    port_id: &str,
) -> AppResult<()> {
    let pool = &state.pool;
    require_org_member(pool, user, org_id).await?;
    require_environment_access(
        pool,
        user,
        env_id,
        org_id,
        "owner",
        "only environment owners can delete ports",
    )
    .await?;
    let env = fetch_env_summary(pool, org_id, env_id).await?;
    require_confidential_access(
        pool,
        state.confidential_storage_flags,
        user,
        org_id,
        &env.isolation_tier,
    )
    .await?;

    let dispatch_ambiguous = AtomicBool::new(false);
    // The admitted operation outlives a dropped request, so it owns its inputs.
    let owned_pool = pool.clone();
    let owned_env_id = env_id.to_owned();
    let owned_port_id = port_id.to_owned();
    let deleted = run_environment_runtime_mutation(pool, org_id, env_id, async move {
        let (pool, env_id, port_id) = (&owned_pool, owned_env_id.as_str(), owned_port_id.as_str());
        let result: AppResult<()> = async {
            let result = sqlx::query(
                r#"UPDATE environment_ports
           SET deletion_requested_at = COALESCE(deletion_requested_at, NOW())
           WHERE id = $1 AND environment_id = $2
             AND deletion_requested_at IS NULL"#,
            )
            .bind(port_id)
            .bind(env_id)
            .execute(pool)
            .await
            .map_err(|_| {
                coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to delete port",
                )
            })?;
            if result.rows_affected() == 0 {
                return Err(coded(
                    StatusCode::NOT_FOUND,
                    "port_not_found",
                    "port not found",
                ));
            }

            let pending_dns: bool = sqlx::query_scalar(
                "SELECT dns_record_id IS NOT NULL FROM environment_ports WHERE id = $1",
            )
            .bind(port_id)
            .fetch_one(pool)
            .await?;
            if !pending_dns {
                sqlx::query(
            "DELETE FROM environment_ports WHERE id = $1 AND deletion_requested_at IS NOT NULL",
        )
        .bind(port_id)
        .execute(pool)
        .await?;
                return Ok(());
            }

            if notify_port_dns(&PgPortDnsNotifier(pool), env_id, "delete")
                .await
                .is_err()
            {
                dispatch_ambiguous.store(true, Ordering::Release);
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to dispatch port DNS deletion",
                ));
            }

            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(()),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await;
    if deleted.is_ok() {
        state
            .preview_upstream
            .invalidate_environment(org_id, env_id);
        super::live::notify_preview_target_changed(&state.pool, org_id, Some(env_id)).await;
        spawn_app_ports_push(state, env_id);
    }
    deleted
}

/// After an expose or unexpose commits, tell the environment's daemon its
/// application ports, without holding the request (#2460).
fn spawn_app_ports_push(state: &ApiState, env_id: &str) {
    let pool = state.pool.clone();
    let runtime = state.runtime.clone();
    let session_secret = state.session_secret.clone();
    let endpoints = state.environment_daemon_endpoints.clone();
    let env_id = env_id.to_owned();
    tokio::spawn(async move {
        super::environment_daemon::push_environment_app_ports(
            &pool,
            runtime.as_deref(),
            &session_secret,
            Some(&endpoints),
            &env_id,
        )
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn shared_preview_validation_preserves_database_labels_and_access_defaults() {
        for label in ["web", "9web", "a0", "9-9"] {
            for access in ["", "creator", "org_members", "public"] {
                validate_preview_port(3000, label, access).unwrap();
            }
        }
        for (port, label, access) in [
            (0, "web", "creator"),
            (65536, "web", "creator"),
            (2222, "web", "creator"),
            (3000, "", "creator"),
            (3000, "x", "creator"),
            (3000, "Web", "creator"),
            (3000, "-web", "creator"),
            (3000, "web-", "creator"),
            (3000, "web/x", "creator"),
            (3000, "web", "private"),
        ] {
            assert!(validate_preview_port(port, label, access).is_err());
        }
        assert!(validate_preview_port(3000, &"a".repeat(23), "creator").is_err());
        // Platform listeners are reserved; their neighbours are ordinary.
        for (port, expected) in [
            (
                i32::from(codewire_daemon_proto::CREDENTIAL_BRIDGE_LOOPBACK_PORT),
                "port 38081 is the credential bridge, which belongs to the platform",
            ),
            (
                i32::from(codewire_daemon_proto::WORKSPACE_SSH_PORT),
                "port 2222 is the workspace SSH server, which belongs to the platform",
            ),
            (
                i32::from(codewire_daemon_proto::WORKSPACE_DAEMON_PORT),
                "port 7777 is the workspace daemon, which belongs to the platform",
            ),
        ] {
            let err = validate_preview_port(port, "web", "creator").unwrap_err();
            let AppError::Coded {
                status,
                code,
                detail,
            } = err
            else {
                panic!("platform listener refusal must be coded: {err:?}");
            };
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(code, "port_reserved");
            assert_eq!(detail, expected);

            let spec = codewire_project::ProjectSpec {
                application_ports: vec![codewire_project::ApplicationPort {
                    port: u16::try_from(port).unwrap(),
                    label: "web".into(),
                    access: "creator".into(),
                }],
                ..Default::default()
            };
            assert!(validate_application_previews(&spec).is_err());
        }
        for ordinary in [2221, 2223, 7776, 7778, 38_080, 38_082] {
            validate_preview_port(ordinary, "web", "creator").unwrap();
        }
    }

    #[test]
    fn the_desktop_port_is_never_published_and_the_refusal_names_the_way_in() {
        let refused = validate_preview_port(5901, "desktop", "creator").unwrap_err();
        let AppError::Coded {
            status,
            code,
            detail,
        } = refused
        else {
            panic!("the desktop port's refusal is coded: {refused:?}");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "port_reserved");
        assert!(detail.contains("SSH local forward"), "{detail}");
        // The displays beside it are ordinary ports.
        validate_preview_port(5900, "vnc-a", "creator").unwrap();
        validate_preview_port(5902, "vnc-b", "creator").unwrap();

        // The browser's debugging port is refused the same way, in its own
        // words, and its neighbours are ordinary too.
        let refused = validate_preview_port(9222, "devtools", "creator").unwrap_err();
        let AppError::Coded { code, detail, .. } = refused else {
            panic!("the debugging port's refusal is coded: {refused:?}");
        };
        assert_eq!(code, "port_reserved");
        assert!(detail.contains("9222"), "{detail}");
        assert!(detail.contains("no authentication"), "{detail}");
        validate_preview_port(9221, "debug-a", "creator").unwrap();
        validate_preview_port(9223, "debug-b", "creator").unwrap();

        let spec = codewire_project::ProjectSpec {
            application_ports: vec![codewire_project::ApplicationPort {
                port: 5901,
                label: "desktop".into(),
                access: "creator".into(),
            }],
            ..Default::default()
        };
        assert!(validate_application_previews(&spec).is_err());
    }

    #[test]
    fn effective_platform_previews_reject_duplicate_labels_ports_and_unsupported_access() {
        let mut spec = codewire_project::ProjectSpec {
            application_ports: vec![
                codewire_project::ApplicationPort {
                    port: 3000,
                    label: "web".into(),
                    access: String::new(),
                },
                codewire_project::ApplicationPort {
                    port: 8080,
                    label: "api".into(),
                    access: "org_members".into(),
                },
            ],
            ..Default::default()
        };
        validate_application_previews(&spec).unwrap();
        spec.application_ports[1].label = "web".into();
        assert!(validate_application_previews(&spec).is_err());
        spec.application_ports[1].label = "api".into();
        spec.application_ports[1].port = 3000;
        assert!(validate_application_previews(&spec).is_err());
        spec.application_ports[1].port = 8080;
        spec.application_ports[1].access = "private".into();
        assert!(validate_application_previews(&spec).is_err());
    }

    #[derive(Default)]
    struct RecordingNotifier(Mutex<Vec<(String, &'static str)>>);

    impl PortDnsNotifier for RecordingNotifier {
        async fn notify(&self, env_id: &str, action: &'static str) -> Result<(), sqlx::Error> {
            self.0.lock().unwrap().push((env_id.to_owned(), action));
            Ok(())
        }
    }

    #[tokio::test]
    async fn port_dns_notifications_keep_create_and_delete_actions() {
        let notifier = RecordingNotifier::default();

        notify_port_dns(&notifier, "env_port_contract", "create")
            .await
            .unwrap();
        notify_port_dns(&notifier, "env_port_contract", "delete")
            .await
            .unwrap();

        assert_eq!(
            *notifier.0.lock().unwrap(),
            vec![
                ("env_port_contract".to_owned(), "create"),
                ("env_port_contract".to_owned(), "delete"),
            ]
        );
    }
}
