//! Single-round-trip per-environment access-grant summary lookup for
//! [`super::store::PgBindingStore`].

use sqlx::PgPool;

use super::store::{
    BindingStoreUnavailable, IdentityFileRow, MeshAttachment, WorkspaceTailscaleTarget,
    identity_file_audiences,
};

/// All per-environment inputs an access grant reads from the binding store.
#[derive(Debug, Clone, Default)]
pub struct AccessGrantInputs {
    pub app_ports: Vec<i32>,
    pub identity_files: Vec<IdentityFileRow>,
    pub mesh: Option<MeshAttachment>,
    pub tailscale: Option<WorkspaceTailscaleTarget>,
}

#[derive(Debug, sqlx::FromRow)]
struct AccessGrantSummaryRow {
    app_ports: Vec<i32>,
    mesh_org_id: Option<String>,
    mesh_network_id: Option<String>,
    mesh_node_name: Option<String>,
    has_identity_files: bool,
    has_tailscale: bool,
}

/// Fetches exposed app ports, optional Mesh attachment, and existence flags for
/// identity files and Tailscale config in one Postgres round-trip, issuing
/// follow-up reads only when an environment actually carries identity files or
/// a Tailscale attachment.
pub(super) async fn load_access_grant_inputs(
    pool: &PgPool,
    environment_id: &str,
    include_mesh: bool,
    include_identity_files: bool,
) -> Result<AccessGrantInputs, BindingStoreUnavailable> {
    let unpublished: Vec<i32> = codewire_daemon_proto::UNPUBLISHED_WORKLOAD_PORTS
        .map(i32::from)
        .to_vec();
    let summary: AccessGrantSummaryRow = sqlx::query_as(
        r#"SELECT COALESCE(
                      ARRAY(
                          SELECT DISTINCT port
                            FROM environment_ports
                           WHERE environment_id = $1
                             AND deletion_requested_at IS NULL
                             AND port BETWEEN 1 AND 65535
                             AND port <> ALL($2)
                           ORDER BY port
                      ),
                      ARRAY[]::integer[]
                  ) AS app_ports,
                  m.org_id AS mesh_org_id,
                  m.network_id AS mesh_network_id,
                  m.node_name AS mesh_node_name,
                  ($4 AND EXISTS (
                      SELECT 1
                        FROM identity_audiences a
                        JOIN environments e ON e.org_id = a.org_id
                       WHERE e.id = $1 AND a.file_name IS NOT NULL
                  )) AS has_identity_files,
                  EXISTS (
                      SELECT 1
                        FROM platform_environment_tailscale
                       WHERE environment_id = $1
                  ) AS has_tailscale
             FROM (SELECT $1::text AS env_id) AS q
             LEFT JOIN environment_mesh_attachments m
               ON $3 AND m.environment_id = q.env_id"#,
    )
    .bind(environment_id)
    .bind(unpublished)
    .bind(include_mesh)
    .bind(include_identity_files)
    .fetch_one(pool)
    .await
    .map_err(|error| {
        tracing::warn!(error = %error, "workspace binding access grant summary failed");
        BindingStoreUnavailable
    })?;
    let mesh = summary
        .mesh_org_id
        .zip(summary.mesh_network_id)
        .zip(summary.mesh_node_name)
        .map(|((org_id, network_id), node_name)| MeshAttachment {
            org_id,
            network_id,
            node_name,
        });
    let (identity_files, tailscale) = tokio::try_join!(
        async {
            if summary.has_identity_files {
                identity_file_audiences(pool, environment_id)
                    .await
                    .map_err(|error| {
                        tracing::warn!(error = %error, "workspace binding identity file lookup failed");
                        BindingStoreUnavailable
                    })
            } else {
                Ok(Vec::new())
            }
        },
        async {
            if summary.has_tailscale {
                crate::tailscale_connections::workspace_tailscale_target(pool, environment_id)
                    .await
                    .map_err(|error| {
                        tracing::warn!(error = %error, "workspace tailscale target lookup failed");
                        BindingStoreUnavailable
                    })
            } else {
                Ok(None)
            }
        },
    )?;
    Ok(AccessGrantInputs {
        app_ports: summary.app_ports,
        identity_files,
        mesh,
        tailscale,
    })
}
