//! Mesh network peer-access policy and summary handlers (`MeshPeerService`, #7478).

use axum::http::StatusCode;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};

use super::{parse_access_proto, to_access_proto};
use crate::api::ApiState;
use crate::api::environments::{coded, require_org_member};
use crate::api::identity;

pub async fn get_mesh_network_policy(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::GetMeshNetworkPolicyRequest,
) -> AppResult<proto::GetMeshNetworkPolicyResponse> {
    if request.org_id.trim().is_empty()
        || !crate::environment_mesh::valid_network_id(&request.network_id)
    {
        return Err(AppError::BadRequest(
            "org_id and valid network_id are required".into(),
        ));
    }
    require_org_member(&state.pool, user, &request.org_id).await?;
    let access: Option<String> = sqlx::query_scalar(
        "SELECT peer_access FROM mesh_network_policies WHERE org_id = $1 AND network_id = $2",
    )
    .bind(&request.org_id)
    .bind(&request.network_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(proto::GetMeshNetworkPolicyResponse {
        org_id: request.org_id.clone(),
        network_id: request.network_id.clone(),
        peer_access: to_access_proto(access.as_deref().unwrap_or("managed")).into(),
        ..Default::default()
    })
}

pub async fn update_mesh_network_policy(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::UpdateMeshNetworkPolicyRequest,
) -> AppResult<proto::UpdateMeshNetworkPolicyResponse> {
    if request.org_id.trim().is_empty()
        || !crate::environment_mesh::valid_network_id(&request.network_id)
    {
        return Err(AppError::BadRequest(
            "org_id and valid network_id are required".into(),
        ));
    }
    let role = codewire_server_core::org::user_org_role(&state.pool, user, &request.org_id)
        .await?
        .ok_or_else(|| {
            coded(
                StatusCode::NOT_FOUND,
                "org_not_found",
                "organization not found",
            )
        })?;
    if !identity::is_org_admin(&state.pool, user, &request.org_id, &role).await? {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "access_denied",
            "only an organization owner or admin can update Mesh network policy",
        ));
    }
    let peer_access = parse_access_proto(request.peer_access)?;
    sqlx::query(
        r#"INSERT INTO mesh_network_policies (org_id, network_id, peer_access, updated_by_user_id, updated_at)
           VALUES ($1, $2, $3, $4, NOW())
           ON CONFLICT (org_id, network_id) DO UPDATE
              SET peer_access = EXCLUDED.peer_access,
                  updated_by_user_id = EXCLUDED.updated_by_user_id,
                  updated_at = NOW()"#,
    )
    .bind(&request.org_id)
    .bind(&request.network_id)
    .bind(peer_access)
    .bind(&user.user_id)
    .execute(&state.pool)
    .await?;
    Ok(proto::UpdateMeshNetworkPolicyResponse {
        org_id: request.org_id.clone(),
        network_id: request.network_id.clone(),
        peer_access: to_access_proto(peer_access).into(),
        ..Default::default()
    })
}

#[derive(sqlx::FromRow)]
struct MeshNetworkSummaryRow {
    network_id: String,
    peer_access: String,
    attached_count: i64,
    online_count: i64,
}

pub async fn list_mesh_network_summaries(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::ListMeshNetworkSummariesRequest,
) -> AppResult<proto::ListMeshNetworkSummariesResponse> {
    if request.org_id.trim().is_empty() {
        return Err(AppError::BadRequest("org_id is required".into()));
    }
    require_org_member(&state.pool, user, &request.org_id).await?;
    let rows: Vec<MeshNetworkSummaryRow> = sqlx::query_as(
        r#"WITH active_attachments AS (
               SELECT ma.network_id,
                      COUNT(*)::bigint AS attached_count,
                      COUNT(*) FILTER (
                          WHERE e.state = 'running'
                            AND (
                                e.host_id IS NULL
                                OR (
                                    h.id IS NOT NULL
                                    AND h.revoked_at IS NULL
                                    AND h.last_seen_at > now() - make_interval(secs => $2)
                                )
                            )
                      )::bigint AS online_count
                 FROM environment_mesh_attachments ma
                 JOIN environments e ON e.id = ma.environment_id
                 LEFT JOIN hosts h ON h.id = e.host_id
                WHERE ma.org_id = $1
                  AND ma.status <> 'failed'
                  AND ma.status <> 'revoked'
                  AND e.destroyed_at IS NULL
                  AND e.deletion_requested_at IS NULL
                GROUP BY ma.network_id
           ),
           org_policies AS (
               SELECT network_id, peer_access
                 FROM mesh_network_policies
                WHERE org_id = $1
           )
           SELECT COALESCE(p.network_id, a.network_id) AS network_id,
                  COALESCE(p.peer_access, 'managed') AS peer_access,
                  COALESCE(a.attached_count, 0)::bigint AS attached_count,
                  COALESCE(a.online_count, 0)::bigint AS online_count
             FROM org_policies p
             FULL OUTER JOIN active_attachments a
               ON a.network_id = p.network_id
            ORDER BY network_id ASC"#,
    )
    .bind(&request.org_id)
    .bind(crate::api::hosts::OFFLINE_AFTER_SECS)
    .fetch_all(&state.pool)
    .await?;

    let mut local_counts = state.local_mesh_peers.network_counts(&request.org_id);
    let mut networks: Vec<proto::MeshNetworkSummary> = rows
        .into_iter()
        .map(|row| {
            let (local_attached, local_online) =
                local_counts.remove(&row.network_id).unwrap_or((0, 0));
            let attached = row.attached_count.saturating_add(local_attached).max(0);
            let online = row.online_count.saturating_add(local_online).max(0);
            proto::MeshNetworkSummary {
                network_id: row.network_id,
                peer_access: to_access_proto(&row.peer_access).into(),
                attached_count: u32::try_from(attached).unwrap_or(u32::MAX),
                online_count: u32::try_from(online).unwrap_or(u32::MAX),
                ..Default::default()
            }
        })
        .collect();
    for (network_id, (local_attached, local_online)) in local_counts {
        networks.push(proto::MeshNetworkSummary {
            network_id,
            peer_access: to_access_proto("managed").into(),
            attached_count: u32::try_from(local_attached.max(0)).unwrap_or(u32::MAX),
            online_count: u32::try_from(local_online.max(0)).unwrap_or(u32::MAX),
            ..Default::default()
        });
    }
    networks.sort_by(|a, b| a.network_id.cmp(&b.network_id));

    Ok(proto::ListMeshNetworkSummariesResponse {
        org_id: request.org_id.clone(),
        networks,
        ..Default::default()
    })
}
