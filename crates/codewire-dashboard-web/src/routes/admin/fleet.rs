//! `/admin/fleet/`: at-a-glance VM & Node Health command center for platform
//! admins. Reads live cluster capacity from `AdminService.GetClusterCapacity`
//! and surfaces VM density, CPU/RAM/overcommit, NVMe/PSI/canary/Cilium/egress
//! health, and headroom without polling.

use axum::{
    extract::{Query, State},
    http::HeaderMap,
    response::Response,
};
use serde::Deserialize;

use super::{admin_connect_error, admin_context};
use crate::{
    admin_connect::fleet, response::render_page, state::AppState, templates::AdminFleetTemplate,
};

const FLEET_PATH: &str = "/admin/fleet/";

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct FleetQuery {
    #[serde(default)]
    org: String,
}

pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    Query(query): Query<FleetQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = FLEET_PATH.to_owned();
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let view = match fleet::fleet_health(&state, cookie).await {
        Ok(view) => view,
        Err(error) => return admin_connect_error(error, &continuation, &headers),
    };
    render_page(AdminFleetTemplate {
        view: &dashboard,
        fleet: &view,
    })
}
