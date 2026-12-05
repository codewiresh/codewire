//! Clears stale transient scheduling errors (`no_capacity`, `node_maintenance`)
//! from stopped sandboxes once they have aged out or once all cluster nodes are
//! Ready and schedulable again (#6994).

use std::time::Duration;

use k8s_openapi::api::core::v1::Node;
use kube::{Api, api::ListParams};
use sqlx::PgPool;

use crate::lifecycle::{
    NO_CAPACITY_ERROR_CODE, NODE_MAINTENANCE_ERROR_CODE, TRANSIENT_SCHEDULING_ERROR_TTL,
};
use crate::worker::WorkerContext;

/// Taints that indicate a node is undergoing maintenance, rebooting, or
/// otherwise temporarily unavailable for scheduling.
const UNAVAILABLE_NODE_TAINTS: [&str; 5] = [
    "node.kubernetes.io/unschedulable",
    "node.kubernetes.io/not-ready",
    "node.kubernetes.io/unreachable",
    "node.kubernetes.io/out-of-service",
    "node.codewire.sh/maintenance",
];

/// Runs on each reconciler tick: expires aged-out transient scheduling notices
/// on stopped sandboxes, and clears `node_maintenance` notices early once all
/// cluster nodes are Ready and schedulable again.
pub(super) async fn clear_stale_transient_scheduling_errors(ctx: &WorkerContext) {
    match clear_aged_out_transient_scheduling_errors(&ctx.pool, TRANSIENT_SCHEDULING_ERROR_TTL)
        .await
    {
        Ok(0) => {}
        Ok(cleared) => {
            tracing::info!(
                cleared,
                "reconciler: cleared aged-out transient scheduling errors on stopped sandboxes"
            );
        }
        Err(error) => {
            tracing::warn!(
                error = %error,
                "reconciler: failed to clear aged-out transient scheduling errors"
            );
        }
    }

    let Some(kube) = ctx.kube.as_ref() else {
        return;
    };
    let has_maintenance_errors: bool = match sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM environments
            WHERE state = 'stopped'
              AND desired_state = 'stopped'
              AND error_code = $1
        )",
    )
    .bind(NODE_MAINTENANCE_ERROR_CODE)
    .fetch_one(&ctx.pool)
    .await
    {
        Ok(exists) => exists,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "reconciler: failed to check stopped sandboxes for node_maintenance errors"
            );
            return;
        }
    };
    if !has_maintenance_errors {
        return;
    }

    let nodes: Api<Node> = Api::all(kube.clone());
    let list = match nodes.list(&ListParams::default()).await {
        Ok(list) => list,
        Err(error) => {
            tracing::debug!(
                error = %error,
                "reconciler: could not list nodes to check maintenance recovery"
            );
            return;
        }
    };
    if !all_nodes_schedulable_and_ready(&list.items) {
        return;
    }

    match clear_recovered_node_maintenance_errors(&ctx.pool).await {
        Ok(0) => {}
        Ok(cleared) => {
            tracing::info!(
                cleared,
                "reconciler: cleared node_maintenance errors after nodes recovered"
            );
        }
        Err(error) => {
            tracing::warn!(
                error = %error,
                "reconciler: failed to clear recovered node_maintenance errors"
            );
        }
    }
}

/// Clears `no_capacity` and `node_maintenance` from stopped sandboxes whose
/// refusal has aged past `ttl`. Does not bump `state_changed_at`, so "Last
/// event" stays accurate while the `environments_live_changes` trigger notifies
/// open dashboard views of the cleared `error_reason`.
pub(crate) async fn clear_aged_out_transient_scheduling_errors(
    pool: &PgPool,
    ttl: Duration,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        r#"UPDATE environments
              SET error_code = NULL,
                  error_reason = NULL
            WHERE state = 'stopped'
              AND desired_state = 'stopped'
              AND error_code IN ($1, $2)
              AND GREATEST(COALESCE(stopped_at, state_changed_at), state_changed_at)
                  < NOW() - make_interval(secs => $3)"#,
    )
    .bind(NO_CAPACITY_ERROR_CODE)
    .bind(NODE_MAINTENANCE_ERROR_CODE)
    .bind(ttl.as_secs_f64())
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Clears `node_maintenance` from stopped sandboxes once cluster nodes are
/// healthy and schedulable again.
pub(crate) async fn clear_recovered_node_maintenance_errors(
    pool: &PgPool,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        r#"UPDATE environments
              SET error_code = NULL,
                  error_reason = NULL
            WHERE state = 'stopped'
              AND desired_state = 'stopped'
              AND error_code = $1"#,
    )
    .bind(NODE_MAINTENANCE_ERROR_CODE)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Returns `true` when `nodes` is non-empty and every node is `Ready=True`,
/// uncordoned, and free of maintenance/NotReady/unreachable taints.
/// Control-plane role taints do not make a node unhealthy.
pub(crate) fn all_nodes_schedulable_and_ready(nodes: &[Node]) -> bool {
    !nodes.is_empty() && nodes.iter().all(is_node_schedulable_and_ready)
}

fn is_node_schedulable_and_ready(node: &Node) -> bool {
    if node
        .spec
        .as_ref()
        .and_then(|spec| spec.unschedulable)
        .unwrap_or(false)
    {
        return false;
    }
    let has_unavailable_taint = node
        .spec
        .as_ref()
        .and_then(|spec| spec.taints.as_deref())
        .into_iter()
        .flatten()
        .any(|taint| UNAVAILABLE_NODE_TAINTS.contains(&taint.key.as_str()));
    if has_unavailable_taint {
        return false;
    }
    node.status
        .as_ref()
        .and_then(|status| status.conditions.as_deref())
        .into_iter()
        .flatten()
        .any(|condition| condition.type_ == "Ready" && condition.status == "True")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn node(ready: &str, unschedulable: Option<bool>, taints: &[&str]) -> Node {
        let taints: Vec<_> = taints
            .iter()
            .map(|key| json!({ "key": key, "effect": "NoSchedule" }))
            .collect();
        serde_json::from_value(json!({
            "metadata": { "name": "node-a" },
            "spec": {
                "unschedulable": unschedulable,
                "taints": taints,
            },
            "status": {
                "conditions": [{ "type": "Ready", "status": ready }],
            },
        }))
        .expect("valid test node")
    }

    #[test]
    fn node_recovery_requires_every_node_ready_and_schedulable() {
        assert!(!all_nodes_schedulable_and_ready(&[]));
        let healthy = node("True", None, &[]);
        let control_plane = node(
            "True",
            Some(false),
            &["node-role.kubernetes.io/control-plane"],
        );
        assert!(all_nodes_schedulable_and_ready(&[
            healthy.clone(),
            control_plane.clone(),
        ]));

        for unavailable in [
            node("False", None, &[]),
            node("Unknown", None, &[]),
            node("True", Some(true), &[]),
            node("True", None, &["node.kubernetes.io/unschedulable"]),
            node("True", None, &["node.kubernetes.io/not-ready"]),
            node("True", None, &["node.kubernetes.io/unreachable"]),
            node("True", None, &["node.kubernetes.io/out-of-service"]),
            node("True", None, &["node.codewire.sh/maintenance"]),
        ] {
            assert!(
                !all_nodes_schedulable_and_ready(&[healthy.clone(), unavailable]),
                "unavailable node must block node_maintenance recovery clearing"
            );
        }
    }
}
