//! A local VM's labels through its supervisor (#5804): the list filtered by
//! them, and the one change of them. A supervisor older than labels is
//! refused before anything is sent, so no filter or change is dropped.

use codewire_project::labels::{LabelChange, Labels};

use super::*;

/// The local VMs with every label in `labels`; with none, all of them.
pub(crate) async fn native_environments_labelled(
    labels: &Labels,
) -> anyhow::Result<Vec<v1::Environment>> {
    if labels.is_empty() {
        return native_environments().await;
    }
    if !native_state_exists()? {
        return Ok(Vec::new());
    }
    let mut client = native_client().await?;
    let first = client.list_labelled(labels).await;
    retry_native_rpc_after_authority_unavailable(
        first,
        || client.list_labelled(labels),
        connect_native_credential_authority,
    )
    .await
}

/// Changes a local VM's labels and returns the labels it has after.
pub(crate) async fn update_native_labels(
    name: &str,
    change: LabelChange,
) -> anyhow::Result<Labels> {
    native_boot_client()
        .await?
        .update_labels(name, change)
        .await
        .map_err(native_status)
}
