//! Windows stub for local Mesh daemon ownership (`cw mesh up/down` run in WSL2
//! via `--local` or on Linux/macOS).

use super::*;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct MeshOwnerRecord {
    pub(crate) organization_id: String,
}

pub(crate) async fn up(_paths: &ResolvePaths, _args: MeshUpArgs) -> anyhow::Result<MeshUpReport> {
    anyhow::bail!(
        "local Codewire Mesh (`cw mesh up`) requires Linux or macOS; on Windows run it in WSL2 (`wsl -- cw mesh up`)"
    )
}

pub(crate) async fn down(_paths: &ResolvePaths) -> anyhow::Result<MeshDownReport> {
    anyhow::bail!(
        "local Codewire Mesh (`cw mesh down`) requires Linux or macOS; on Windows run it in WSL2 (`wsl -- cw mesh down`)"
    )
}

pub(crate) fn validate_runtime(
    _runtime: &LocalMeshRuntime,
    _data_dir: &Path,
) -> anyhow::Result<()> {
    anyhow::bail!("local Codewire Mesh is not available on Windows")
}

pub(crate) fn validate_owner(
    _runtime: &LocalMeshRuntime,
    _owner: &LocalMeshOwnerContext,
    _data_dir: &Path,
) -> anyhow::Result<()> {
    anyhow::bail!("local Codewire Mesh is not available on Windows")
}

pub(crate) fn unresolved_start(_data_dir: &Path) -> anyhow::Result<bool> {
    Ok(false)
}
