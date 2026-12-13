//! Host-side credentialed `MeshPeerService` bridge (`cw __native-mesh-peer-bridge`)
//! entrypoint for Mesh-attached local microVMs (#7478).
//!
//! Resolves the owner's platform OAuth `RefreshingTokenProvider` (or standalone
//! local `cw_` token) strictly in host memory outside `Supervisor`'s
//! credential-free domain, then hands the live `CodewireClient` to
//! [`codewire_local_vmm::mesh_peer_bridge::serve_mesh_peer_bridge`].

use anyhow::Context as _;
use codewire_client::CodewireClient;
use codewire_local_vmm::mesh_ingress::{MeshAttachment, MeshEnrollmentAuthSource};
use codewire_local_vmm::mesh_peer_bridge::{fetch_guest_attachment, serve_mesh_peer_bridge};
use uuid::Uuid;

use super::{
    NativeMeshPeerBridgeArgs, absolute_auth_root_argument, canonical_private_auth_root,
    validate_private_auth_file,
};
use crate::config::{self, ResolvePaths, ResolvedPlatformConfig};

pub(crate) async fn run_native_mesh_peer_bridge(
    args: NativeMeshPeerBridgeArgs,
) -> anyhow::Result<()> {
    let environment_id = Uuid::parse_str(&args.environment_id)
        .context("native Mesh peer bridge environment ID is invalid")?;
    if environment_id.is_nil() || args.generation == 0 {
        anyhow::bail!("native Mesh peer bridge identity is invalid");
    }
    if !args.bridge_socket.is_absolute() || !args.guest_socket.is_absolute() {
        anyhow::bail!("native Mesh peer bridge socket paths must be absolute");
    }
    let paths = ResolvePaths {
        mesh_data_dir: absolute_auth_root_argument(args.mesh_data_dir)?,
        platform_config_dir: absolute_auth_root_argument(args.platform_config_dir)?,
    };

    let attachment = fetch_guest_attachment(&args.guest_socket)
        .await
        .context("read local VM Mesh attachment")?;
    attachment
        .validate()
        .context("validate local VM Mesh attachment")?;
    let client = resolve_bridge_client(&paths, &attachment)?;

    serve_mesh_peer_bridge(
        environment_id,
        args.generation,
        attachment,
        client,
        args.bridge_socket,
        args.guest_socket,
        bridge_shutdown_signal(),
    )
    .await
    .context("run native local VM Mesh peer bridge")
}

pub(crate) fn resolve_bridge_client(
    paths: &ResolvePaths,
    attachment: &MeshAttachment,
) -> anyhow::Result<CodewireClient> {
    let resolved = match attachment.auth_source {
        MeshEnrollmentAuthSource::StandaloneLocal => {
            let mesh_data_dir = canonical_private_auth_root(paths.mesh_data_dir.clone())
                .map_err(|()| anyhow::anyhow!("local Mesh auth root is not private"))?;
            let config_path = mesh_data_dir.join("config.toml");
            validate_private_auth_file(&config_path)
                .map_err(|()| anyhow::anyhow!("local Mesh config file is not private"))?;
            let mut mesh = config::load_mesh_config(&mesh_data_dir)?;
            let identity = mesh
                .local_identity
                .take()
                .context("local Mesh identity is missing")?;
            let token = mesh
                .mesh_auth_token
                .take()
                .context("local Mesh auth token is missing")?;
            let saved_url = mesh.mesh_url.take().context("local Mesh URL is missing")?;
            if !config::same_mesh_url(&saved_url, &attachment.mesh_url)
                || identity.organization_id != attachment.organization_id
                || identity.api_key != token
                || !identity.api_key.starts_with("cw_")
            {
                anyhow::bail!("local Mesh configuration does not match attachment");
            }
            ResolvedPlatformConfig::static_token(
                attachment.mesh_url.clone(),
                token,
                true,
                Some(attachment.organization_id.clone()),
            )
        }
        MeshEnrollmentAuthSource::HostedCurrent => {
            let root = canonical_private_auth_root(paths.platform_config_dir.clone())
                .map_err(|()| anyhow::anyhow!("platform config root is not private"))?;
            let slot = config::servers::resolve_hosted_mesh_server_dir(
                &root,
                &attachment.mesh_url,
                &attachment.organization_id,
            )?;
            let platform_dir = canonical_private_auth_root(slot)
                .map_err(|()| anyhow::anyhow!("platform server directory is not private"))?;
            let config_path = platform_dir.join("config.json");
            let credentials_path = config::oauth_credentials_path(&platform_dir);
            validate_private_auth_file(&config_path)
                .map_err(|()| anyhow::anyhow!("platform config file is not private"))?;
            validate_private_auth_file(&credentials_path)
                .map_err(|()| anyhow::anyhow!("platform OAuth credentials file is not private"))?;
            let platform = config::load_platform_config(&platform_dir)?;
            let hosted = config::derive_hosted_mesh_url_for_server(&platform.server_url)
                .context("saved platform server has no hosted Mesh URL")?;
            if !config::same_mesh_url(&hosted, &attachment.mesh_url)
                || platform.default_org.trim() != attachment.organization_id
            {
                anyhow::bail!("saved platform login does not match local VM Mesh attachment");
            }
            let deployment_ca = platform
                .deployment_ca
                .as_ref()
                .map(|pinned| config::load_deployment_ca(&platform_dir, pinned))
                .transpose()?;
            ResolvedPlatformConfig::oauth_credentials(
                platform.server_url,
                credentials_path,
                Some(attachment.organization_id.clone()),
            )
            .with_deployment_ca(deployment_ca)
        }
    };

    let client_cfg = resolved
        .client_config()
        .context("build Mesh peer bridge client config")?;
    let provider = resolved
        .token_provider()
        .context("build Mesh peer bridge token provider")?;
    CodewireClient::with_token_provider(client_cfg, provider)
        .context("build Mesh peer bridge API client")
}

async fn bridge_shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}
