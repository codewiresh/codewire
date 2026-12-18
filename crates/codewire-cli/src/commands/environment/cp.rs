//! The entry of `cw cp`. A missing or refused remote path fails in the same
//! words in both placements (docs/dev/CLI-PARITY.md, W4).

use super::*;
use codewire_client::ErrorCode;

pub(super) async fn handle_unified_environment_cp(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    args: EnvCpArgs,
) -> anyhow::Result<()> {
    let (src_remote, dst_remote) = env_cp_remote_paths(&args.src, &args.dst)?;
    let (direction, environment, path) = match (src_remote, dst_remote) {
        (Some((environment, path)), _) => ("download", environment.to_owned(), path.to_owned()),
        (None, Some((environment, path))) => ("upload", environment.to_owned(), path.to_owned()),
        (None, None) => unreachable!("validated copy direction has one remote environment"),
    };
    let target = resolve_unified_environment_target(globals, placement, &environment, "cp").await?;
    copy(globals, target, args)
        .await
        .map_err(|error| transfer_failed(error, direction, &environment, &path))
}

/// `error` in the user's terms when the remote path is missing or refused:
/// the path as `ENV:PATH`, with no service code. Any other failure is left
/// as it came.
fn transfer_failed(
    error: anyhow::Error,
    direction: &str,
    environment: &str,
    path: &str,
) -> anyhow::Error {
    let remote = format!("{environment}:{path}");
    // A cloud answer keeps the id of the trace it named.
    let trace_id = crate::error_report::trace_id(&error);
    match rpc_code(&error) {
        Some(ErrorCode::NotFound) => {
            crate::reworded::reworded(format!("{direction}: there is no file {remote}"), trace_id)
        }
        Some(ErrorCode::InvalidArgument | ErrorCode::PermissionDenied) => {
            crate::reworded::reworded(
                format!("{direction}: cw can't copy {remote}: the path is invalid or not allowed"),
                trace_id,
            )
        }
        _ => error,
    }
}

/// The service code of the first service error in `error`'s chain, from
/// either placement.
fn rpc_code(error: &anyhow::Error) -> Option<ErrorCode> {
    error.chain().find_map(|cause| {
        if let Some(error) = cause.downcast_ref::<codewire_client::ClientError>() {
            return Some(error.code());
        }
        if let Some(error) = cause.downcast_ref::<connectrpc::ConnectError>() {
            return Some(error.code);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(codewire_local_vmm::public_client::NativePublicClientError::Rpc(error)) =
            cause.downcast_ref::<codewire_local_vmm::public_client::NativePublicClientError>()
        {
            return Some(error.code);
        }
        None
    })
}

async fn copy(
    globals: &Globals,
    target: UnifiedEnvironmentTarget,
    args: EnvCpArgs,
) -> anyhow::Result<()> {
    let (src_remote, dst_remote) = env_cp_remote_paths(&args.src, &args.dst)?;
    let target_ref = src_remote
        .or(dst_remote)
        .map(|(environment, _)| environment)
        .expect("validated copy direction has one remote environment");
    match target {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        UnifiedEnvironmentTarget::NativeLocal(name) => {
            let client = native_environment_data_client(&name).await?;
            let remote = LocalVmRemoteFs { client: &client };
            match (src_remote, dst_remote) {
                (None, Some((_environment, remote_path))) => {
                    let summary = transfer::directory::copy_upload(
                        &remote,
                        Path::new(&args.src),
                        &name,
                        remote_path,
                        args.recursive,
                    )
                    .await?;
                    match summary {
                        transfer::directory::CopySummary::File { .. } => {
                            print!(
                                "{}",
                                format_env_cp_upload_text(&args.src, &name, remote_path)
                            );
                        }
                        transfer::directory::CopySummary::Directory { files, bytes } => {
                            print!(
                                "{}",
                                format_env_cp_upload_dir_text(
                                    &args.src,
                                    &name,
                                    remote_path,
                                    files,
                                    bytes,
                                )
                            );
                        }
                    }
                    Ok(())
                }
                (Some((_environment, remote_path)), None) => {
                    let summary = transfer::directory::copy_download(
                        &remote,
                        &name,
                        remote_path,
                        Path::new(&args.dst),
                        args.recursive,
                    )
                    .await?;
                    match summary {
                        transfer::directory::CopySummary::File { bytes } => {
                            print!(
                                "{}",
                                format_env_cp_download_text(&name, remote_path, &args.dst, bytes)
                            );
                        }
                        transfer::directory::CopySummary::Directory { files, bytes } => {
                            print!(
                                "{}",
                                format_env_cp_download_dir_text(
                                    &name,
                                    remote_path,
                                    &args.dst,
                                    files,
                                    bytes,
                                )
                            );
                        }
                    }
                    Ok(())
                }
                _ => unreachable!("validated copy direction"),
            }
        }
        UnifiedEnvironmentTarget::Platform(_) => {
            let env = OsEnv;
            let paths = ResolvePaths::from_env(&env)?;
            let platform = resolve_platform(globals, &paths, &env)?;
            let orgs = organization_client(&platform)?.list_orgs().await?;
            let org_id = current_org_id(&platform, &orgs)?;
            let environment_client = EnvironmentClient::new(&platform)?;
            let named = target_ref.to_owned();
            match handle_env_cp_command(&environment_client, &org_id, args).await {
                Err(error) => {
                    Err(crate::commands::explain_not_running(globals, Some(&named), error).await)
                }
                done => done,
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct LocalVmRemoteFs<'a> {
    client: &'a codewire_local_vmm::public_client::NativePublicDataClient,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl transfer::directory::RemoteFs for LocalVmRemoteFs<'_> {
    async fn stat(&self, remote_path: &str) -> anyhow::Result<transfer::directory::RemoteStat> {
        match self.client.stat_file(remote_path).await {
            Ok(entry) => Ok(transfer::directory::RemoteStat::Found(entry)),
            Err(codewire_local_vmm::public_client::NativePublicClientError::Rpc(error))
                if error.code == ErrorCode::NotFound =>
            {
                Ok(transfer::directory::RemoteStat::NotFound(
                    anyhow::Error::new(
                        codewire_local_vmm::public_client::NativePublicClientError::Rpc(error),
                    ),
                ))
            }
            Err(codewire_local_vmm::public_client::NativePublicClientError::Rpc(error))
                if error.code == ErrorCode::Unimplemented =>
            {
                Ok(transfer::directory::RemoteStat::Unsupported)
            }
            Err(error) => Err(anyhow::Error::new(error)),
        }
    }

    async fn list(
        &self,
        remote_path: &str,
    ) -> anyhow::Result<Vec<codewire_proto::codewire::v1::FileEntry>> {
        self.client
            .list_files(remote_path)
            .await
            .map_err(anyhow::Error::new)
    }

    async fn mkdir(&self, remote_path: &str) -> anyhow::Result<()> {
        self.client
            .mkdir(remote_path, true)
            .await
            .map_err(anyhow::Error::new)
    }

    async fn upload_file(&self, local_path: &Path, remote_path: &str) -> anyhow::Result<u64> {
        let client = self.client;
        transfer::upload_from_file(local_path, |chunks| async move {
            let stored = client
                .upload_file_stream(remote_path, chunks)
                .await
                .context("upload")?;
            Ok(u64::try_from(stored.size).unwrap_or(0))
        })
        .await
    }

    async fn download_file(&self, remote_path: &str, local_path: &Path) -> anyhow::Result<u64> {
        let responses = self
            .client
            .download_file_stream(remote_path.to_owned())
            .await
            .context("download")?;
        transfer::download_to_file(local_path, responses)
            .await
            .context("download")
    }
}
