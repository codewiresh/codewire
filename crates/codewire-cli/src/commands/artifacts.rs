//! `cw artifacts` subcommands (`docs/dev/ARTIFACTS.md`, #8074):
//! - `cw artifacts publish <path> [--artifact <id>] [--title <title>] [--org <org>]`
//! - `cw artifacts list [--org <org>] [--environment <id>]`
//! - `cw artifacts download <artifact-id> [--version <n>] [-o <path>]`
//! - `cw artifacts share <artifact-id> --access <private|org>`

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use codewire_proto::codewire::v1::{
    AbortArtifactUploadRequest, ArtifactVisibility, BeginArtifactUploadRequest,
    CompleteArtifactUploadRequest, DownloadArtifactVersionRequest, ListArtifactsRequest,
    UpdateArtifactVisibilityRequest, UploadArtifactChunkRequest,
    download_artifact_version_response,
};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt as _;

use super::{OutputFormat, resolve_platform};
use crate::Globals;
use crate::config::{Env, OsEnv, ResolvePaths, ResolvedPlatformConfig};

const DEFAULT_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum ArtifactsCommand {
    /// Publish one file and return an immutable protected version link
    Publish(PublishArtifactArgs),
    /// List artifacts visible to you in an enabled organization
    #[command(visible_alias = "ls")]
    List(ListArtifactsArgs),
    /// Download one committed artifact version and verify its SHA-256
    Download(DownloadArtifactArgs),
    /// Change an artifact's sharing visibility
    Share(ShareArtifactArgs),
}

#[derive(Debug, Args)]
pub(crate) struct PublishArtifactArgs {
    /// Local file path to publish (must be a regular file)
    pub(crate) path: PathBuf,
    /// Publish a new immutable version of an existing artifact ID
    #[arg(long)]
    pub(crate) artifact: Option<String>,
    /// Display title (defaults to the filename)
    #[arg(long)]
    pub(crate) title: Option<String>,
    /// Organization ID or slug (ignored inside a Sandbox; derived from live binding)
    #[arg(long)]
    pub(crate) org: Option<String>,
    /// Optional publisher label (e.g. "Claude Code", "Codex")
    #[arg(long)]
    pub(crate) publisher: Option<String>,
    /// Output format
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    /// Output machine-readable JSON (alias for --output json)
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ListArtifactsArgs {
    /// Organization ID or slug
    #[arg(long)]
    pub(crate) org: Option<String>,
    /// Filter to artifacts published from one Sandbox environment ID
    #[arg(long)]
    pub(crate) environment: Option<String>,
    /// Maximum number of artifacts to return
    #[arg(long, default_value_t = 50)]
    pub(crate) limit: i32,
    /// Output format
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    /// Output machine-readable JSON (alias for --output json)
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DownloadArtifactArgs {
    /// Artifact ID
    pub(crate) artifact_id: String,
    /// Specific version number (defaults to latest committed version)
    #[arg(long)]
    pub(crate) version: Option<i32>,
    /// Destination file path (defaults to the artifact's filename in the current directory)
    #[arg(short = 'o', long = "output")]
    pub(crate) output: Option<PathBuf>,
    /// Output machine-readable JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ShareAccessArg {
    /// Only the creator can view or download this artifact
    Private,
    /// Any current member of the owning organization can view or download
    Org,
}

#[derive(Debug, Args)]
pub(crate) struct ShareArtifactArgs {
    /// Artifact ID
    pub(crate) artifact_id: String,
    /// Visibility level
    #[arg(long, value_enum)]
    pub(crate) access: ShareAccessArg,
    /// Output format
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    /// Output machine-readable JSON (alias for --output json)
    #[arg(long)]
    pub(crate) json: bool,
}

impl ShareArtifactArgs {
    pub(crate) fn is_json(&self) -> bool {
        self.json || matches!(self.output, OutputFormat::Json)
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn build_client(platform: &ResolvedPlatformConfig) -> Result<codewire_client::CodewireClient> {
    let config = platform.client_config()?;
    let provider = platform.token_provider()?;
    codewire_client::CodewireClient::with_token_provider(config, provider)
        .context("build Codewire API client")
}

async fn resolve_publish_platform(
    globals: &Globals,
    env: &impl Env,
) -> Result<(ResolvedPlatformConfig, bool)> {
    let explicit_override = super::servers::has_explicit_platform_override(globals, env);
    if !explicit_override
        && let Some(socket) = crate::sandbox_api_client::discover_sandbox_api_socket(env)
    {
        let self_ctx = crate::sandbox_api_client::fetch_sandbox_self_context(&socket).await?;
        let platform = ResolvedPlatformConfig::static_token(
            "http://localhost",
            String::new(),
            false,
            Some(self_ctx.org_id),
        )
        .with_sandbox_api_socket(Some(socket));
        return Ok((platform, true));
    }
    let paths = ResolvePaths::from_env(env)?;
    let platform = resolve_platform(globals, &paths, env)?;
    let in_sandbox = platform.sandbox_api_socket.is_some();
    Ok((platform, in_sandbox))
}

fn resolve_user_platform(globals: &Globals, env: &impl Env) -> Result<ResolvedPlatformConfig> {
    let paths = ResolvePaths::from_env(env)?;
    resolve_platform(globals, &paths, env)
}

pub(crate) async fn handle_artifacts_command(
    globals: &Globals,
    command: ArtifactsCommand,
) -> Result<()> {
    match command {
        ArtifactsCommand::Publish(args) => handle_publish(globals, args).await,
        ArtifactsCommand::List(args) => handle_list(globals, args).await,
        ArtifactsCommand::Download(args) => handle_download(globals, args).await,
        ArtifactsCommand::Share(args) => handle_share(globals, args).await,
    }
}

async fn handle_publish(globals: &Globals, args: PublishArtifactArgs) -> Result<()> {
    let env = OsEnv;
    let meta = tokio::fs::metadata(&args.path)
        .await
        .with_context(|| format!("stat {}", args.path.display()))?;
    if !meta.is_file() {
        bail!("path {} is not a regular file", args.path.display());
    }
    let filename = args
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid UTF-8 filename: {}", args.path.display()))?
        .to_owned();
    let bytes = tokio::fs::read(&args.path)
        .await
        .with_context(|| format!("read {}", args.path.display()))?;
    let sha256 = hex_sha256(&bytes);

    let (platform, in_sandbox) = resolve_publish_platform(globals, &env).await?;
    let client = build_client(&platform)?;

    let session_id = if in_sandbox {
        env.var("CODEWIRE_SESSION_ID").unwrap_or_default()
    } else {
        String::new()
    };
    let publisher_label = args.publisher.unwrap_or_else(|| {
        if env.var("CLAUDECODE").is_some() {
            "Claude Code".to_owned()
        } else if env.var("CODEX_THREAD_ID").is_some() {
            "Codex".to_owned()
        } else {
            "cw".to_owned()
        }
    });

    let begin = client
        .begin_artifact_upload(BeginArtifactUploadRequest {
            org_id: if in_sandbox {
                String::new()
            } else {
                args.org
                    .or_else(|| platform.default_org.clone().filter(|v| !v.is_empty()))
                    .unwrap_or_default()
            },
            artifact_id: args.artifact.unwrap_or_default(),
            filename: filename.clone(),
            title: args.title.unwrap_or_default(),
            expected_size_bytes: bytes.len() as i64,
            content_type_hint: String::new(),
            publisher_label,
            session_id,
            ..Default::default()
        })
        .await
        .context("begin artifact upload")?;

    let chunk_size = if begin.max_chunk_bytes > 0 {
        begin.max_chunk_bytes as usize
    } else {
        DEFAULT_CHUNK_BYTES
    };

    let mut offset: i64 = 0;
    for chunk in bytes.chunks(chunk_size) {
        if let Err(err) = client
            .upload_artifact_chunk(UploadArtifactChunkRequest {
                upload_id: begin.upload_id.clone(),
                offset,
                data: chunk.to_vec(),
                ..Default::default()
            })
            .await
        {
            let _ = client
                .abort_artifact_upload(AbortArtifactUploadRequest {
                    upload_id: begin.upload_id.clone(),
                    ..Default::default()
                })
                .await;
            return Err(err).context("upload artifact chunk");
        }
        offset += chunk.len() as i64;
    }

    let completed = match client
        .complete_artifact_upload(CompleteArtifactUploadRequest {
            upload_id: begin.upload_id.clone(),
            expected_sha256: sha256.clone(),
            ..Default::default()
        })
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let _ = client
                .abort_artifact_upload(AbortArtifactUploadRequest {
                    upload_id: begin.upload_id,
                    ..Default::default()
                })
                .await;
            return Err(err).context("complete artifact upload");
        }
    };

    if args.json || matches!(args.output, OutputFormat::Json) {
        let out = serde_json::json!({
            "artifact_id": begin.artifact_id,
            "version": begin.version_number,
            "filename": filename,
            "size_bytes": bytes.len(),
            "sha256": sha256,
            "viewer_path": completed.viewer_path,
            "viewer_url": completed.viewer_url,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let link = if !completed.viewer_url.is_empty() {
            completed.viewer_url
        } else {
            completed.viewer_path
        };
        println!("{link}");
        eprintln!(
            "Published {filename} v{} ({} bytes, sha256: {})",
            begin.version_number,
            bytes.len(),
            sha256
        );
    }
    Ok(())
}

async fn handle_list(globals: &Globals, args: ListArtifactsArgs) -> Result<()> {
    let env = OsEnv;
    let platform = resolve_user_platform(globals, &env)?;
    let client = build_client(&platform)?;
    let response = client
        .list_artifacts(ListArtifactsRequest {
            org_id: args
                .org
                .or_else(|| platform.default_org.clone().filter(|v| !v.is_empty()))
                .unwrap_or_default(),
            source_environment_id: args.environment.unwrap_or_default(),
            limit: args.limit,
            ..Default::default()
        })
        .await
        .context("list artifacts")?;

    if args.json || matches!(args.output, OutputFormat::Json) {
        let rows: Vec<_> = response
            .artifacts
            .iter()
            .map(|a| {
                serde_json::json!({
                    "id": a.id,
                    "title": a.title,
                    "latest_version": a.latest_version,
                    "filename": a.latest_filename,
                    "size_bytes": a.latest_size_bytes,
                    "visibility": format!("{:?}", a.visibility),
                    "viewer_path": format!("/a/{}/{}", a.id, a.latest_version),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if response.artifacts.is_empty() {
        println!("No artifacts found.");
        return Ok(());
    }
    for a in &response.artifacts {
        let access = match a.visibility.as_known() {
            Some(ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS) => "org",
            _ => "private",
        };
        println!(
            "{}  v{:<3}  {:<7}  {:>8} B  {}  (/a/{}/{})",
            a.id, a.latest_version, access, a.latest_size_bytes, a.title, a.id, a.latest_version
        );
    }
    Ok(())
}

async fn handle_download(globals: &Globals, args: DownloadArtifactArgs) -> Result<()> {
    let env = OsEnv;
    let platform = resolve_user_platform(globals, &env)?;
    let client = build_client(&platform)?;
    let mut stream = client
        .download_artifact_version(DownloadArtifactVersionRequest {
            artifact_id: args.artifact_id.clone(),
            version_number: args.version.unwrap_or(0),
            ..Default::default()
        })
        .await
        .context("download artifact version")?;

    let mut info = None;
    let mut bytes = Vec::new();
    while let Some(frame) = stream
        .message::<codewire_proto::codewire::v1::DownloadArtifactVersionResponse>()
        .await
        .context("read artifact download stream")?
    {
        let msg = frame.to_owned_message();
        match msg.payload {
            Some(download_artifact_version_response::Payload::Info(meta)) => {
                info = Some(*meta);
            }
            Some(download_artifact_version_response::Payload::Chunk(chunk)) => {
                bytes.extend_from_slice(&chunk);
            }
            None => {}
        }
    }

    let info = info.ok_or_else(|| anyhow::anyhow!("server omitted artifact metadata header"))?;
    let actual_sha = hex_sha256(&bytes);
    if !info.sha256.is_empty() && actual_sha != info.sha256 {
        bail!(
            "downloaded artifact SHA-256 mismatch: expected {}, got {}",
            info.sha256,
            actual_sha
        );
    }

    let dest = write_artifact_download(None, args.output, &info.filename, &bytes).await?;

    if args.json {
        let out = serde_json::json!({
            "artifact_id": info.artifact_id,
            "version": info.version_number,
            "path": dest.display().to_string(),
            "size_bytes": bytes.len(),
            "sha256": actual_sha,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Downloaded {} v{} to {} ({} bytes, sha256: {})",
            info.filename,
            info.version_number,
            dest.display(),
            bytes.len(),
            actual_sha
        );
    }
    Ok(())
}

async fn handle_share(globals: &Globals, args: ShareArtifactArgs) -> Result<()> {
    let env = OsEnv;
    let platform = resolve_user_platform(globals, &env)?;
    let client = build_client(&platform)?;
    let visibility = match args.access {
        ShareAccessArg::Private => ArtifactVisibility::ARTIFACT_VISIBILITY_PRIVATE,
        ShareAccessArg::Org => ArtifactVisibility::ARTIFACT_VISIBILITY_ORG_MEMBERS,
    };
    let resp = client
        .update_artifact_visibility(UpdateArtifactVisibilityRequest {
            artifact_id: args.artifact_id.clone(),
            visibility: visibility.into(),
            ..Default::default()
        })
        .await
        .context("update artifact visibility")?;

    let access_label = match args.access {
        ShareAccessArg::Private => "private",
        ShareAccessArg::Org => "org",
    };
    if args.is_json() {
        let out = serde_json::json!({
            "artifact_id": args.artifact_id,
            "access": access_label,
            "latest_version": resp.artifact.as_option().map(|a| a.latest_version).unwrap_or(0),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("Updated {} access to {access_label}.", args.artifact_id);
    }
    Ok(())
}

static ARTIFACT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Validate a server-supplied default artifact filename as a strict
/// single-component basename with no path separators, traversal, or control
/// characters.
fn validate_default_artifact_filename(filename: &str) -> Result<&str> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename.chars().any(char::is_control)
    {
        bail!(
            "refusing unsafe default artifact filename {filename:?}; pass --output to choose a local path"
        );
    }
    let mut components = Path::new(filename).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(filename),
        _ => bail!(
            "refusing unsafe default artifact filename {filename:?}; pass --output to choose a local path"
        ),
    }
}

async fn reject_symlink_or_dir_destination(dest: &Path) -> Result<()> {
    match tokio::fs::symlink_metadata(dest).await {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!(
                "refusing to overwrite symlink {} without explicit --output",
                dest.display()
            );
        }
        Ok(meta) if meta.is_dir() => {
            bail!("destination {} is a directory", dest.display());
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("inspect {}", dest.display())),
    }
}

async fn write_artifact_download(
    default_dir: Option<&Path>,
    explicit_output: Option<PathBuf>,
    server_filename: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    let (dest, allow_symlink) = match explicit_output {
        Some(path) => (path, true),
        None => {
            let safe_name = validate_default_artifact_filename(server_filename)?;
            let path = match default_dir {
                Some(dir) => dir.join(safe_name),
                None => PathBuf::from(safe_name),
            };
            (path, false)
        }
    };

    if !allow_symlink {
        reject_symlink_or_dir_destination(&dest).await?;
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let mut temp_path = None;
    let mut file = None;
    for _ in 0..32 {
        let seq = ARTIFACT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".cw-artifact-{pid}-{seq}.part"));
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .await
        {
            Ok(opened) => {
                temp_path = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("create temporary file in {}", parent.display()));
            }
        }
    }
    let Some(temp_path) = temp_path else {
        bail!(
            "failed to allocate temporary artifact file in {}",
            parent.display()
        );
    };
    let Some(mut file) = file else {
        unreachable!("temp_path and file are always set together");
    };

    let write_res: Result<()> = async {
        file.write_all(bytes)
            .await
            .with_context(|| format!("write {}", dest.display()))?;
        file.flush()
            .await
            .with_context(|| format!("flush {}", dest.display()))?;
        file.sync_all()
            .await
            .with_context(|| format!("sync {}", dest.display()))?;
        drop(file);
        if !allow_symlink {
            reject_symlink_or_dir_destination(&dest).await?;
        }
        tokio::fs::rename(&temp_path, &dest)
            .await
            .with_context(|| format!("commit {}", dest.display()))?;
        Ok(())
    }
    .await;

    if let Err(err) = write_res {
        // Best-effort cleanup of the partial temp file on failure.
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(err);
    }

    Ok(dest)
}

#[cfg(test)]
#[path = "artifacts_tests.rs"]
mod tests;
