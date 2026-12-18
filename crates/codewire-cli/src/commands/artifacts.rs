//! `cw artifacts` subcommands (`docs/dev/ARTIFACTS.md`, #8074):
//! - `cw artifacts publish <path> [--artifact <id>] [--title <title>] [--org <org>]`
//! - `cw artifacts list [--org <org>] [--environment <id>]`
//! - `cw artifacts download <artifact-id> [--version <n>] [-o <path>]`
//! - `cw artifacts share <artifact-id> --access <private|org>`

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use codewire_proto::codewire::v1::{
    AbortArtifactUploadRequest, ArtifactVisibility, BeginArtifactUploadRequest,
    CompleteArtifactUploadRequest, DownloadArtifactVersionRequest, ListArtifactsRequest,
    UpdateArtifactVisibilityRequest, UploadArtifactChunkRequest,
    download_artifact_version_response,
};
use sha2::{Digest, Sha256};

use super::resolve_platform;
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
    /// Output machine-readable JSON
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
    /// Output machine-readable JSON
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub(crate) json: bool,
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

    if args.json {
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

    if args.json {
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

    let dest: PathBuf = match args.output {
        Some(path) => path,
        None => Path::new(&info.filename).to_path_buf(),
    };
    tokio::fs::write(&dest, &bytes)
        .await
        .with_context(|| format!("write {}", dest.display()))?;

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
    if args.json {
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
