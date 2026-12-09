//! Filesystem read, write, and directory listing tools.

use base64::Engine;
use codewire::{
    CodewireClient, DownloadFileRequest, ListFilesRequest, StatFileRequest, WriteFile,
    WriteFilesRequest,
};
use codewire_proto::codewire::v1::download_file_response;
use futures::StreamExt;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::ToolCallResult;
use crate::tools::{ToolExecError, resolve_org_id};

/// Maximum bytes returned by a single `read_file` call (256 KiB).
pub const MAX_READ_FILE_BYTES: usize = 256 * 1024;
/// Maximum total bytes written by a single `write_file` call (1 MiB).
pub const MAX_WRITE_TOTAL_BYTES: usize = 1024 * 1024;
/// Maximum files written in one `write_file` batch.
const MAX_WRITE_BATCH_FILES: usize = 100;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadFileArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Absolute file path inside the Sandbox (e.g. `/workspace/README.md`).
    pub path: String,
    /// Optional starting byte offset (default: 0).
    #[serde(default)]
    pub offset: usize,
    /// Maximum bytes to return (default: 262144, max: 262144).
    pub limit: Option<usize>,
    /// Return base64-encoded bytes instead of UTF-8 text (default: false).
    #[serde(default)]
    pub base64: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FileWriteItem {
    /// Absolute path inside the Sandbox (e.g. `/workspace/app.py`).
    pub path: String,
    /// File contents (UTF-8 text unless `base64` is true).
    pub content: String,
    /// Set true if `content` is base64-encoded binary data.
    #[serde(default)]
    pub base64: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteFileArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Single file path (for writing one file).
    pub path: Option<String>,
    /// Single file content (UTF-8 text unless `base64` is true).
    pub content: Option<String>,
    /// Set true if `content` is base64-encoded.
    #[serde(default)]
    pub base64: bool,
    /// Batch of files to write atomically (alternative to single `path` + `content`).
    pub files: Option<Vec<FileWriteItem>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListFilesArgs {
    /// Organization ID. Optional for cw_ API keys or single-org accounts.
    pub organization_id: Option<String>,
    /// Sandbox ID.
    pub sandbox_id: String,
    /// Directory path inside the Sandbox (default: `/workspace`).
    pub path: Option<String>,
    /// Maximum entries to return (default: 200, max: 500).
    pub page_size: Option<i32>,
    /// Pagination token from a previous call.
    pub page_token: Option<String>,
}

pub async fn read_file(
    client: &CodewireClient,
    args: ReadFileArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let limit = args
        .limit
        .unwrap_or(MAX_READ_FILE_BYTES)
        .clamp(1, MAX_READ_FILE_BYTES);

    let stat = client
        .stat_file(StatFileRequest {
            org_id: org_id.clone(),
            environment_id: args.sandbox_id.clone(),
            path: args.path.clone(),
            ..Default::default()
        })
        .await?;
    let total_size = stat
        .entry
        .as_option()
        .map(|e| usize::try_from(e.size.max(0)).unwrap_or(usize::MAX))
        .unwrap_or(0);
    if stat.entry.as_option().is_some_and(|e| e.is_dir) {
        return Err(ToolExecError::UserFacing(format!(
            "{} is a directory; use list_files instead",
            args.path
        )));
    }

    let stream = client
        .download_file(DownloadFileRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            path: args.path.clone(),
            ..Default::default()
        })
        .await?;
    tokio::pin!(stream);

    let mut collected = Vec::new();
    let mut seen_bytes: usize = 0;
    let mut truncated = false;

    while let Some(item) = stream.next().await {
        let msg = item?;
        if let Some(download_file_response::Payload::Chunk(chunk)) = msg.payload {
            let chunk_start = seen_bytes;
            let chunk_end = seen_bytes.saturating_add(chunk.len());
            seen_bytes = chunk_end;

            if chunk_end <= args.offset {
                continue;
            }
            let slice_start = args.offset.saturating_sub(chunk_start);
            let remaining = limit.saturating_sub(collected.len());
            if remaining == 0 {
                truncated = true;
                break;
            }
            let avail = &chunk[slice_start..];
            if avail.len() > remaining {
                collected.extend_from_slice(&avail[..remaining]);
                truncated = true;
                break;
            }
            collected.extend_from_slice(avail);
        }
    }

    if total_size > args.offset.saturating_add(collected.len()) {
        truncated = true;
    }

    let (encoding, content) = if args.base64 {
        (
            "base64",
            base64::engine::general_purpose::STANDARD.encode(&collected),
        )
    } else {
        ("utf-8", String::from_utf8_lossy(&collected).into_owned())
    };

    Ok(ToolCallResult::ok(
        format!(
            "Read {} byte(s) from {} (total: {} bytes, truncated: {truncated}).",
            collected.len(),
            args.path,
            total_size
        ),
        json!({
            "sandbox_id": args.sandbox_id,
            "path": args.path,
            "encoding": encoding,
            "content": content,
            "offset": args.offset,
            "bytes_read": collected.len(),
            "total_bytes": total_size,
            "truncated": truncated,
        }),
    ))
}

pub async fn write_file(
    client: &CodewireClient,
    args: WriteFileArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;

    let items: Vec<FileWriteItem> = match (args.files, args.path, args.content) {
        (Some(batch), _, _) if !batch.is_empty() => batch,
        (_, Some(path), Some(content)) => vec![FileWriteItem {
            path,
            content,
            base64: args.base64,
        }],
        _ => {
            return Err(ToolExecError::UserFacing(
                "provide either (`path` and `content`) or a non-empty `files` array".into(),
            ));
        }
    };

    if items.len() > MAX_WRITE_BATCH_FILES {
        return Err(ToolExecError::UserFacing(format!(
            "cannot write more than {MAX_WRITE_BATCH_FILES} files in one call"
        )));
    }

    let mut total_bytes: usize = 0;
    let mut proto_files = Vec::with_capacity(items.len());
    for item in items {
        let bytes = if item.base64 {
            base64::engine::general_purpose::STANDARD
                .decode(item.content.as_bytes())
                .map_err(|_| {
                    ToolExecError::UserFacing(format!("invalid base64 content for {}", item.path))
                })?
        } else {
            item.content.into_bytes()
        };
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > MAX_WRITE_TOTAL_BYTES {
            return Err(ToolExecError::UserFacing(
                "total write payload exceeds maximum MCP limit (1 MiB)".into(),
            ));
        }
        proto_files.push(WriteFile {
            path: item.path,
            content: bytes,
            ..Default::default()
        });
    }

    let resp = client
        .write_files(WriteFilesRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            files: proto_files,
            ..Default::default()
        })
        .await?;

    let written: Vec<Value> = resp
        .files
        .iter()
        .map(|f| json!({ "path": f.path, "size": f.size }))
        .collect();
    let count = written.len();
    Ok(ToolCallResult::ok(
        format!(
            "Wrote {count} file(s) ({total_bytes} bytes) in sandbox {}.",
            args.sandbox_id
        ),
        json!({
            "sandbox_id": args.sandbox_id,
            "files": written,
        }),
    ))
}

pub async fn list_files(
    client: &CodewireClient,
    args: ListFilesArgs,
) -> Result<ToolCallResult, ToolExecError> {
    let org_id = resolve_org_id(client, args.organization_id.as_deref()).await?;
    let path = args.path.unwrap_or_else(|| "/workspace".into());
    let page_size = args.page_size.unwrap_or(200).clamp(1, 500);
    let resp = client
        .list_files(ListFilesRequest {
            org_id,
            environment_id: args.sandbox_id.clone(),
            path: path.clone(),
            page_size,
            page_token: args.page_token.unwrap_or_default(),
            ..Default::default()
        })
        .await?;

    let entries: Vec<Value> = resp
        .entries
        .iter()
        .map(|e| {
            json!({
                "name": e.name,
                "size": e.size,
                "is_dir": e.is_dir,
                "mode": format!("{:o}", e.mode),
            })
        })
        .collect();
    let count = entries.len();
    Ok(ToolCallResult::ok(
        format!("Listed {count} entry(ies) in {path}."),
        json!({
            "sandbox_id": args.sandbox_id,
            "path": path,
            "entries": entries,
            "next_page_token": (!resp.next_page_token.is_empty()).then_some(resp.next_page_token),
        }),
    ))
}
