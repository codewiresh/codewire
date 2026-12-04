//! Image attachment validation and native multimodal prompt encoding for
//! managed Sandbox agent conversations (`docs/journeys/sandbox-tabs.md`,
//! `sandbox-tabs-agent-attachments`).

use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use codewire_daemon_proto::platform_managed::{
    ATTACHMENT_DIR, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS_PER_MESSAGE, sniff_image_media_type,
    valid_attachment_filename, valid_attachment_name, valid_attachment_path,
};
use serde_json::{Value, json};

use super::MAX_TEXT_BYTES;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MessageAttachment {
    pub(super) path: String,
    pub(super) media_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) name: String,
}

pub(super) fn validate_attachments(attachments: &[MessageAttachment]) -> anyhow::Result<()> {
    ensure!(
        attachments.len() <= MAX_ATTACHMENTS_PER_MESSAGE,
        "at most {MAX_ATTACHMENTS_PER_MESSAGE} image attachments are allowed per message"
    );
    for item in attachments {
        ensure!(
            valid_attachment_path(&item.path, &item.media_type),
            "image attachment path is outside the allowed attachment directory"
        );
        ensure!(
            valid_attachment_name(&item.name),
            "image attachment display name is invalid"
        );
    }
    Ok(())
}

pub(super) fn validate_message_input(
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<()> {
    validate_attachments(attachments)?;
    if attachments.is_empty() {
        ensure!(!text.trim().is_empty(), "message text is empty");
    }
    ensure!(
        text.len() <= MAX_TEXT_BYTES,
        "message text exceeds {MAX_TEXT_BYTES} bytes"
    );
    ensure!(!text.contains('\0'), "message text contains a NUL byte");
    Ok(())
}

fn read_verified_attachment_in(
    root: &Path,
    attachment: &MessageAttachment,
) -> anyhow::Result<(&'static str, Vec<u8>)> {
    ensure!(
        valid_attachment_path(&attachment.path, &attachment.media_type),
        "image attachment path is outside the allowed attachment directory"
    );
    let filename = Path::new(&attachment.path)
        .file_name()
        .and_then(|name| name.to_str())
        .context("attachment filename missing")?;
    ensure!(
        valid_attachment_filename(filename, &attachment.media_type),
        "attachment filename does not match its declared media type"
    );
    let root_meta = fs::symlink_metadata(root).context("attachment directory missing")?;
    ensure!(
        root_meta.file_type().is_dir(),
        "attachment directory must be a regular directory"
    );
    let target = root.join(filename);
    let meta = fs::symlink_metadata(&target).context("attached image is missing")?;
    ensure!(
        meta.file_type().is_file(),
        "attached image must be a regular file"
    );
    ensure!(
        meta.len() <= MAX_ATTACHMENT_BYTES as u64,
        "attached image exceeds {MAX_ATTACHMENT_BYTES} bytes"
    );
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target)
        .context("open attached image")?;
    let mut bytes = Vec::new();
    file.take(MAX_ATTACHMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read attached image")?;
    ensure!(
        bytes.len() <= MAX_ATTACHMENT_BYTES,
        "attached image exceeds {MAX_ATTACHMENT_BYTES} bytes"
    );
    let sniffed = sniff_image_media_type(&bytes)
        .context("attached file is not a supported PNG, JPEG, WebP, or GIF image")?;
    ensure!(
        sniffed == attachment.media_type,
        "attached image bytes do not match declared media type"
    );
    Ok((sniffed, bytes))
}

pub(super) fn codex_user_input(
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    codex_user_input_in(Path::new(ATTACHMENT_DIR), text, attachments)
}

fn codex_user_input_in(
    root: &Path,
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    if attachments.is_empty() {
        return Ok(json!([{"type": "text", "text": text}]));
    }
    let mut items = Vec::with_capacity(attachments.len() + 1);
    for item in attachments {
        let _ = read_verified_attachment_in(root, item)?;
        items.push(json!({
            "type": "localImage",
            "path": item.path,
        }));
    }
    if !text.is_empty() {
        items.push(json!({"type": "text", "text": text}));
    }
    Ok(Value::Array(items))
}

pub(super) fn claude_user_content(
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    claude_user_content_in(Path::new(ATTACHMENT_DIR), text, attachments)
}

fn claude_user_content_in(
    root: &Path,
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    if attachments.is_empty() {
        return Ok(Value::String(text.to_owned()));
    }
    let mut blocks = Vec::with_capacity(attachments.len() + 1);
    for item in attachments {
        let (mime, bytes) = read_verified_attachment_in(root, item)?;
        blocks.push(json!({
            "type": "image",
            "source": {
                "type": "base64",
                "media_type": mime,
                "data": BASE64.encode(bytes),
            }
        }));
    }
    if !text.is_empty() {
        blocks.push(json!({"type": "text", "text": text}));
    }
    Ok(Value::Array(blocks))
}

pub(super) fn agy_prompt_blocks(
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    agy_prompt_blocks_in(Path::new(ATTACHMENT_DIR), text, attachments)
}

fn agy_prompt_blocks_in(
    root: &Path,
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    if attachments.is_empty() {
        return Ok(json!([{"type": "text", "text": text}]));
    }
    let mut blocks = Vec::with_capacity(attachments.len() + 1);
    for item in attachments {
        let (mime, bytes) = read_verified_attachment_in(root, item)?;
        blocks.push(json!({
            "type": "image",
            "mimeType": mime,
            "data": BASE64.encode(bytes),
        }));
    }
    if !text.is_empty() {
        blocks.push(json!({"type": "text", "text": text}));
    }
    Ok(Value::Array(blocks))
}

pub(super) fn pi_message_payload(
    op: &str,
    message_id: &str,
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    pi_message_payload_in(Path::new(ATTACHMENT_DIR), op, message_id, text, attachments)
}

fn pi_message_payload_in(
    root: &Path,
    op: &str,
    message_id: &str,
    text: &str,
    attachments: &[MessageAttachment],
) -> anyhow::Result<Value> {
    if attachments.is_empty() {
        return Ok(json!({
            "op": op,
            "message_id": message_id,
            "text": text,
        }));
    }
    let mut encoded = Vec::with_capacity(attachments.len());
    for item in attachments {
        let (mime, bytes) = read_verified_attachment_in(root, item)?;
        encoded.push(json!({
            "media_type": mime,
            "data": BASE64.encode(bytes),
            "name": item.name,
        }));
    }
    Ok(json!({
        "op": op,
        "message_id": message_id,
        "text": text,
        "attachments": encoded,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const PNG_HEADER: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";

    fn sample_attachment(id: &str) -> MessageAttachment {
        MessageAttachment {
            path: format!("{ATTACHMENT_DIR}/{id}.png"),
            media_type: "image/png".into(),
            name: "screen.png".into(),
        }
    }

    #[test]
    fn multimodal_builders_encode_all_four_agent_protocols_and_preserve_text_only_shapes() {
        assert_eq!(
            codex_user_input("hello", &[]).unwrap(),
            json!([{"type": "text", "text": "hello"}])
        );
        assert_eq!(claude_user_content("hello", &[]).unwrap(), json!("hello"));
        assert_eq!(
            agy_prompt_blocks("hello", &[]).unwrap(),
            json!([{"type": "text", "text": "hello"}])
        );
        assert_eq!(
            pi_message_payload("message", "m1", "hello", &[]).unwrap(),
            json!({"op": "message", "message_id": "m1", "text": "hello"})
        );

        let dir = tempfile::tempdir().unwrap();
        let id = "11111111-1111-4111-8111-111111111111";
        fs::write(dir.path().join(format!("{id}.png")), PNG_HEADER).unwrap();
        let att = vec![sample_attachment(id)];
        let b64 = BASE64.encode(PNG_HEADER);

        assert_eq!(
            codex_user_input_in(dir.path(), "inspect", &att).unwrap(),
            json!([
                {"type": "localImage", "path": att[0].path},
                {"type": "text", "text": "inspect"}
            ])
        );
        assert_eq!(
            claude_user_content_in(dir.path(), "", &att).unwrap(),
            json!([{
                "type": "image",
                "source": {"type": "base64", "media_type": "image/png", "data": b64}
            }])
        );
        assert_eq!(
            agy_prompt_blocks_in(dir.path(), "describe", &att).unwrap(),
            json!([
                {"type": "image", "mimeType": "image/png", "data": b64},
                {"type": "text", "text": "describe"}
            ])
        );
        assert_eq!(
            pi_message_payload_in(dir.path(), "message", "m1", "", &att).unwrap(),
            json!({
                "op": "message",
                "message_id": "m1",
                "text": "",
                "attachments": [{"media_type": "image/png", "data": b64, "name": "screen.png"}]
            })
        );
    }

    #[test]
    fn verified_attachment_reader_rejects_symlinks_and_spoofed_magic_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.png");
        fs::write(&secret, PNG_HEADER).unwrap();

        let sym_id = "22222222-2222-4222-8222-222222222222";
        symlink(&secret, dir.path().join(format!("{sym_id}.png"))).unwrap();
        assert!(read_verified_attachment_in(dir.path(), &sample_attachment(sym_id)).is_err());

        let spoof_id = "33333333-3333-4333-8333-333333333333";
        fs::write(dir.path().join(format!("{spoof_id}.png")), b"<svg></svg>").unwrap();
        assert!(read_verified_attachment_in(dir.path(), &sample_attachment(spoof_id)).is_err());

        // Path outside ATTACHMENT_DIR fails validation even if filename is a UUID.
        let bad = MessageAttachment {
            path: format!("/tmp/{spoof_id}.png"),
            media_type: "image/png".into(),
            name: "screen.png".into(),
        };
        assert!(read_verified_attachment_in(dir.path(), &bad).is_err());
    }
}
