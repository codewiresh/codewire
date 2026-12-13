//! Bounded loopback CDP client for persistent window resizing
//! (`Browser.getWindowForTarget` + `Browser.setWindowBounds`) on an adopted
//! pre-warmed Chromium instance (#7566).
//!
//! Uses `Browser.setWindowBounds` (not CDP-session-scoped
//! `Emulation.setDeviceMetricsOverride`) so the resized viewport persists after
//! this loopback CDP client disconnects and a caller attaches Playwright.

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const MAX_UPGRADE_HEADER_BYTES: usize = 8 * 1024;
const MAX_WS_FRAME_BYTES: usize = 64 * 1024;
const MAX_FRAMES_PER_RPC: usize = 32;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Resizes the browser window owning `target_id` to `(width, height)` over an
/// already-connected loopback stream to `127.0.0.1:{port}` at validated
/// `ws_path`.
pub(super) async fn resize_browser_window<S>(
    stream: &mut S,
    port: u16,
    ws_path: &str,
    target_id: &str,
    width: u32,
    height: u32,
) -> Result<(), &'static str>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut leftover = perform_ws_upgrade(stream, port, ws_path).await?;

    let get_window = json!({
        "id": 1,
        "method": "Browser.getWindowForTarget",
        "params": { "targetId": target_id },
    })
    .to_string();
    write_masked_frame(stream, OPCODE_TEXT, get_window.as_bytes()).await?;
    let reply_1 = read_rpc_reply(stream, &mut leftover, 1).await?;
    if reply_1.get("error").is_some() {
        return Err("Browser.getWindowForTarget returned CDP error");
    }
    let window_id = reply_1
        .get("result")
        .and_then(|res| res.get("windowId"))
        .and_then(Value::as_i64)
        .ok_or("Browser.getWindowForTarget missing result.windowId")?;

    let set_bounds = json!({
        "id": 2,
        "method": "Browser.setWindowBounds",
        "params": {
            "windowId": window_id,
            "bounds": {
                "width": width,
                "height": height,
                "windowState": "normal",
            },
        },
    })
    .to_string();
    write_masked_frame(stream, OPCODE_TEXT, set_bounds.as_bytes()).await?;
    let reply_2 = read_rpc_reply(stream, &mut leftover, 2).await?;
    if reply_2.get("error").is_some() {
        return Err("Browser.setWindowBounds returned CDP error");
    }

    // Best-effort clean RFC 6455 close frame (1000 Normal Closure).
    let _ = write_masked_frame(stream, OPCODE_CLOSE, &1000u16.to_be_bytes()).await;
    Ok(())
}

/// Sends an RFC 6455 HTTP/1.1 WebSocket upgrade (without any `Origin` header)
/// and returns any bytes already read past `\r\n\r\n`.
async fn perform_ws_upgrade<S>(
    stream: &mut S,
    port: u16,
    ws_path: &str,
) -> Result<Vec<u8>, &'static str>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let key = encode_base64_16(uuid::Uuid::new_v4().as_bytes());
    let request = format!(
        "GET {ws_path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| "failed writing CDP WS upgrade request")?;
    stream
        .flush()
        .await
        .map_err(|_| "failed flushing CDP WS upgrade request")?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| "failed reading CDP WS upgrade response")?;
        if n == 0 {
            return Err("unexpected EOF during CDP WS upgrade");
        }
        if buf.len().saturating_add(n) > MAX_UPGRADE_HEADER_BYTES {
            return Err("CDP WS upgrade response exceeded limit");
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_text =
                std::str::from_utf8(&buf[..end]).map_err(|_| "non-UTF8 CDP WS upgrade header")?;
            let mut lines = header_text.split("\r\n");
            let status_line = lines.next().ok_or("missing CDP WS upgrade status line")?;
            let mut parts = status_line.split_whitespace();
            let version = parts.next().unwrap_or("");
            let code = parts.next().unwrap_or("");
            if version != "HTTP/1.1" || code != "101" {
                return Err("CDP WS upgrade was not accepted with HTTP 101");
            }
            let has_upgrade = lines.any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.trim().eq_ignore_ascii_case("upgrade")
                        && value.trim().eq_ignore_ascii_case("websocket")
                })
            });
            if !has_upgrade {
                return Err("CDP WS upgrade response missing Upgrade: websocket");
            }
            return Ok(buf.split_off(end + 4));
        }
    }
}

async fn write_masked_frame<S>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
) -> Result<(), &'static str>
where
    S: AsyncWrite + Unpin,
{
    if payload.len() > MAX_WS_FRAME_BYTES {
        return Err("outgoing CDP frame exceeds bound");
    }
    let mask_uuid = uuid::Uuid::new_v4();
    let mask = &mask_uuid.as_bytes()[..4];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(mask);
    for (idx, byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[idx & 3]);
    }
    stream
        .write_all(&frame)
        .await
        .map_err(|_| "failed writing CDP WS frame")?;
    stream
        .flush()
        .await
        .map_err(|_| "failed flushing CDP WS frame")
}

async fn read_rpc_reply<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    expected_id: i64,
) -> Result<Value, &'static str>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut message = Vec::new();
    let mut in_text = false;
    for _ in 0..MAX_FRAMES_PER_RPC {
        let (fin, opcode, payload) = read_ws_frame(stream, buf).await?;
        match opcode {
            OPCODE_PING => {
                write_masked_frame(stream, OPCODE_PONG, &payload).await?;
            }
            OPCODE_PONG => {}
            OPCODE_CLOSE => return Err("CDP server closed socket before replying"),
            OPCODE_TEXT => {
                message.clear();
                message.extend_from_slice(&payload);
                in_text = true;
                if fin {
                    in_text = false;
                    if let Ok(json) = serde_json::from_slice::<Value>(&message)
                        && json.get("id").and_then(Value::as_i64) == Some(expected_id)
                    {
                        return Ok(json);
                    }
                }
            }
            OPCODE_CONTINUATION if in_text => {
                if message.len().saturating_add(payload.len()) > MAX_WS_FRAME_BYTES {
                    return Err("reassembled CDP text frame exceeded limit");
                }
                message.extend_from_slice(&payload);
                if fin {
                    in_text = false;
                    if let Ok(json) = serde_json::from_slice::<Value>(&message)
                        && json.get("id").and_then(Value::as_i64) == Some(expected_id)
                    {
                        return Ok(json);
                    }
                }
            }
            _ => return Err("unexpected CDP WebSocket frame opcode"),
        }
    }
    Err("CDP server did not answer expected RPC id")
}

async fn read_ws_frame<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<(bool, u8, Vec<u8>), &'static str>
where
    S: AsyncRead + Unpin,
{
    ensure_bytes(stream, buf, 2).await?;
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let len_code = buf[1] & 0x7F;
    let mut offset = 2usize;

    let payload_len = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            ensure_bytes(stream, buf, offset + 2).await?;
            let len = usize::from(u16::from_be_bytes([buf[offset], buf[offset + 1]]));
            offset += 2;
            len
        }
        127 => {
            ensure_bytes(stream, buf, offset + 8).await?;
            let raw = u64::from_be_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            offset += 8;
            usize::try_from(raw).map_err(|_| "CDP frame length overflow")?
        }
        _ => unreachable!(),
    };
    if payload_len > MAX_WS_FRAME_BYTES {
        return Err("incoming CDP WS frame exceeded limit");
    }
    let mask_bytes = if masked {
        ensure_bytes(stream, buf, offset + 4).await?;
        let mask = [
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ];
        offset += 4;
        Some(mask)
    } else {
        None
    };
    ensure_bytes(stream, buf, offset + payload_len).await?;
    let mut payload = buf[offset..offset + payload_len].to_vec();
    buf.drain(..offset + payload_len);
    if let Some(mask) = mask_bytes {
        for (idx, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[idx & 3];
        }
    }
    Ok((fin, opcode, payload))
}

async fn ensure_bytes<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    needed: usize,
) -> Result<(), &'static str>
where
    S: AsyncRead + Unpin,
{
    let mut tmp = [0u8; 2048];
    while buf.len() < needed {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| "failed reading CDP WS stream")?;
        if n == 0 {
            return Err("unexpected EOF reading CDP WS frame");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

/// Standard base64 encoding for a 16-byte `Sec-WebSocket-Key` (always 24 ASCII
/// chars ending with `==`).
fn encode_base64_16(input: &[u8; 16]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(24);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_text_frame(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut frame = Vec::with_capacity(4 + bytes.len());
        frame.push(0x80 | OPCODE_TEXT);
        if bytes.len() < 126 {
            frame.push(bytes.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(bytes);
        frame
    }

    #[test]
    fn base64_16_matches_rfc4648() {
        assert_eq!(
            encode_base64_16(&[
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10
            ]),
            "AQIDBAUGBwgJCgsMDQ4PEA=="
        );
    }

    #[tokio::test]
    async fn resize_sends_get_window_and_set_window_bounds_and_skips_events() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];
            let n = server.read(&mut req_buf).await.unwrap();
            let req = std::str::from_utf8(&req_buf[..n]).unwrap();
            assert!(req.starts_with("GET /devtools/browser/test-id HTTP/1.1\r\n"));
            assert!(req.contains("Host: 127.0.0.1:9222\r\n"));
            assert!(!req.to_ascii_lowercase().contains("origin:"));
            server
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\
                      Sec-WebSocket-Accept: dummy\r\n\r\n",
                )
                .await
                .unwrap();

            let mut buf = Vec::new();
            let (fin, op, payload) = read_ws_frame(&mut server, &mut buf).await.unwrap();
            assert!(fin && op == OPCODE_TEXT);
            let msg1: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(msg1["method"], "Browser.getWindowForTarget");
            assert_eq!(msg1["params"]["targetId"], "page-1");

            // Send an unrelated CDP event before the reply to prove events are skipped.
            server
                .write_all(&server_text_frame(
                    r#"{"method":"Target.targetInfoChanged","params":{}}"#,
                ))
                .await
                .unwrap();
            server
                .write_all(&server_text_frame(r#"{"id":1,"result":{"windowId":42}}"#))
                .await
                .unwrap();

            let (fin, op, payload) = read_ws_frame(&mut server, &mut buf).await.unwrap();
            assert!(fin && op == OPCODE_TEXT);
            let msg2: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(msg2["method"], "Browser.setWindowBounds");
            assert_eq!(msg2["params"]["windowId"], 42);
            assert_eq!(msg2["params"]["bounds"]["width"], 1920);
            assert_eq!(msg2["params"]["bounds"]["height"], 1080);

            server
                .write_all(&server_text_frame(r#"{"id":2,"result":{}}"#))
                .await
                .unwrap();

            let (_, op, _) = read_ws_frame(&mut server, &mut buf).await.unwrap();
            assert_eq!(op, OPCODE_CLOSE);
        });

        resize_browser_window(
            &mut client,
            9222,
            "/devtools/browser/test-id",
            "page-1",
            1920,
            1080,
        )
        .await
        .unwrap();
        server_task.await.unwrap();
    }
}
