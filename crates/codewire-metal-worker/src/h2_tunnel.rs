//! Full-duplex HTTP/2-to-vsock tunnel relay with coordinated bidirectional
//! cancellation (#8109, #8838).
//!
//! When the control-plane client cancels or drops the HTTP/2 response stream
//! while the guest daemon is idle, the download task detects
//! `download_tx.closed()` immediately and signals the upload task via a
//! level-triggered `watch` channel so both vsock halves close promptly without
//! leaking file descriptors or leaving guest command processes running.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures::StreamExt as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

const H2_TUNNEL_DOWNLOAD_CHANNEL_CAPACITY: usize = 4;

/// Bridges an incoming HTTP/2 request body and outgoing HTTP/2 response stream
/// to a guest vsock `UnixStream`.
pub(crate) fn bridge_h2_to_vsock(
    vm_id: String,
    target: String,
    body: Body,
    vsock_stream: UnixStream,
) -> Response {
    let (vsock_read, mut vsock_write) = vsock_stream.into_split();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let upload_cancel_tx = cancel_tx.clone();
    let mut upload_cancel_rx = cancel_rx.clone();

    let mut body_stream = body.into_data_stream();
    let vm_id_log = vm_id;
    let target_log = target;
    tokio::spawn(async move {
        loop {
            let chunk = tokio::select! {
                biased;
                changed = upload_cancel_rx.changed() => {
                    if changed.is_err() || *upload_cancel_rx.borrow() {
                        // Response stream closed/cancelled: drop vsock_write
                        // promptly so guest daemons observe EOF and release FDs.
                        return;
                    }
                    continue;
                }
                next = body_stream.next() => next,
            };
            let Some(chunk) = chunk else {
                break;
            };
            match chunk {
                Ok(bytes) => {
                    if !bytes.is_empty()
                        && let Err(err) = vsock_write.write_all(&bytes).await
                    {
                        tracing::debug!(
                            vm_id = %vm_id_log,
                            target = %target_log,
                            error = %err,
                            "metal VM H2 tunnel upload ended with vsock write error"
                        );
                        return;
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        vm_id = %vm_id_log,
                        target = %target_log,
                        error = %err,
                        "metal VM H2 tunnel upload body stream error"
                    );
                    // Client reset the H2 stream (RST_STREAM / connection drop):
                    // wake an idle download task so both vsock halves close.
                    let _ = upload_cancel_tx.send(true);
                    return;
                }
            }
        }
        // Best-effort half-close to propagate client EOF to guest; peer may already have closed.
        let _ = vsock_write.shutdown().await;
    });

    // Pump guest -> orchestration reads concurrently through a reusable
    // adaptive BytesMut slab (8 KiB -> 256 KiB) and a compact bounded channel
    // so idle/interactive tunnels stay under 128 KiB while bulk downloads ramp
    // up without per-read heap allocations.
    let (download_tx, download_rx) = tokio::sync::mpsc::channel::<
        Result<axum::body::Bytes, std::io::Error>,
    >(H2_TUNNEL_DOWNLOAD_CHANNEL_CAPACITY);
    let mut download_cancel_rx = cancel_rx;
    tokio::spawn(async move {
        let mut reader = vsock_read;
        let mut slab = crate::tunnel_slab::AdaptiveBytesSlab::new();
        loop {
            if *download_cancel_rx.borrow() {
                break;
            }
            let buf = slab.prepare_read_buf();
            let read_res = tokio::select! {
                biased;
                () = download_tx.closed() => {
                    // Client cancelled or dropped the H2 response stream while
                    // the guest was idle; abort upload immediately so neither
                    // vsock half lingers.
                    let _ = cancel_tx.send(true);
                    break;
                }
                changed = download_cancel_rx.changed() => {
                    if changed.is_err() || *download_cancel_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = reader.read_buf(buf) => res,
            };
            match read_res {
                Ok(0) => break,
                Ok(_) => {
                    let chunk = slab.finish_read();
                    if download_tx.send(Ok(chunk)).await.is_err() {
                        // Receiver dropped while sending; tear down upload half.
                        let _ = cancel_tx.send(true);
                        break;
                    }
                }
                Err(err) => {
                    // Best-effort error delivery; receiver may already have dropped.
                    let _ = download_tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });
    let download_stream = futures::stream::unfold(download_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    (
        StatusCode::OK,
        resp_headers,
        Body::from_stream(download_stream),
    )
        .into_response()
}
