//! Pipelined file downloads from the guest daemon (#7236).
//!
//! Each daemon read is one round trip to the sandbox, so downloads keep up to
//! [`DOWNLOAD_READ_AHEAD`] reads in flight at once while yielding public
//! chunks in strict offset order. Dropping or canceling the stream aborts any
//! remaining read-ahead tasks immediately.

use std::collections::VecDeque;

use codewire_proto::codewire::v1 as proto;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::task::JoinHandle;

use super::FileBackend;
use super::window::StreamWindowBudget;
use crate::client::{DaemonClient, DaemonClientError, v1};

pub(super) const DOWNLOAD_CHUNK_BYTES: usize = 256 * 1024;
// Initial read size matches one public chunk so the first chunk streams to the
// HTTP client immediately without waiting for a full 1 MiB read-ahead batch or
// contending with 15 later reads on the shared guest vsock HTTP/2 tunnel.
pub(super) const DOWNLOAD_FIRST_READ_BYTES: i64 = DOWNLOAD_CHUNK_BYTES as i64;
// One daemon read is one round trip to the sandbox, which may be in another
// site, so steady-state reads carry multiple public chunks.
pub(super) const DOWNLOAD_READ_BYTES: i64 = 1024 * 1024;
// Bound in-flight read-ahead memory to 16 MiB per active download stream
// (further bounded replica-wide by `StreamWindowBudget`) to saturate high-BDP
// links across HTTP/2 streams.
pub(super) const DOWNLOAD_READ_AHEAD: usize = 16;

/// Next read-ahead concurrency target during progressive slow-start (`1 -> 2 ->
/// 4 -> 8 -> DOWNLOAD_READ_AHEAD`). Starting at 1 prevents 16 concurrent 1 MiB
/// responses from round-robin contending on the single vsock HTTP/2 tunnel and
/// stalling byte 0 while still reaching full 16 MiB pipelining on large files.
pub(super) fn next_read_ahead_target(current: usize) -> usize {
    current.saturating_mul(2).clamp(1, DOWNLOAD_READ_AHEAD)
}

type ReadTask = JoinHandle<Result<Vec<u8>, DaemonClientError>>;

struct ReadAheadQueue {
    in_flight: VecDeque<(i64, ReadTask, Option<OwnedSemaphorePermit>)>,
}

impl ReadAheadQueue {
    fn new() -> Self {
        Self {
            in_flight: VecDeque::with_capacity(DOWNLOAD_READ_AHEAD),
        }
    }

    fn push(&mut self, length: i64, handle: ReadTask, permit: Option<OwnedSemaphorePermit>) {
        self.in_flight.push_back((length, handle, permit));
    }

    fn len(&self) -> usize {
        self.in_flight.len()
    }

    fn is_empty(&self) -> bool {
        self.in_flight.is_empty()
    }

    fn pop_front(&mut self) -> Option<(i64, ReadTask, Option<OwnedSemaphorePermit>)> {
        self.in_flight.pop_front()
    }

    fn abort_all(&mut self) {
        while let Some((_, handle, _)) = self.in_flight.pop_front() {
            handle.abort();
        }
    }
}

impl Drop for ReadAheadQueue {
    fn drop(&mut self) {
        self.abort_all();
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn relay_download<B: FileBackend>(
    daemon: DaemonClient,
    path: String,
    size: i64,
    info: proto::FileEntry,
    backend: B,
    budget: StreamWindowBudget,
    request_id: Option<String>,
    tx: mpsc::Sender<Result<proto::DownloadFileResponse, connectrpc::ConnectError>>,
) {
    if tx
        .send(Ok(proto::DownloadFileResponse {
            payload: Some(proto::download_file_response::Payload::Info(Box::new(info))),
            ..Default::default()
        }))
        .await
        .is_err()
    {
        return;
    }

    let mut queue = ReadAheadQueue::new();
    let mut next_offset = 0_i64;
    let mut delivered = 0_i64;
    let mut target_in_flight = 1_usize;

    let spawn_reads = |queue: &mut ReadAheadQueue, next_offset: &mut i64, limit: usize| {
        while queue.len() < limit && *next_offset < size {
            let offset = *next_offset;
            let batch_bytes = if offset == 0 {
                DOWNLOAD_FIRST_READ_BYTES
            } else {
                DOWNLOAD_READ_BYTES
            };
            let length = batch_bytes.min(size - offset);
            let permit = budget.try_acquire(usize::try_from(length).unwrap_or(usize::MAX));
            // Always allow at least one in-flight read per stream so a
            // saturated replica budget degrades concurrency instead of stalling.
            if permit.is_none() && !queue.is_empty() {
                break;
            }
            *next_offset = offset + length;
            let client = daemon.clone();
            let read_path = path.clone();
            let handle = tokio::spawn(async move {
                client
                    .read_file(v1::ReadRequest {
                        path: read_path,
                        offset,
                        length,
                    })
                    .await
            });
            queue.push(length, handle, permit);
        }
    };

    spawn_reads(&mut queue, &mut next_offset, target_in_flight);

    while let Some((requested_len, handle, _permit)) = queue.pop_front() {
        let data = match handle.await {
            Ok(Ok(data)) => data,
            Ok(Err(error)) => {
                queue.abort_all();
                let _ = tx
                    .send(Err(backend.daemon_error(error, request_id.as_deref())))
                    .await;
                return;
            }
            Err(_) => {
                queue.abort_all();
                let _ = tx
                    .send(Err(backend.daemon_error(
                        DaemonClientError::RequestClosed,
                        request_id.as_deref(),
                    )))
                    .await;
                return;
            }
        };
        if data.is_empty() {
            queue.abort_all();
            let _ = tx
                .send(Err(backend.daemon_error(
                    DaemonClientError::InvalidFrame("file read ended before the advertised size"),
                    request_id.as_deref(),
                )))
                .await;
            return;
        }
        let Ok(read_len) = i64::try_from(data.len()) else {
            queue.abort_all();
            let _ = tx
                .send(Err(backend.daemon_error(
                    DaemonClientError::InvalidFrame("file read length"),
                    request_id.as_deref(),
                )))
                .await;
            return;
        };
        if read_len > requested_len {
            queue.abort_all();
            let _ = tx
                .send(Err(backend.daemon_error(
                    DaemonClientError::InvalidFrame("file read length"),
                    request_id.as_deref(),
                )))
                .await;
            return;
        }
        let Some(next_delivered) = delivered.checked_add(read_len) else {
            queue.abort_all();
            let _ = tx
                .send(Err(backend.daemon_error(
                    DaemonClientError::InvalidFrame("file read offset"),
                    request_id.as_deref(),
                )))
                .await;
            return;
        };
        if read_len < requested_len && next_delivered < size {
            // Regular files return the requested length unless truncated while
            // downloading; cancel prefetched reads beyond the shortened EOF.
            queue.abort_all();
            let _ = tx
                .send(Err(backend.daemon_error(
                    DaemonClientError::InvalidFrame("file read ended before the advertised size"),
                    request_id.as_deref(),
                )))
                .await;
            return;
        }
        delivered = next_delivered;

        // Ramp read-ahead concurrency (`1 -> 2 -> 4 -> 8 -> 16`) and refill
        // before sending chunks so the next daemon reads overlap with
        // streaming this buffer to the public HTTP client.
        target_in_flight = next_read_ahead_target(target_in_flight);
        spawn_reads(&mut queue, &mut next_offset, target_in_flight);

        if data.len() <= DOWNLOAD_CHUNK_BYTES {
            if tx
                .send(Ok(proto::DownloadFileResponse {
                    payload: Some(proto::download_file_response::Payload::Chunk(data)),
                    ..Default::default()
                }))
                .await
                .is_err()
            {
                queue.abort_all();
                return;
            }
        } else {
            for chunk in data.chunks(DOWNLOAD_CHUNK_BYTES) {
                if tx
                    .send(Ok(proto::DownloadFileResponse {
                        payload: Some(proto::download_file_response::Payload::Chunk(
                            chunk.to_vec(),
                        )),
                        ..Default::default()
                    }))
                    .await
                    .is_err()
                {
                    queue.abort_all();
                    return;
                }
            }
        }
    }
}
