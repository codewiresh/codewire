//! Upload bytes batched into large daemon writes (#4460, #7236).
//!
//! Each daemon write is one round trip to the sandbox, which may be in another
//! site, so an upload buffers its public chunks and writes them a mebibyte at
//! a time. Only written bytes count: a staging file's size, and every size an
//! upload reports, is what reached the daemon. A buffered tail that is never
//! flushed is lost with the request, and a resumed upload sends it again.
//!
//! Whole-file staging (`UploadFile`, `WriteFiles`) and resumable part uploads
//! (`UploadFilePart`) pipeline up to [`UPLOAD_MAX_IN_FLIGHT`] non-overlapping
//! writes concurrently. Whole-file staging removes its private staging file on
//! failure; resumable part uploads abort in-flight writes and truncate the
//! staging file back to [`StagedWrites::written`] so an interrupted part never
//! leaves sparse holes ahead of its confirmed contiguous byte offset.

use std::collections::VecDeque;

use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;

use super::upload_mutation;
use super::window::StreamWindowBudget;
use crate::client::{DaemonClient, DaemonClientError, v1};

/// Minimum buffered bytes before dispatching a pipelined daemon write.
/// Kept at 256 KiB (well below 1 MiB) so multi-MB uploads stream immediately
/// without a 1 MiB store-and-forward stall while still coalescing small chunks
/// (#8109).
pub(super) const UPLOAD_WRITE_BYTES: usize = 256 * 1024;
/// Maximum payload bytes in a single daemon `WriteRequest` (1 MiB) so large
/// client chunks (e.g. 512 KiB) dispatch directly without extra splitting while
/// staying well below gRPC message limits.
const UPLOAD_MAX_WRITE_BYTES: usize = 1024 * 1024;
/// Maximum concurrent daemon write RPCs per staging file (32 × 512 KiB = 16 MiB).
const UPLOAD_MAX_IN_FLIGHT: usize = 32;
/// Maximum total bytes in flight concurrently per staging file (16 MiB bound,
/// further bounded replica-wide by `StreamWindowBudget`).
pub(super) const UPLOAD_MAX_IN_FLIGHT_BYTES: usize = 16 * 1024 * 1024;

type WriteTask = JoinHandle<Result<i64, DaemonClientError>>;

/// The bytes of one staging file: confirmed up to `written`, dispatched up to
/// `next_offset`, then buffered in `buffer`.
pub(super) struct StagedWrites {
    path: String,
    written: i64,
    next_offset: i64,
    buffer: Vec<u8>,
    max_in_flight: usize,
    in_flight_bytes: usize,
    budget: StreamWindowBudget,
    in_flight: VecDeque<(i64, usize, WriteTask, Option<OwnedSemaphorePermit>)>,
}

impl StagedWrites {
    /// A pipelined staging writer starting at `written` bytes on disk.
    pub(super) fn pipelined(path: String, written: i64, budget: StreamWindowBudget) -> Self {
        Self::with_concurrency(path, written, UPLOAD_MAX_IN_FLIGHT, budget)
    }

    fn with_concurrency(
        path: String,
        written: i64,
        max_in_flight: usize,
        budget: StreamWindowBudget,
    ) -> Self {
        Self {
            path,
            written,
            next_offset: written,
            buffer: Vec::new(),
            max_in_flight: max_in_flight.max(1),
            in_flight_bytes: 0,
            budget,
            in_flight: VecDeque::with_capacity(max_in_flight.max(1)),
        }
    }

    pub(super) fn path(&self) -> &str {
        &self.path
    }

    /// The bytes confirmed on disk; in-flight and buffered bytes are not counted.
    pub(super) fn written(&self) -> i64 {
        self.written
    }

    /// Whether any write past the confirmed contiguous offset was dispatched
    /// and may have landed out of order.
    pub(super) fn has_unconfirmed_writes(&self) -> bool {
        self.next_offset > self.written
    }

    /// Records that the staging file on disk was truncated back to
    /// [`Self::written`].
    pub(super) fn mark_truncated(&mut self) {
        self.next_offset = self.written;
    }

    /// Appends `bytes`, dispatching writes as soon as `UPLOAD_WRITE_BYTES` are
    /// buffered (up to `UPLOAD_MAX_WRITE_BYTES` per RPC) without stalling on a
    /// full 1 MiB store-and-forward buffer.
    pub(super) async fn push(
        &mut self,
        daemon: &DaemonClient,
        bytes: &[u8],
    ) -> Result<(), DaemonClientError> {
        self.buffer.extend_from_slice(bytes);
        while self.buffer.len() >= UPLOAD_WRITE_BYTES {
            let batch_len = self.buffer.len().min(UPLOAD_MAX_WRITE_BYTES);
            let rest = self.buffer.split_off(batch_len);
            let batch = std::mem::replace(&mut self.buffer, rest);
            self.dispatch(daemon, batch).await?;
        }
        Ok(())
    }

    /// Owned counterpart of [`Self::push`] that avoids copying chunk buffers
    /// when `self.buffer` is empty (e.g. 512 KiB chunks from `cw cp`).
    pub(super) async fn push_owned(
        &mut self,
        daemon: &DaemonClient,
        bytes: Vec<u8>,
    ) -> Result<(), DaemonClientError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.buffer.is_empty() {
            if bytes.len() < UPLOAD_WRITE_BYTES {
                self.buffer = bytes;
                return Ok(());
            }
            if bytes.len() <= UPLOAD_MAX_WRITE_BYTES {
                return self.dispatch(daemon, bytes).await;
            }
        }
        self.push(daemon, &bytes).await
    }

    /// Writes whatever is buffered and waits for every in-flight batch to finish.
    pub(super) async fn flush(&mut self, daemon: &DaemonClient) -> Result<(), DaemonClientError> {
        while !self.buffer.is_empty() {
            let batch_len = self.buffer.len().min(UPLOAD_MAX_WRITE_BYTES);
            let rest = self.buffer.split_off(batch_len);
            let batch = std::mem::replace(&mut self.buffer, rest);
            self.dispatch(daemon, batch).await?;
        }
        while !self.in_flight.is_empty() {
            self.await_oldest().await?;
        }
        Ok(())
    }

    /// Drains any contiguous leading writes that have already completed, then
    /// aborts every remaining in-flight daemon write and waits for their tasks
    /// to stop so subsequent cleanup or truncation cannot race a late write.
    pub(super) async fn abort(&mut self) {
        self.buffer.clear();
        while self
            .in_flight
            .front()
            .is_some_and(|(_, _, handle, _)| handle.is_finished())
        {
            let Some((expected, len, handle, _permit)) = self.in_flight.pop_front() else {
                break;
            };
            self.in_flight_bytes = self.in_flight_bytes.saturating_sub(len);
            match handle.await {
                Ok(Ok(written)) if written == expected => {
                    if let Some(next) = self.written.checked_add(written) {
                        self.written = next;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        while let Some((_, len, handle, _permit)) = self.in_flight.pop_front() {
            self.in_flight_bytes = self.in_flight_bytes.saturating_sub(len);
            handle.abort();
            let _ = handle.await;
        }
    }

    async fn dispatch(
        &mut self,
        daemon: &DaemonClient,
        data: Vec<u8>,
    ) -> Result<(), DaemonClientError> {
        let len = data.len();
        let expected =
            i64::try_from(len).map_err(|_| DaemonClientError::InvalidFrame("file write length"))?;
        let offset = self.next_offset;
        let next = offset
            .checked_add(expected)
            .ok_or(DaemonClientError::InvalidFrame("file write offset"))?;

        if self.max_in_flight <= 1 {
            let written = write_batch(daemon.clone(), self.path.clone(), offset, data).await?;
            if written != expected {
                return Err(DaemonClientError::InvalidFrame("file write"));
            }
            self.next_offset = next;
            self.written = next;
            return Ok(());
        }

        let permit = loop {
            while self.in_flight.len() >= self.max_in_flight
                || (!self.in_flight.is_empty()
                    && self.in_flight_bytes.saturating_add(len) > UPLOAD_MAX_IN_FLIGHT_BYTES)
            {
                self.await_oldest().await?;
            }
            if let Some(permit) = self.budget.try_acquire(len) {
                break Some(permit);
            }
            // Always allow at least one in-flight write per stream so a
            // saturated replica budget degrades concurrency instead of stalling.
            if self.in_flight.is_empty() {
                break None;
            }
            self.await_oldest().await?;
        };
        self.next_offset = next;
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(len);
        let client = daemon.clone();
        let path = self.path.clone();
        let handle = tokio::spawn(write_batch(client, path, offset, data));
        self.in_flight.push_back((expected, len, handle, permit));
        Ok(())
    }

    /// Whether any daemon writes are currently in flight.
    pub(super) fn has_in_flight(&self) -> bool {
        !self.in_flight.is_empty()
    }

    /// Awaits the oldest in-flight write and advances [`Self::written`].
    ///
    /// Cancel-safe: the handle remains in `in_flight` until it completes so
    /// dropping this future in a `tokio::select!` never orphans the write task.
    pub(super) async fn await_oldest(&mut self) -> Result<(), DaemonClientError> {
        let Some((_, _, handle, _)) = self.in_flight.front_mut() else {
            return Ok(());
        };
        let outcome = handle.await;
        let Some((expected, len, _, _permit)) = self.in_flight.pop_front() else {
            return Ok(());
        };
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(len);
        let written = match outcome {
            Ok(Ok(written)) => written,
            Ok(Err(error)) => {
                self.abort().await;
                return Err(error);
            }
            Err(_) => {
                self.abort().await;
                return Err(DaemonClientError::RequestClosed);
            }
        };
        if written != expected {
            self.abort().await;
            return Err(DaemonClientError::InvalidFrame("file write"));
        }
        self.written = self
            .written
            .checked_add(written)
            .ok_or(DaemonClientError::InvalidFrame("file write offset"))?;
        Ok(())
    }
}

impl Drop for StagedWrites {
    fn drop(&mut self) {
        while let Some((_, _, handle, _permit)) = self.in_flight.pop_front() {
            handle.abort();
        }
    }
}

async fn write_batch(
    daemon: DaemonClient,
    path: String,
    offset: i64,
    data: Vec<u8>,
) -> Result<i64, DaemonClientError> {
    upload_mutation(daemon.write_file(v1::WriteRequest { path, offset, data })).await
}
