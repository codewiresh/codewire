//! Byte-bounded request body streaming for multimodal LLM API routes.
//!
//! Enforces the route's request body cap (`CREDENTIAL_BRIDGE_MAX_LLM_REQUEST_BYTES`)
//! on the broker without buffering the full body in memory: declared
//! `Content-Length` values above the cap fail before any credential lease or
//! upstream dial, and streamed chunks are counted as they pass through so
//! exceeding the cap aborts the upstream request and reports
//! [`BrokerRequestError::BodyTooLarge`] (HTTP 413).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use codewire_daemon_proto::CREDENTIAL_BRIDGE_MAX_LLM_REQUEST_BYTES;
use futures::Stream;
use http::{HeaderMap, header::CONTENT_LENGTH};

use super::{BrokerRequestBodyStream, BrokerRequestError};

/// Reject a declared `Content-Length` above the multimodal LLM request cap
/// before taking a lease or contacting the provider.
pub(super) fn check_llm_content_length(headers: &HeaderMap) -> Result<(), BrokerRequestError> {
    let over = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|len| len > CREDENTIAL_BRIDGE_MAX_LLM_REQUEST_BYTES as u64);
    if over {
        return Err(BrokerRequestError::BodyTooLarge);
    }
    Ok(())
}

/// Shared flag recording whether a [`BoundedRequestBody`] tripped its byte cap.
#[derive(Clone, Default)]
pub(super) struct LimitExceeded(Arc<AtomicBool>);

impl LimitExceeded {
    pub(super) fn tripped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Promote an upstream error to [`BrokerRequestError::BodyTooLarge`] when
    /// the request stream itself aborted because it exceeded the byte cap.
    pub(super) fn map_error(&self, error: BrokerRequestError) -> BrokerRequestError {
        if self.tripped() {
            BrokerRequestError::BodyTooLarge
        } else {
            error
        }
    }
}

/// Wrap `stream` so it yields at most `CREDENTIAL_BRIDGE_MAX_LLM_REQUEST_BYTES`
/// bytes without buffering, returning the bounded stream and its trip flag.
pub(super) fn bound_llm_stream(
    stream: BrokerRequestBodyStream,
) -> (BrokerRequestBodyStream, LimitExceeded) {
    let exceeded = LimitExceeded::default();
    let bounded = BoundedRequestBody {
        inner: stream,
        limit: CREDENTIAL_BRIDGE_MAX_LLM_REQUEST_BYTES,
        seen: 0,
        exceeded: Arc::clone(&exceeded.0),
    };
    (Box::pin(bounded), exceeded)
}

struct BoundedRequestBody {
    inner: BrokerRequestBodyStream,
    limit: usize,
    seen: usize,
    exceeded: Arc<AtomicBool>,
}

impl Stream for BoundedRequestBody {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        match this.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let Some(next) = this
                    .seen
                    .checked_add(chunk.len())
                    .filter(|total| *total <= this.limit)
                else {
                    this.exceeded.store(true, Ordering::Release);
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request body exceeds limit",
                    ))));
                };
                this.seen = next;
                Poll::Ready(Some(Ok(chunk)))
            }
            other => other,
        }
    }
}
