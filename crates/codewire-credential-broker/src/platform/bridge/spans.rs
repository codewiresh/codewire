//! Secret-free child spans for private `CredentialBrokerService` RPCs
//! (docs/CONFIGURATION.md, "Tracing").
//!
//! Every attribute is a canonical UUID, a count or a closed static label.
//! Never record tokens, handles, placeholders, certificates, keys or hostnames.

use std::future::Future;

use tracing::Instrument as _;
use uuid::Uuid;

const TARGET: &str = "codewire_credential_broker::platform::bridge";

pub(super) fn in_span<F: Future>(
    span: tracing::Span,
    future: F,
) -> tracing::instrument::Instrumented<F> {
    future.instrument(span)
}

pub(super) fn ensure_interception_ca(pod_uid: &str) -> tracing::Span {
    let span = tracing::debug_span!(
        target: TARGET,
        "credential_broker.ensure_interception_ca",
        otel.name = "credential_broker.ensure_interception_ca",
        pod_uid = tracing::field::Empty,
    );
    if let Ok(uid) = Uuid::parse_str(pod_uid) {
        span.record("pod_uid", tracing::field::display(uid));
    }
    span
}

pub(super) fn sign_interception_leaves() -> tracing::Span {
    tracing::debug_span!(
        target: TARGET,
        "credential_broker.sign_interception_leaves",
        otel.name = "credential_broker.sign_interception_leaves",
        environment_id = tracing::field::Empty,
        pod_uid = tracing::field::Empty,
        host_count = tracing::field::Empty,
    )
}

pub(super) fn admit_epoch() -> tracing::Span {
    tracing::debug_span!(
        target: TARGET,
        "credential_broker.admit_epoch",
        otel.name = "credential_broker.admit_epoch",
        environment_id = tracing::field::Empty,
        intercepted = tracing::field::Empty,
    )
}

pub(super) fn join_front_door() -> tracing::Span {
    tracing::debug_span!(
        target: TARGET,
        "credential_broker.join_front_door",
        otel.name = "credential_broker.join_front_door",
        environment_id = tracing::field::Empty,
    )
}
