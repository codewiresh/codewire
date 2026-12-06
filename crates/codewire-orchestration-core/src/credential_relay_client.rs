//! Shared broker client primitives used by both `egress` (interception CA)
//! and `worker::credential_relay`.

use tokio::io::AsyncReadExt as _;
use zeroize::Zeroizing;

/// The public broker trust mounted from `codewire-credential-broker-roots`.
pub const CREDENTIAL_RELAY_BROKER_ROOTS_FILE: &str =
    "/run/codewire-credentials/broker-roots/ca.crt";

/// Maximum projected relay token size accepted from disk.
pub const MAX_RELAY_TOKEN_BYTES: usize = 16 * 1024;

pub fn canonical_relay_token(token: &[u8]) -> bool {
    !token.is_empty()
        && token.len() <= MAX_RELAY_TOKEN_BYTES
        && token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Orchestration's projected relay token, reread for every epoch so kubelet's
/// rotation reaches the next admission.
#[allow(clippy::result_unit_err)]
pub async fn read_relay_token(path: &std::path::Path) -> Result<Zeroizing<String>, ()> {
    let file = tokio::fs::File::open(path).await.map_err(|_| ())?;
    let metadata = file.metadata().await.map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > MAX_RELAY_TOKEN_BYTES as u64 {
        return Err(());
    }
    let mut token = Zeroizing::new(String::with_capacity(2048));
    file.take((MAX_RELAY_TOKEN_BYTES + 1) as u64)
        .read_to_string(&mut token)
        .await
        .map_err(|_| ())?;
    if !canonical_relay_token(token.as_bytes()) {
        return Err(());
    }
    Ok(token)
}

/// Write the current span's W3C trace context into gRPC metadata for
/// orchestration's private TLS calls to the credential service
/// (docs/CONFIGURATION.md, "Tracing"). Never called for an external address.
pub fn inject_broker_trace_metadata(metadata: &mut tonic::metadata::MetadataMap) {
    let mut headers = axum::http::HeaderMap::new();
    codewire_server_core::obs::inject_http_headers(&mut headers);
    for name in ["traceparent", "tracestate"] {
        if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok())
            && let Ok(parsed) = tonic::metadata::MetadataValue::try_from(value)
        {
            metadata.insert(name, parsed);
        }
    }
}
