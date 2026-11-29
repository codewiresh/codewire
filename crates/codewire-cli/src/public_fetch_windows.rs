//! Windows public release channel check (`cw upgrade status` and update notice).
//! Uses the same compiled-in OpenPGP release key and HTTPS-only transport as Unix.

use std::time::Duration;

use codewire_cw_release::openpgp::ReleaseKey;
use codewire_cw_release::release::{ChannelEnvelope, MAX_JSON_BYTES};

#[path = "public_fetch/http.rs"]
mod http;

const TRUST_KEY: &[u8] = include_bytes!("../../../apps/cli/GPG_PUBLIC_KEY.asc");
const TRUST_FINGERPRINT: &str = "A38FF6BC6623FCA611A7A32B5EFBF0F4A5870815";

/// The release host, as messages name it.
pub(crate) const RELEASE_HOST: &str = http::HOST;

/// The stable channel's release tag, verified with the compiled-in release key.
pub(crate) async fn stable_release(deadline: Duration) -> anyhow::Result<String> {
    let http = http::FixedHttp::new()?;
    let read = async {
        let verifier = ReleaseKey::import(TRUST_KEY, TRUST_FINGERPRINT)?;
        let bytes = http
            .read("cw/v1/channels/stable.json", MAX_JSON_BYTES, None)
            .await?;
        let channel = ChannelEnvelope::decode(&bytes)?;
        verifier.verify(
            &channel.pointer.signing_bytes()?,
            channel.signature.as_bytes(),
        )?;
        anyhow::Ok(channel.pointer.release_tag)
    };
    tokio::time::timeout(deadline, read)
        .await
        .map_err(|_| anyhow::anyhow!("the server {} didn't answer in time", http::HOST))?
}
