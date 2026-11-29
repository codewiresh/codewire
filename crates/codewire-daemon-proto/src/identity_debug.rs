//! `Debug` for an identity bridge issued token, whose `token` is marked
//! `debug_redact`, which prost's derived `Debug` ignores. build.rs names it in
//! `SKIP_DEBUG`.

use std::fmt;

use crate::daemon::v1::IdentityBridgeIssuedToken;

impl fmt::Debug for IdentityBridgeIssuedToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityBridgeIssuedToken")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_token_debug_never_prints_jwt() {
        let token = IdentityBridgeIssuedToken {
            token: "synthetic-local-identity-jwt-value".to_owned(),
            expires_at: 1_800_000_000,
        };
        let printed = format!("{token:?}");
        assert!(
            !printed.contains("synthetic-local-identity-jwt-value"),
            "{printed}"
        );
        assert!(printed.contains("[REDACTED]"), "{printed}");
        assert!(printed.contains("1800000000"), "{printed}");
    }
}
