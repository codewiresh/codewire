//! Per-boot capability preface for host-facing `AF_VSOCK` relays (#8584).
//!
//! Hosted `standard` VMs isolate the workspace container's network namespace
//! via `/proc/sys/net/vsock/child_ns_mode = local` so workload processes cannot
//! dial `VMADDR_CID_HOST`. As defense in depth, guest PID 1's root-namespace
//! Unix-to-vsock relays (`sleep_relay`, `api_relay`) also prepend a per-boot
//! 40-byte capability preface derived from the boot's secret `HostedControlKey`
//! material (`token`, `vm_id`, `generation`) and bound to the target host vsock
//! port (`7784` or `7785`). Any direct vsock dial that bypasses guest PID 1's
//! `0600` Unix sockets lacks the boot token and is rejected fail-closed.

use std::fmt;

use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use uuid::Uuid;

use crate::hosted_control::HostedControlError;

/// Length of a serialized [`VsockRelayPreface`]: 8-byte magic + 32-byte HMAC tag.
pub const VSOCK_RELAY_PREFACE_LEN: usize = 40;

const PREFACE_MAGIC: &[u8; 8] = b"CWVAUTH1";
const PREFACE_DOMAIN: &[u8] = b"codewire-host-vsock-relay-auth-v1\0";
const TOKEN_MIN_LEN: usize = 32;
const TOKEN_MAX_LEN: usize = 512;

type HmacSha256 = Hmac<Sha256>;

/// Per-boot, per-port capability preface authenticating guest PID 1's relay
/// connections to host-facing `AF_VSOCK` listeners (`7784`, `7785`).
#[derive(Clone)]
pub struct VsockRelayPreface([u8; VSOCK_RELAY_PREFACE_LEN]);

impl VsockRelayPreface {
    /// Derives the 40-byte preface for `(token, vm_id, generation, port)`.
    ///
    /// Uses the same boot-token and identity validation as
    /// [`crate::hosted_control::HostedControlKey::derive`].
    pub fn derive(
        token: &str,
        vm_id: Uuid,
        generation: u64,
        port: u32,
    ) -> Result<Self, HostedControlError> {
        if !(TOKEN_MIN_LEN..=TOKEN_MAX_LEN).contains(&token.len())
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(HostedControlError::InvalidToken);
        }
        if vm_id.is_nil() || generation == 0 || port == 0 {
            return Err(HostedControlError::InvalidIdentity);
        }
        let mut mac = HmacSha256::new_from_slice(token.as_bytes())
            .map_err(|_| HostedControlError::InvalidToken)?;
        mac.update(PREFACE_DOMAIN);
        mac.update(vm_id.as_bytes());
        mac.update(&generation.to_le_bytes());
        mac.update(&port.to_le_bytes());
        let tag: [u8; 32] = mac.finalize().into_bytes().into();

        let mut bytes = [0_u8; VSOCK_RELAY_PREFACE_LEN];
        bytes[..PREFACE_MAGIC.len()].copy_from_slice(PREFACE_MAGIC);
        bytes[PREFACE_MAGIC.len()..].copy_from_slice(&tag);
        Ok(Self(bytes))
    }

    /// Raw 40-byte wire representation written at the start of a vsock stream.
    pub fn as_bytes(&self) -> &[u8; VSOCK_RELAY_PREFACE_LEN] {
        &self.0
    }

    /// Constant-time comparison against a received preface slice.
    pub fn verify(&self, candidate: &[u8]) -> bool {
        if candidate.len() != VSOCK_RELAY_PREFACE_LEN {
            return false;
        }
        let mut diff = 0_u8;
        for (&expected, &actual) in self.0.iter().zip(candidate.iter()) {
            diff |= expected ^ actual;
        }
        std::hint::black_box(diff) == 0
    }
}

impl fmt::Debug for VsockRelayPreface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VsockRelayPreface([REDACTED])")
    }
}

impl Drop for VsockRelayPreface {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Writes the 40-byte capability preface to the start of a newly connected
/// host-facing vsock stream.
#[cfg(target_os = "linux")]
pub async fn write_preface<W>(stream: &mut W, preface: &VsockRelayPreface) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;

    stream.write_all(preface.as_bytes()).await?;
    stream.flush().await
}

/// Reads and verifies the 40-byte capability preface from the start of an
/// accepted host-side hybrid-vsock stream within `timeout`.
///
/// Fails closed (`false`) on timeout, EOF, I/O error, wrong magic, or tag
/// mismatch.
#[cfg(target_os = "linux")]
pub async fn verify_stream_preface<R>(
    stream: &mut R,
    expected: &VsockRelayPreface,
    timeout: std::time::Duration,
) -> bool
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let mut received = [0_u8; VSOCK_RELAY_PREFACE_LEN];
    let read = tokio::time::timeout(timeout, stream.read_exact(&mut received)).await;
    matches!(read, Ok(Ok(_))) && expected.verify(&received)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(byte: char) -> String {
        byte.to_string().repeat(64)
    }

    #[test]
    fn preface_binds_token_vm_id_generation_and_port() {
        let vm_a = Uuid::from_u128(1);
        let vm_b = Uuid::from_u128(2);
        let base = VsockRelayPreface::derive(&token('a'), vm_a, 1, 7784).unwrap();
        let same = VsockRelayPreface::derive(&token('a'), vm_a, 1, 7784).unwrap();
        assert!(base.verify(same.as_bytes()));
        assert_eq!(&base.as_bytes()[..8], PREFACE_MAGIC);

        let diff_token = VsockRelayPreface::derive(&token('b'), vm_a, 1, 7784).unwrap();
        let diff_vm = VsockRelayPreface::derive(&token('a'), vm_b, 1, 7784).unwrap();
        let diff_gen = VsockRelayPreface::derive(&token('a'), vm_a, 2, 7784).unwrap();
        let diff_port = VsockRelayPreface::derive(&token('a'), vm_a, 1, 7785).unwrap();

        assert!(!base.verify(diff_token.as_bytes()));
        assert!(!base.verify(diff_vm.as_bytes()));
        assert!(!base.verify(diff_gen.as_bytes()));
        assert!(!base.verify(diff_port.as_bytes()));
    }

    #[test]
    fn preface_rejects_invalid_inputs_and_malformed_candidates() {
        let vm = Uuid::from_u128(9);
        assert_eq!(
            VsockRelayPreface::derive("short", vm, 1, 7784).unwrap_err(),
            HostedControlError::InvalidToken
        );
        assert_eq!(
            VsockRelayPreface::derive(&token('a'), Uuid::nil(), 1, 7784).unwrap_err(),
            HostedControlError::InvalidIdentity
        );
        assert_eq!(
            VsockRelayPreface::derive(&token('a'), vm, 0, 7784).unwrap_err(),
            HostedControlError::InvalidIdentity
        );
        assert_eq!(
            VsockRelayPreface::derive(&token('a'), vm, 1, 0).unwrap_err(),
            HostedControlError::InvalidIdentity
        );

        let valid = VsockRelayPreface::derive(&token('a'), vm, 1, 7784).unwrap();
        assert!(!valid.verify(b"suspend\n"));
        assert!(!valid.verify(&valid.as_bytes()[..39]));
        let mut flipped = *valid.as_bytes();
        flipped[VSOCK_RELAY_PREFACE_LEN - 1] ^= 0x01;
        assert!(!valid.verify(&flipped));
        assert_eq!(format!("{valid:?}"), "VsockRelayPreface([REDACTED])");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn stream_preface_round_trip_preserves_following_payload() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let expected =
            VsockRelayPreface::derive(&token('c'), Uuid::from_u128(42), 3, 7785).unwrap();
        let wrong = VsockRelayPreface::derive(&token('c'), Uuid::from_u128(42), 3, 7784).unwrap();

        let (mut client, mut server) = tokio::io::duplex(128);
        write_preface(&mut client, &expected).await.unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        client.shutdown().await.unwrap();

        assert!(verify_stream_preface(&mut server, &expected, Duration::from_secs(5)).await);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"GET / HTTP/1.1\r\n");

        // Wrong preface fails closed.
        let (mut bad_client, mut bad_server) = tokio::io::duplex(128);
        write_preface(&mut bad_client, &wrong).await.unwrap();
        bad_client.shutdown().await.unwrap();
        assert!(!verify_stream_preface(&mut bad_server, &expected, Duration::from_secs(5)).await);

        // Raw unauthenticated payload fails closed.
        let (mut raw_client, mut raw_server) = tokio::io::duplex(128);
        raw_client.write_all(b"suspend\n").await.unwrap();
        raw_client.shutdown().await.unwrap();
        assert!(!verify_stream_preface(&mut raw_server, &expected, Duration::from_secs(5)).await);
    }
}
