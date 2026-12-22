//! Lexicographically sortable Crockford Base32 ULIDs for immutable
//! object-storage blob keys (`orgs/<org_id>/blobs/<ulid>`).

use ring::rand::{SecureRandom, SystemRandom};
use time::OffsetDateTime;

const CROCKFORD_LOWER: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Generate a 26-character lowercase Crockford Base32 ULID from the current
/// UTC timestamp (48-bit milliseconds) and 80 bits of OS CSPRNG randomness.
pub fn new_ulid() -> String {
    let ts_ms =
        u64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(0);
    let mut entropy = [0u8; 10];
    let rng = SystemRandom::new();
    // OS CSPRNG failure is unrecoverable; fall back to uuid v4 bytes if ever
    // signalled so callers cannot panic on a transient syscall error.
    if rng.fill(&mut entropy).is_err() {
        let fallback = uuid::Uuid::new_v4();
        entropy.copy_from_slice(&fallback.as_bytes()[..10]);
    }
    encode_ulid(ts_ms, &entropy)
}

/// Encode a 48-bit millisecond timestamp and 80-bit randomness into a 26-char
/// lowercase Crockford Base32 ULID.
pub fn encode_ulid(ts_ms: u64, rand_bytes: &[u8; 10]) -> String {
    let mut raw = [0u8; 16];
    let ts_be = ts_ms.to_be_bytes();
    raw[0..6].copy_from_slice(&ts_be[2..8]);
    raw[6..16].copy_from_slice(rand_bytes);
    let value = u128::from_be_bytes(raw);

    let mut out = [0u8; 26];
    for (idx, slot) in out.iter_mut().enumerate() {
        let shift = (25 - idx) * 5;
        let digit = usize::try_from((value >> shift) & 0x1f).unwrap_or(0);
        *slot = CROCKFORD_LOWER[digit];
    }
    // Every byte in `CROCKFORD_LOWER` is ASCII.
    String::from_utf8(out.to_vec()).unwrap_or_default()
}

/// Build an immutable per-organization blob key: `orgs/<org_id>/blobs/<ulid>`.
pub fn immutable_blob_key(org_id: &str) -> String {
    format!("orgs/{org_id}/blobs/{}", new_ulid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulid_is_26_crockford_chars_and_time_sortable() {
        let earlier = encode_ulid(1_700_000_000_000, &[0u8; 10]);
        let later = encode_ulid(1_700_000_000_001, &[0u8; 10]);
        assert_eq!(earlier.len(), 26);
        assert_eq!(later.len(), 26);
        assert!(earlier < later);
        assert!(earlier.bytes().all(|b| CROCKFORD_LOWER.contains(&b)));
    }

    #[test]
    fn immutable_blob_key_is_org_prefixed_and_unique() {
        let k1 = immutable_blob_key("org-123");
        let k2 = immutable_blob_key("org-123");
        assert!(k1.starts_with("orgs/org-123/blobs/"));
        assert!(k2.starts_with("orgs/org-123/blobs/"));
        assert_eq!(k1.len(), "orgs/org-123/blobs/".len() + 26);
        assert_ne!(k1, k2);
    }
}
