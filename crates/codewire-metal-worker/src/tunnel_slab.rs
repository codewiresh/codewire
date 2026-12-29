//! Adaptive reusable [`bytes::BytesMut`] slab for HTTP/2 tunnel streaming.
//!
//! Starts at 8 KiB so idle and interactive terminal/exec tunnels consume
//! minimal memory, grows up to 256 KiB under sustained bulk throughput, and
//! reuses the underlying allocation via [`BytesMut::split`] +
//! [`BytesMut::reserve`] without per-read heap allocations once sent slices
//! are released.

use bytes::{Bytes, BytesMut};

/// Initial and minimum slab capacity (8 KiB).
pub const H2_TUNNEL_SLAB_MIN_BYTES: usize = 8 * 1024;
/// Maximum slab capacity under sustained bulk traffic (256 KiB).
pub const H2_TUNNEL_SLAB_MAX_BYTES: usize = 256 * 1024;
/// Consecutive small transfers before stepping the target capacity back down.
const SHRINK_HYSTERESIS_COUNT: u8 = 8;

/// Reusable adaptive [`BytesMut`] slab for zero-copy chunked streaming.
#[derive(Debug)]
pub struct AdaptiveBytesSlab {
    buf: BytesMut,
    target_capacity: usize,
    small_streak: u8,
}

impl Default for AdaptiveBytesSlab {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveBytesSlab {
    /// Create a new slab initialized at [`H2_TUNNEL_SLAB_MIN_BYTES`] (8 KiB).
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(H2_TUNNEL_SLAB_MIN_BYTES),
            target_capacity: H2_TUNNEL_SLAB_MIN_BYTES,
            small_streak: 0,
        }
    }

    /// Current adaptive target chunk size in bytes.
    #[must_use]
    pub fn target_capacity(&self) -> usize {
        self.target_capacity
    }

    /// Current spare capacity in the underlying [`BytesMut`].
    #[must_use]
    pub fn spare_capacity(&self) -> usize {
        self.buf.capacity() - self.buf.len()
    }

    /// Copy up to [`H2_TUNNEL_SLAB_MAX_BYTES`] from `src` into the slab and
    /// split off a zero-copy [`Bytes`] slice.
    pub fn copy_chunk(&mut self, src: &[u8]) -> Bytes {
        let to_copy = src.len().min(H2_TUNNEL_SLAB_MAX_BYTES);
        if to_copy == 0 {
            return Bytes::new();
        }
        let needed = self.target_capacity.max(to_copy);
        if self.buf.capacity() < to_copy {
            self.buf.reserve(needed);
        }
        self.buf.extend_from_slice(&src[..to_copy]);
        let chunk = self.buf.split().freeze();
        self.record_transfer(chunk.len());
        chunk
    }

    /// Ensure the slab has at least half of `target_capacity` spare bytes and
    /// return a mutable reference suitable for `AsyncReadExt::read_buf`.
    ///
    /// Using a `target_capacity / 2` floor avoids calling `BytesMut::reserve`
    /// while a just-frozen `Bytes` slice is still in flight in a bounded
    /// channel, allowing consecutive reads to share the same backing slab
    /// without per-read heap allocations.
    pub fn prepare_read_buf(&mut self) -> &mut BytesMut {
        let reserve_floor = (self.target_capacity / 2).max(1);
        if self.spare_capacity() < reserve_floor {
            self.buf.reserve(self.target_capacity);
        }
        &mut self.buf
    }

    /// Freeze the bytes written into [`Self::prepare_read_buf`] and update the
    /// adaptive target capacity.
    pub fn finish_read(&mut self) -> Bytes {
        if self.buf.is_empty() {
            return Bytes::new();
        }
        let chunk = self.buf.split().freeze();
        self.record_transfer(chunk.len());
        chunk
    }

    fn record_transfer(&mut self, bytes_transferred: usize) {
        if bytes_transferred >= self.target_capacity {
            self.small_streak = 0;
            self.target_capacity = self
                .target_capacity
                .saturating_mul(2)
                .min(H2_TUNNEL_SLAB_MAX_BYTES);
        } else if self.target_capacity > H2_TUNNEL_SLAB_MIN_BYTES
            && bytes_transferred <= self.target_capacity / 4
        {
            self.small_streak = self.small_streak.saturating_add(1);
            if self.small_streak >= SHRINK_HYSTERESIS_COUNT {
                self.small_streak = 0;
                self.target_capacity = (self.target_capacity / 2).max(H2_TUNNEL_SLAB_MIN_BYTES);
                if self.buf.is_empty() && self.buf.capacity() > self.target_capacity {
                    self.buf = BytesMut::with_capacity(self.target_capacity);
                }
            }
        } else {
            self.small_streak = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_at_8kib_and_grows_adaptively_to_256kib() {
        let mut slab = AdaptiveBytesSlab::new();
        assert_eq!(slab.target_capacity(), H2_TUNNEL_SLAB_MIN_BYTES);
        assert_eq!(slab.spare_capacity(), H2_TUNNEL_SLAB_MIN_BYTES);

        let expected_steps = [
            16 * 1024,
            32 * 1024,
            64 * 1024,
            128 * 1024,
            H2_TUNNEL_SLAB_MAX_BYTES,
            H2_TUNNEL_SLAB_MAX_BYTES,
        ];
        for expected in expected_steps {
            let input = vec![0xAB_u8; slab.target_capacity()];
            let chunk = slab.copy_chunk(&input);
            assert_eq!(chunk.len(), input.len());
            assert_eq!(slab.target_capacity(), expected);
        }
    }

    #[test]
    fn reclaims_existing_buffer_with_zero_reallocation_once_released() {
        let mut slab = AdaptiveBytesSlab::new();
        let half = H2_TUNNEL_SLAB_MIN_BYTES / 2;
        let payload = vec![0x42_u8; half];

        // First 4 KiB chunk takes the first half of the 8 KiB slab; second 4 KiB
        // chunk takes the second half; once released, the third 4 KiB chunk
        // reclaims the exact base pointer in place with zero heap allocation.
        let c1 = slab.copy_chunk(&payload);
        let base_ptr = c1.as_ptr();
        drop(c1);

        let c2 = slab.copy_chunk(&payload);
        assert_eq!(
            c2.as_ptr(),
            // SAFETY: computing expected offset within the 8 KiB slab for address comparison only.
            unsafe { base_ptr.add(half) },
            "second chunk should slice remaining slab tail without reallocating"
        );
        drop(c2);

        let c3 = slab.copy_chunk(&payload);
        assert_eq!(
            c3.as_ptr(),
            base_ptr,
            "released slab must reclaim the base allocation in place with zero heap reallocation"
        );
    }

    #[test]
    fn shrinks_back_down_after_sustained_small_transfers() {
        let mut slab = AdaptiveBytesSlab::new();
        let big = vec![0x11_u8; H2_TUNNEL_SLAB_MAX_BYTES];
        for _ in 0..6 {
            let _ = slab.copy_chunk(&big);
        }
        assert_eq!(slab.target_capacity(), H2_TUNNEL_SLAB_MAX_BYTES);

        // Sustained 64-byte interactive writes step target_capacity back down to 8 KiB.
        for _ in 0..(usize::from(SHRINK_HYSTERESIS_COUNT) * 6) {
            let chunk = slab.copy_chunk(&[b'x'; 64]);
            assert_eq!(chunk.len(), 64);
        }
        assert_eq!(slab.target_capacity(), H2_TUNNEL_SLAB_MIN_BYTES);
        assert!(slab.spare_capacity() <= H2_TUNNEL_SLAB_MIN_BYTES);
    }

    #[test]
    fn prepare_and_finish_read_round_trips_and_caps_copy() {
        let mut slab = AdaptiveBytesSlab::new();
        let buf = slab.prepare_read_buf();
        buf.extend_from_slice(b"hello-vsock");
        let chunk = slab.finish_read();
        assert_eq!(&chunk[..], b"hello-vsock");
        assert_eq!(slab.target_capacity(), H2_TUNNEL_SLAB_MIN_BYTES);

        // copy_chunk caps at H2_TUNNEL_SLAB_MAX_BYTES.
        let huge = vec![0x99_u8; H2_TUNNEL_SLAB_MAX_BYTES + 4096];
        let capped = slab.copy_chunk(&huge);
        assert_eq!(capped.len(), H2_TUNNEL_SLAB_MAX_BYTES);
    }

    #[test]
    fn prepare_read_buf_reuses_slab_while_previous_chunk_is_in_flight() {
        let mut slab = AdaptiveBytesSlab::new();
        let first_len = 2048;

        let buf1 = slab.prepare_read_buf();
        buf1.extend_from_slice(&vec![0xAA_u8; first_len]);
        let in_flight = slab.finish_read();
        let base_ptr = in_flight.as_ptr();

        // While `in_flight` is still alive (refcount > 1, e.g. queued in an
        // mpsc channel), `spare_capacity()` is 6 KiB >= 4 KiB (`target / 2`),
        // so `prepare_read_buf` must reuse the same backing allocation rather
        // than allocating a fresh buffer.
        let buf2 = slab.prepare_read_buf();
        buf2.extend_from_slice(&vec![0xBB_u8; first_len]);
        let second = slab.finish_read();

        assert_eq!(
            second.as_ptr(),
            // SAFETY: pointer offset within the same 8 KiB backing slab for address comparison.
            unsafe { base_ptr.add(first_len) },
            "second read must reuse the existing slab while the first chunk is still in flight"
        );
        drop(in_flight);
        drop(second);
    }
}
