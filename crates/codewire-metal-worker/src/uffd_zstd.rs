//! Fast native C `libzstd` compression and bounded streaming decompression for
//! `CWUFD02\0` packed RAM chunks, with automatic fallback to pure-Rust `ruzstd`.
//!
//! `cw-metal-worker`'s runtime container already ships the patched Debian
//! `libzstd1` shared library (`libzstd.so.1`). Loading it dynamically via
//! `dlopen` avoids pulling `zstd 0.13` / `zstd-sys` (which carry RUSTSEC
//! advisories) into the workspace dependency graph while delivering 3-6x faster
//! zstd encode/decode on Linux hosts and gracefully falling back to `ruzstd`
//! when `libzstd.so.1` is absent.

use std::io::Read as _;

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use crate::error::WorkerError;
use crate::uffd_packed::MAX_PACKED_UNCOMPRESSED_BYTES;

/// Active Zstandard codec backend name (`"libzstd"` or `"ruzstd"`).
pub fn zstd_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    if native::libzstd().is_some() {
        return "libzstd";
    }
    "ruzstd"
}

/// Compress bytes using Zstandard level 1 via native `libzstd` when available,
/// falling back to pure-Rust `ruzstd`.
pub fn compress_zstd_level1(input: &[u8]) -> Vec<u8> {
    #[cfg(target_os = "linux")]
    if let Some(lib) = native::libzstd()
        && let Ok(out) = lib.compress_level1(input)
    {
        return out;
    }
    compress_zstd_level1_ruzstd(input)
}

/// Decompress a Zstandard frame with a strict maximum output byte cap
/// (zip-bomb defense). Fails closed immediately if decoded output exceeds
/// `max_bytes` or if the frame is malformed or truncated.
pub fn decompress_zstd_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, WorkerError> {
    let cap = max_bytes.min(MAX_PACKED_UNCOMPRESSED_BYTES);
    #[cfg(target_os = "linux")]
    if let Some(lib) = native::libzstd() {
        return lib.decompress_bounded(compressed, cap);
    }
    decompress_zstd_bounded_ruzstd(compressed, cap)
}

/// Pure-Rust `ruzstd` level-1 encoder (fallback and cross-codec parity tests).
pub(crate) fn compress_zstd_level1_ruzstd(input: &[u8]) -> Vec<u8> {
    compress_to_vec(input, CompressionLevel::Fastest)
}

/// Pure-Rust `ruzstd` bounded streaming decoder (fallback and cross-codec
/// parity tests).
pub(crate) fn decompress_zstd_bounded_ruzstd(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, WorkerError> {
    let cap = max_bytes.min(MAX_PACKED_UNCOMPRESSED_BYTES);
    let mut decoder = StreamingDecoder::new(compressed).map_err(|err| {
        WorkerError::EpochFencingViolation(format!("invalid zstd frame header: {err}"))
    })?;
    let limit = u64::try_from(cap.saturating_add(1)).unwrap_or(u64::MAX);
    let mut out = Vec::new();
    let mut limited = (&mut decoder).take(limit);
    limited.read_to_end(&mut out).map_err(|err| {
        WorkerError::EpochFencingViolation(format!("zstd decompression failed: {err}"))
    })?;
    if out.len() > cap {
        return Err(WorkerError::EpochFencingViolation(format!(
            "decompressed CWUFD02 payload exceeds strict cap of {cap} bytes (zip-bomb defense)"
        )));
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
mod native {
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
    use std::sync::OnceLock;

    use crate::error::WorkerError;

    const STREAM_CHUNK_BYTES: usize = 128 * 1024;

    #[repr(C)]
    struct ZstdInBuffer {
        src: *const c_void,
        size: usize,
        pos: usize,
    }

    #[repr(C)]
    struct ZstdOutBuffer {
        dst: *mut c_void,
        size: usize,
        pos: usize,
    }

    type CompressBoundFn = unsafe extern "C" fn(usize) -> usize;
    type CompressFn =
        unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize, c_int) -> usize;
    type IsErrorFn = unsafe extern "C" fn(usize) -> c_uint;
    type GetErrorNameFn = unsafe extern "C" fn(usize) -> *const c_char;
    type CreateDStreamFn = unsafe extern "C" fn() -> *mut c_void;
    type FreeDStreamFn = unsafe extern "C" fn(*mut c_void) -> usize;
    type InitDStreamFn = unsafe extern "C" fn(*mut c_void) -> usize;
    type DecompressStreamFn =
        unsafe extern "C" fn(*mut c_void, *mut ZstdOutBuffer, *mut ZstdInBuffer) -> usize;

    pub(super) struct LibZstd {
        _handle: *mut c_void,
        compress_bound: CompressBoundFn,
        compress: CompressFn,
        is_error: IsErrorFn,
        get_error_name: GetErrorNameFn,
        create_dstream: CreateDStreamFn,
        free_dstream: FreeDStreamFn,
        init_dstream: InitDStreamFn,
        decompress_stream: DecompressStreamFn,
    }

    // SAFETY: All function pointers are immutable symbols resolved from a
    // process-lifetime `dlopen` handle, and `libzstd` compression/decompression
    // functions are thread-safe when operating on distinct contexts.
    unsafe impl Send for LibZstd {}
    // SAFETY: See `Send` justification above.
    unsafe impl Sync for LibZstd {}

    struct DStreamGuard<'a> {
        lib: &'a LibZstd,
        ptr: *mut c_void,
    }

    impl Drop for DStreamGuard<'_> {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was returned non-null by `ZSTD_createDStream`
            // and is freed exactly once here.
            let _ = unsafe { (self.lib.free_dstream)(self.ptr) };
        }
    }

    /// Resolve a required symbol from `handle`.
    ///
    /// # Safety
    /// `handle` must be a valid `dlopen` handle and `T` must match the C
    /// function signature of `symbol`.
    unsafe fn load_sym<T: Copy>(handle: *mut c_void, symbol: &CStr) -> Option<T> {
        // SAFETY: Caller guarantees `handle` is valid and `symbol` is NUL-terminated.
        let raw = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `T` matches the exact C ABI signature of `symbol`.
        Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&raw) })
    }

    fn load_libzstd() -> Option<LibZstd> {
        // SAFETY: Valid NUL-terminated library soname; `RTLD_LAZY | RTLD_LOCAL`
        // keeps symbols scoped without polluting global symbol resolution.
        let handle =
            unsafe { libc::dlopen(c"libzstd.so.1".as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return None;
        }
        // SAFETY: Each symbol name matches the stable libzstd 1.x C ABI.
        let loaded = unsafe {
            (|| {
                Some(LibZstd {
                    _handle: handle,
                    compress_bound: load_sym(handle, c"ZSTD_compressBound")?,
                    compress: load_sym(handle, c"ZSTD_compress")?,
                    is_error: load_sym(handle, c"ZSTD_isError")?,
                    get_error_name: load_sym(handle, c"ZSTD_getErrorName")?,
                    create_dstream: load_sym(handle, c"ZSTD_createDStream")?,
                    free_dstream: load_sym(handle, c"ZSTD_freeDStream")?,
                    init_dstream: load_sym(handle, c"ZSTD_initDStream")?,
                    decompress_stream: load_sym(handle, c"ZSTD_decompressStream")?,
                })
            })()
        };
        if loaded.is_none() {
            // SAFETY: `handle` is non-null and not retained on symbol-lookup failure.
            let _ = unsafe { libc::dlclose(handle) };
        }
        loaded
    }

    pub(super) fn libzstd() -> Option<&'static LibZstd> {
        static LIB: OnceLock<Option<LibZstd>> = OnceLock::new();
        LIB.get_or_init(load_libzstd).as_ref()
    }

    impl LibZstd {
        fn error_name(&self, code: usize) -> String {
            // SAFETY: `ZSTD_getErrorName` returns a static NUL-terminated C string.
            let ptr = unsafe { (self.get_error_name)(code) };
            if ptr.is_null() {
                return format!("code {code}");
            }
            // SAFETY: `ptr` is a non-null static C string owned by libzstd.
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned()
        }

        pub(super) fn compress_level1(&self, input: &[u8]) -> Result<Vec<u8>, WorkerError> {
            // SAFETY: `ZSTD_compressBound` is a pure size calculation.
            let bound = unsafe { (self.compress_bound)(input.len()) };
            // SAFETY: `ZSTD_isError` inspects the returned status code.
            if unsafe { (self.is_error)(bound) } != 0 {
                return Err(WorkerError::Uffd(format!(
                    "libzstd compressBound failed: {}",
                    self.error_name(bound)
                )));
            }
            let mut out = vec![0u8; bound];
            // SAFETY: `out` has capacity `bound` and `input` is a valid slice.
            let written = unsafe {
                (self.compress)(
                    out.as_mut_ptr().cast::<c_void>(),
                    out.len(),
                    input.as_ptr().cast::<c_void>(),
                    input.len(),
                    1,
                )
            };
            // SAFETY: `ZSTD_isError` inspects the returned status code.
            if unsafe { (self.is_error)(written) } != 0 {
                return Err(WorkerError::Uffd(format!(
                    "libzstd compress failed: {}",
                    self.error_name(written)
                )));
            }
            out.truncate(written);
            Ok(out)
        }

        pub(super) fn decompress_bounded(
            &self,
            compressed: &[u8],
            cap: usize,
        ) -> Result<Vec<u8>, WorkerError> {
            if compressed.is_empty() {
                return Err(WorkerError::EpochFencingViolation(
                    "invalid zstd frame header: empty input".into(),
                ));
            }
            // SAFETY: Allocates a fresh libzstd streaming decompression context.
            let raw_dstream = unsafe { (self.create_dstream)() };
            if raw_dstream.is_null() {
                return Err(WorkerError::Uffd(
                    "libzstd ZSTD_createDStream returned null".into(),
                ));
            }
            let dstream = DStreamGuard {
                lib: self,
                ptr: raw_dstream,
            };
            // SAFETY: `dstream.ptr` is a valid `ZSTD_DStream` owned by `dstream`.
            let init_rc = unsafe { (self.init_dstream)(dstream.ptr) };
            // SAFETY: `ZSTD_isError` inspects the returned status code.
            if unsafe { (self.is_error)(init_rc) } != 0 {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "libzstd ZSTD_initDStream failed: {}",
                    self.error_name(init_rc)
                )));
            }

            let mut in_buf = ZstdInBuffer {
                src: compressed.as_ptr().cast::<c_void>(),
                size: compressed.len(),
                pos: 0,
            };
            let chunk_cap = cap.saturating_add(1).clamp(1, STREAM_CHUNK_BYTES);
            let mut scratch = vec![0u8; chunk_cap];
            let mut out = Vec::new();

            loop {
                let mut out_buf = ZstdOutBuffer {
                    dst: scratch.as_mut_ptr().cast::<c_void>(),
                    size: scratch.len(),
                    pos: 0,
                };
                // SAFETY: `dstream.ptr` is initialized, `out_buf` points into
                // live `scratch`, and `in_buf` points into live `compressed`.
                let ret =
                    unsafe { (self.decompress_stream)(dstream.ptr, &mut out_buf, &mut in_buf) };
                // SAFETY: `ZSTD_isError` inspects the returned status code.
                if unsafe { (self.is_error)(ret) } != 0 {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "zstd decompression failed: {}",
                        self.error_name(ret)
                    )));
                }
                if out_buf.pos > 0 {
                    let next_len = out.len().saturating_add(out_buf.pos);
                    if next_len > cap {
                        return Err(WorkerError::EpochFencingViolation(format!(
                            "decompressed CWUFD02 payload exceeds strict cap of {cap} bytes (zip-bomb defense)"
                        )));
                    }
                    out.extend_from_slice(&scratch[..out_buf.pos]);
                }
                if ret == 0 {
                    if in_buf.pos >= in_buf.size {
                        break;
                    }
                    // Continue decoding any concatenated zstd frame under the same cap.
                    continue;
                }
                if in_buf.pos >= in_buf.size && out_buf.pos == 0 {
                    return Err(WorkerError::EpochFencingViolation(
                        "zstd decompression failed: truncated zstd frame".into(),
                    ));
                }
            }

            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_and_ruzstd_codecs_are_cross_compatible_and_enforce_caps() {
        let mut payload = vec![0u8; 256 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = u8::try_from((i * 31 + (i / 4096) * 7) % 251).expect("byte");
        }

        // Default backend (libzstd on Linux hosts with libzstd.so.1) -> ruzstd decode.
        let encoded_default = compress_zstd_level1(&payload);
        let decoded_by_ruzstd = decompress_zstd_bounded_ruzstd(&encoded_default, payload.len())
            .expect("ruzstd must decode default-compressed frame");
        assert_eq!(decoded_by_ruzstd, payload);

        // ruzstd encode -> default backend decode.
        let encoded_ruzstd = compress_zstd_level1_ruzstd(&payload);
        let decoded_by_default = decompress_zstd_bounded(&encoded_ruzstd, payload.len())
            .expect("default decoder must decode ruzstd-compressed frame");
        assert_eq!(decoded_by_default, payload);

        // Zip-bomb cap is strictly enforced.
        let err = decompress_zstd_bounded(&encoded_default, 64 * 1024)
            .expect_err("payload exceeding cap must fail closed");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Truncated frame fails closed.
        let truncated = &encoded_default[..encoded_default.len() / 2];
        let err = decompress_zstd_bounded(truncated, payload.len())
            .expect_err("truncated zstd frame must fail closed");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Empty input fails closed.
        let err =
            decompress_zstd_bounded(&[], 4096).expect_err("empty zstd input must fail closed");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
    }
}
