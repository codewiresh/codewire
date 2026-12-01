//! Multi-frame streaming Zstandard reader for OCI `tar+zstd` layers.
//!
//! `ruzstd::decoding::StreamingDecoder` stops after a single zstd frame and
//! rejects skippable frames. OCI `tar+zstd` layers (including `zstd:chunked`)
//! may concatenate multiple frames and interleave skippable frames, so this
//! wrapper advances across frame boundaries, skips skippable frames cleanly,
//! and rejects trailing non-zstd bytes identically to `flate2::MultiGzDecoder`.

use std::io::{self, ErrorKind, Read};

use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameState {
    BetweenFrames,
    InFrame,
    Eof,
}

/// Streaming decoder over one or more concatenated Zstandard frames.
pub(crate) struct MultiZstdDecoder<R: Read> {
    source: R,
    decoder: FrameDecoder,
    state: FrameState,
}

impl<R: Read> MultiZstdDecoder<R> {
    pub(crate) fn new(source: R) -> Self {
        Self {
            source,
            decoder: FrameDecoder::new(),
            state: FrameState::BetweenFrames,
        }
    }

    pub(crate) fn into_inner(self) -> R {
        self.source
    }

    /// Initialize the next non-skippable frame, or transition to `Eof` when
    /// `self.source` is cleanly exhausted on a frame boundary.
    fn advance_frame(&mut self) -> io::Result<()> {
        loop {
            let mut first = [0_u8; 1];
            match self.source.read(&mut first)? {
                0 => {
                    self.state = FrameState::Eof;
                    return Ok(());
                }
                _ => {
                    let mut prefixed = PrefixedRead {
                        first: Some(first[0]),
                        rest: &mut self.source,
                    };
                    match self.decoder.init(&mut prefixed) {
                        Ok(()) => {
                            self.state = FrameState::InFrame;
                            return Ok(());
                        }
                        Err(FrameDecoderError::ReadFrameHeaderError(
                            ReadFrameHeaderError::SkipFrame { length, .. },
                        )) => {
                            skip_exact(&mut self.source, u64::from(length))?;
                        }
                        Err(error) => {
                            return Err(io::Error::new(ErrorKind::InvalidData, error));
                        }
                    }
                }
            }
        }
    }
}

impl<R: Read> Read for MultiZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                FrameState::Eof => return Ok(0),
                FrameState::BetweenFrames => {
                    self.advance_frame()?;
                }
                FrameState::InFrame => {
                    while self.decoder.can_collect() < buf.len() && !self.decoder.is_finished() {
                        let needed = buf.len() - self.decoder.can_collect();
                        self.decoder
                            .decode_blocks(
                                &mut self.source,
                                BlockDecodingStrategy::UptoBytes(needed),
                            )
                            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
                    }
                    if self.decoder.can_collect() > 0 {
                        return self.decoder.read(buf);
                    }
                    if self.decoder.is_finished() {
                        self.state = FrameState::BetweenFrames;
                    }
                }
            }
        }
    }
}

/// Prepends one peeked byte in front of `rest` so `FrameDecoder::init` can
/// inspect a frame header without losing the byte used to detect clean EOF.
struct PrefixedRead<'a, R: Read> {
    first: Option<u8>,
    rest: &'a mut R,
}

impl<R: Read> Read for PrefixedRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(byte) = self.first.take() {
            buf[0] = byte;
            if buf.len() == 1 {
                return Ok(1);
            }
            let tail = self.rest.read(&mut buf[1..])?;
            return Ok(1 + tail);
        }
        self.rest.read(buf)
    }
}

fn skip_exact<R: Read>(source: &mut R, bytes: u64) -> io::Result<()> {
    let skipped = io::copy(&mut source.take(bytes), &mut io::sink())?;
    if skipped != bytes {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "truncated zstd skippable frame",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;

    fn skippable_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&0x184D_2A50_u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn decodes_concatenated_frames_and_skippable_frames() {
        let first = b"hello from frame one ".repeat(64);
        let second = b"and frame two!".repeat(64);
        let mut archive = compress_to_vec(first.as_slice(), CompressionLevel::Fastest);
        archive.extend_from_slice(&skippable_frame(b"zstd:chunked-metadata"));
        archive.extend_from_slice(&compress_to_vec(
            second.as_slice(),
            CompressionLevel::Fastest,
        ));

        let mut decoder = MultiZstdDecoder::new(Cursor::new(archive));
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded).unwrap();
        let mut expected = first;
        expected.extend_from_slice(&second);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn rejects_trailing_garbage_and_truncated_skippable_frame() {
        let mut trailing = compress_to_vec(&b"valid frame"[..], CompressionLevel::Fastest);
        trailing.extend_from_slice(b"not-zstd");
        let mut decoder = MultiZstdDecoder::new(Cursor::new(trailing));
        let mut out = Vec::new();
        let error = decoder.read_to_end(&mut out).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);

        let mut truncated_skip = compress_to_vec(&b"valid"[..], CompressionLevel::Fastest);
        truncated_skip.extend_from_slice(&0x184D_2A50_u32.to_le_bytes());
        truncated_skip.extend_from_slice(&16_u32.to_le_bytes());
        truncated_skip.extend_from_slice(b"short");
        let mut decoder = MultiZstdDecoder::new(Cursor::new(truncated_skip));
        let mut out = Vec::new();
        let error = decoder.read_to_end(&mut out).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    }
}
