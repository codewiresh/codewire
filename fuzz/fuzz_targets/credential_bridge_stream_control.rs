//! Upgraded WebSocket and streaming byte-channel frames cross the credential
//! bridge boundary (`codewire-credential-bridge/src/upgraded_stream.rs`).
//! `StreamControl` enforces chunk size, flow-control credit windows, half-close
//! ordering, and reset semantics. Driving arbitrary sequences of `deliver`,
//! `credit`, `close`, and `abort` must never panic, overflow credit counters,
//! or accept out-of-bounds frames.
#![no_main]

use bytes::Bytes;
use codewire_credential_bridge::upgraded_stream::{
    StreamClose, StreamCredits, StreamFrame, StreamProtocolError, StreamSink, pump,
};
use codewire_daemon_proto::CREDENTIAL_BRIDGE_MAX_BODY_CHUNK_BYTES;
use libfuzzer_sys::fuzz_target;

struct NullSink;

impl StreamSink for NullSink {
    async fn send(&self, _frame: StreamFrame) -> Result<(), ()> {
        Ok(())
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
}

fuzz_target!(|input: &[u8]| {
    let mut cursor = Cursor(input);
    let send = cursor.u32().unwrap_or(0);
    let granted = cursor.u32().unwrap_or(0);
    let (_peer, local) = tokio::io::duplex(64);
    let (control, _running) = pump(local, NullSink, StreamCredits { send, granted });

    let mut reset = false;
    let mut peer_closed = false;

    for _ in 0..128 {
        let Some(op) = cursor.u8() else { break };
        match op % 5 {
            0 => {
                let len = usize::from(cursor.u16().unwrap_or(0));
                let bounded = len
                    .min(cursor.0.len())
                    .min(CREDENTIAL_BRIDGE_MAX_BODY_CHUNK_BYTES + 16);
                let Some(bytes) = cursor.take(bounded) else {
                    break;
                };
                let res = control.deliver(Bytes::copy_from_slice(bytes));
                if bytes.is_empty() || bytes.len() > CREDENTIAL_BRIDGE_MAX_BODY_CHUNK_BYTES {
                    assert_eq!(res, Err(StreamProtocolError::DataSize));
                } else if reset {
                    assert_eq!(res, Ok(()));
                } else if peer_closed {
                    assert_eq!(res, Err(StreamProtocolError::AfterClose));
                }
            }
            1 => {
                let bytes = cursor.u32().unwrap_or(0);
                let res = control.credit(bytes);
                if reset {
                    assert_eq!(res, Ok(()));
                } else if bytes == 0 {
                    assert_eq!(res, Err(StreamProtocolError::Credit));
                }
            }
            2 => {
                let res = control.close(StreamClose::HalfClose);
                if reset {
                    assert_eq!(res, Ok(()));
                } else if peer_closed {
                    assert_eq!(res, Err(StreamProtocolError::AfterClose));
                } else {
                    assert_eq!(res, Ok(()));
                    peer_closed = true;
                }
            }
            3 => {
                assert_eq!(control.close(StreamClose::Reset), Ok(()));
                reset = true;
            }
            _ => {
                control.abort();
                reset = true;
            }
        }
    }
});
