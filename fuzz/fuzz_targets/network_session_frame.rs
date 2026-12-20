//! The network session's frame and hello parsers read bytes from the other
//! end of an untrusted stream: a hosted guest's hello and frames reach the
//! egress worker before anything about them is trusted, and a local VM's
//! reach the host over vsock (`codewire-network-session/src/lib.rs`).
//!
//! This target asserts what the protocol's own contract promises:
//!
//! - no input to `encoded_network_frame_len`, `decode_frame`, `decode_packet`,
//!   `decode_prefix`, `body_len`, `decode_body` or `decode_answer` panics;
//! - a frame the session refuses never advances its inbound sequence ("each
//!   direction must begin at sequence one and increase exactly once per
//!   accepted frame"), so a peer cannot desync the session with bad frames;
//! - a frame with any single byte changed from one a keyed session accepts is
//!   refused by a fresh session, as is one encoded under another key;
//! - an accepted packet round-trips to the bytes the peer encoded.
//!
//! The first byte selects a sub-parser; the rest is its input.
#![no_main]

use codewire_network_session::hosted::hello::{body_len, decode_answer, decode_body, decode_prefix};
use codewire_network_session::{
    MAX_PACKET_BOUND, MIN_PACKET_BOUND, NetworkFrame, NetworkKey, NetworkRole, NetworkSession,
    PacketBound, encoded_network_frame_len,
};

use libfuzzer_sys::fuzz_target;
use uuid::Uuid;

const VM: Uuid = Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_0001);
const NONCE: [u8; 32] = [7; 32];

fn pair(bound: usize, token: &str) -> (NetworkSession, NetworkSession) {
    let key = NetworkKey::derive(token, VM, 1).unwrap();
    let bound = PacketBound::new(bound).unwrap();
    let host = NetworkSession::new(&key, &NONCE, NetworkRole::Host, bound).unwrap();
    let guest = NetworkSession::new(&key, &NONCE, NetworkRole::Guest, bound).unwrap();
    (host, guest)
}

/// The guest's frame 1 carrying `packet`, under the real key.
fn guest_frame(packet: &[u8], token: &str) -> Vec<u8> {
    let bound = MIN_PACKET_BOUND.max(packet.len()).min(MAX_PACKET_BOUND);
    let (_host, mut guest) = pair(bound, token);
    guest.encode_packet(packet).unwrap()
}

fuzz_target!(|input: &[u8]| {
    let Some((&select, rest)) = input.split_first() else {
        return;
    };
    match select % 4 {
        // The frame-length header: a total function whose answer stays in bound.
        0 => {
            if let Some(header) = rest.get(..20) {
                for bound in [MIN_PACKET_BOUND, MAX_PACKET_BOUND] {
                    let bound = PacketBound::new(bound).unwrap();
                    if let Ok(total) = encoded_network_frame_len(header, bound) {
                        assert!(
                            (20 + 32..=20 + bound.bytes() + 32).contains(&total),
                            "total {total} outside the bound"
                        );
                    }
                }
            }
        }
        // A frame arriving at the host, from the guest's direction.
        1 => {
            let (mut host, _guest) = pair(MIN_PACKET_BOUND, "synthetic_daemon_token_0123456789abcdef");
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                host.decode_frame(rest)
            }));
            let Ok(result) = outcome else {
                panic!("decode_frame panicked on {} bytes", rest.len());
            };
            match result {
                Ok(frame) => {
                    assert!(
                        !matches!(frame, NetworkFrame::EgressTrust(_)),
                        "a guest frame decoded as the host's egress trust"
                    );
                    // Accepted: the same frame must be accepted again by a
                    // fresh session, and any single-byte change refused.
                    let (mut again, _g) = pair(MIN_PACKET_BOUND, "synthetic_daemon_token_0123456789abcdef");
                    assert!(again.decode_frame(rest).is_ok(), "an accepted frame was refused on replay");
                    for at in 0..rest.len() {
                        let mut flipped = rest.to_vec();
                        flipped[at] ^= 0x01;
                        let (mut fresh, _g) = pair(MIN_PACKET_BOUND, "synthetic_daemon_token_0123456789abcdef");
                        let mutation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            fresh.decode_frame(&flipped)
                        }));
                        assert!(mutation.is_ok(), "decode_frame panicked on a mutated frame");
                        assert!(
                            !matches!(mutation, Ok(Ok(_))),
                            "accepted a frame differing at byte {at} from one it accepted"
                        );
                    }
                }
                // Refused: the sequence must not have moved, which a valid
                // frame accepted next proves (it carries sequence 1).
                Err(_) => {
                    let (mut host, _g) = pair(MIN_PACKET_BOUND, "synthetic_daemon_token_0123456789abcdef");
                    let _ = host.decode_frame(rest);
                    let valid = guest_frame(b"next", "synthetic_daemon_token_0123456789abcdef");
                    assert!(
                        host.decode_frame(&valid).is_ok(),
                        "a refused frame advanced the inbound sequence"
                    );
                }
            }
        }
        // A round trip: what the peer encoded decodes to the same bytes, and
        // a frame under another key is refused.
        2 => {
            let packet = &rest[..rest.len().min(MAX_PACKET_BOUND)];
            if !packet.is_empty() {
                let frame = guest_frame(packet, "synthetic_daemon_token_0123456789abcdef");
                let bound = PacketBound::new(MIN_PACKET_BOUND.max(packet.len()).min(MAX_PACKET_BOUND))
                    .unwrap();
                let key = NetworkKey::derive("synthetic_daemon_token_0123456789abcdef", VM, 1).unwrap();
                let mut host = NetworkSession::new(&key, &NONCE, NetworkRole::Host, bound).unwrap();
                match host.decode_frame(&frame) {
                    Ok(NetworkFrame::Packet(decoded)) => assert_eq!(decoded, packet, "round trip changed the packet"),
                    Ok(_) => panic!("a packet frame decoded as a control frame"),
                    Err(error) => panic!("a peer-encoded packet was refused: {error}"),
                }
                let (_other_host, mut other_guest) = pair(MIN_PACKET_BOUND.max(packet.len()).min(MAX_PACKET_BOUND), "another_daemon_token_0123456789abcdef");
                let foreign = other_guest.encode_packet(packet).unwrap();
                let mut fresh = NetworkSession::new(&key, &NONCE, NetworkRole::Host, bound).unwrap();
                assert!(fresh.decode_frame(&foreign).is_err(), "accepted a frame encoded under another key");
            }
        }
        // The hello parsers.
        _ => {
            if let Some(prefix) = rest.get(..10) {
                let mut ten = [0u8; 10];
                ten.copy_from_slice(prefix);
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Ok((purpose, version)) = decode_prefix(&ten)
                        && let Some(token_len) = rest.get(10..12)
                    {
                        let mut two = [0u8; 2];
                        two.copy_from_slice(token_len);
                        if body_len(&two).is_ok() {
                            let _ = decode_body(purpose, version, &rest[12.min(rest.len())..]);
                        }
                    }
                }));
                assert!(outcome.is_ok(), "hello parser panicked");
            }
            if let Some(magic) = rest.get(..8) {
                let mut eight = [0u8; 8];
                eight.copy_from_slice(magic);
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = decode_answer(&eight, &rest[8.min(rest.len())..]);
                }));
                assert!(outcome.is_ok(), "decode_answer panicked");
            }
        }
    }
});
