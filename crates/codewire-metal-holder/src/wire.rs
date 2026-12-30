//! Length-prefixed JSON framing with `SCM_RIGHTS` FD passing over `AF_UNIX`
//! `SOCK_STREAM` sockets.

#[cfg(target_os = "linux")]
pub mod linux {
    use std::io::{self, IoSlice, IoSliceMut};
    use std::mem::MaybeUninit;
    use std::os::fd::{BorrowedFd, OwnedFd};

    use rustix::net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    };

    use crate::error::HolderError;
    use crate::protocol::{MAX_MESSAGE_BYTES, MAX_SCM_RIGHTS_FDS};

    /// A decoded wire frame and its accompanying `SCM_RIGHTS` file descriptors.
    pub type ReceivedFrame = (Vec<u8>, Vec<OwnedFd>);

    /// Send a 4-byte big-endian length-prefixed frame, attaching `fds` via
    /// `SCM_RIGHTS` on the first `sendmsg` call.
    pub fn send_frame_with_fds(
        socket: BorrowedFd<'_>,
        payload: &[u8],
        fds: &[BorrowedFd<'_>],
    ) -> Result<(), HolderError> {
        if payload.len() > MAX_MESSAGE_BYTES {
            return Err(HolderError::MessageTooLarge {
                len: payload.len(),
                max: MAX_MESSAGE_BYTES,
            });
        }
        if fds.len() > MAX_SCM_RIGHTS_FDS {
            return Err(HolderError::Protocol(format!(
                "cannot send {} fds in one frame (max {MAX_SCM_RIGHTS_FDS})",
                fds.len()
            )));
        }
        let len_u32 = u32::try_from(payload.len()).map_err(|_| HolderError::MessageTooLarge {
            len: payload.len(),
            max: MAX_MESSAGE_BYTES,
        })?;
        let header = len_u32.to_be_bytes();

        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(payload);

        let mut offset = 0_usize;
        let mut fds_sent = fds.is_empty();

        while offset < frame.len() {
            let iov = [IoSlice::new(&frame[offset..])];
            let written = if !fds_sent {
                let mut cmsg_space = [MaybeUninit::<u8>::uninit();
                    rustix::cmsg_space!(ScmRights(MAX_SCM_RIGHTS_FDS))];
                let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_space);
                if !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
                    return Err(HolderError::Protocol(
                        "failed to encode SCM_RIGHTS control message".to_owned(),
                    ));
                }
                match sendmsg(socket, &iov, &mut ancillary, SendFlags::NOSIGNAL) {
                    Ok(n) => {
                        fds_sent = true;
                        n
                    }
                    Err(err) if io::Error::from(err).kind() == io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Err(err) => return Err(HolderError::Io(io::Error::from(err))),
                }
            } else {
                let mut empty_space: [MaybeUninit<u8>; 0] = [];
                let mut ancillary = SendAncillaryBuffer::new(&mut empty_space);
                match sendmsg(socket, &iov, &mut ancillary, SendFlags::NOSIGNAL) {
                    Ok(n) => n,
                    Err(err) if io::Error::from(err).kind() == io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Err(err) => return Err(HolderError::Io(io::Error::from(err))),
                }
            };
            if written == 0 {
                return Err(HolderError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write on holder socket",
                )));
            }
            offset += written;
        }
        Ok(())
    }

    /// Receive a single 4-byte big-endian length-prefixed frame and any
    /// `SCM_RIGHTS` file descriptors attached to it.
    ///
    /// Returns `Ok(None)` on clean peer EOF before any frame bytes arrive.
    pub fn recv_frame_with_fds(
        socket: BorrowedFd<'_>,
    ) -> Result<Option<ReceivedFrame>, HolderError> {
        let mut header = [0_u8; 4];
        let mut fds = Vec::new();
        let mut header_read = 0_usize;

        while header_read < header.len() {
            let n = recv_chunk_with_fds(socket, &mut header[header_read..], &mut fds)?;
            if n == 0 {
                if header_read == 0 {
                    return Ok(None);
                }
                return Err(HolderError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading holder frame header",
                )));
            }
            header_read += n;
        }

        let len = usize::try_from(u32::from_be_bytes(header))
            .map_err(|_| HolderError::Protocol("frame length does not fit usize".to_owned()))?;
        if len > MAX_MESSAGE_BYTES {
            return Err(HolderError::MessageTooLarge {
                len,
                max: MAX_MESSAGE_BYTES,
            });
        }

        let mut payload = vec![0_u8; len];
        let mut body_read = 0_usize;
        while body_read < len {
            let n = recv_chunk_with_fds(socket, &mut payload[body_read..], &mut fds)?;
            if n == 0 {
                return Err(HolderError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading holder frame body",
                )));
            }
            body_read += n;
        }

        Ok(Some((payload, fds)))
    }

    fn recv_chunk_with_fds(
        socket: BorrowedFd<'_>,
        buf: &mut [u8],
        fds: &mut Vec<OwnedFd>,
    ) -> Result<usize, HolderError> {
        loop {
            let mut iov = [IoSliceMut::new(buf)];
            let mut cmsg_space =
                [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_SCM_RIGHTS_FDS))];
            let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_space);
            match recvmsg(socket, &mut iov, &mut ancillary, RecvFlags::CMSG_CLOEXEC) {
                Ok(result) => {
                    if result.flags.contains(ReturnFlags::CTRUNC) {
                        return Err(HolderError::Protocol(
                            "SCM_RIGHTS ancillary data truncated".to_owned(),
                        ));
                    }
                    for msg in ancillary.drain() {
                        if let RecvAncillaryMessage::ScmRights(iter) = msg {
                            fds.extend(iter);
                        }
                    }
                    return Ok(result.bytes);
                }
                Err(err) if io::Error::from(err).kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(HolderError::Io(io::Error::from(err))),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io::{Read as _, Write as _};
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixStream;

        use super::*;

        #[test]
        fn frame_roundtrip_passes_scm_rights_fds() {
            let (tx, rx) = UnixStream::pair().expect("unix stream pair");
            let (pipe_r, mut pipe_w) = UnixStream::pair().expect("payload fd pair");
            pipe_w.write_all(b"hello-from-fd").expect("write fd");

            send_frame_with_fds(tx.as_fd(), br#"{"op":"ping"}"#, &[pipe_r.as_fd()])
                .expect("send frame with fd");
            drop(pipe_r);

            let (body, mut received_fds) = recv_frame_with_fds(rx.as_fd())
                .expect("recv frame")
                .expect("non-eof");
            assert_eq!(body, br#"{"op":"ping"}"#);
            assert_eq!(received_fds.len(), 1);

            let mut received_stream = UnixStream::from(received_fds.remove(0));
            let mut msg = [0_u8; 13];
            received_stream
                .read_exact(&mut msg)
                .expect("read passed fd");
            assert_eq!(&msg, b"hello-from-fd");
        }
    }
}
