//! Host-side vsock client for the guest agent (ADR-014, Linux only).
//!
//! AF_VSOCK is not wrapped by `nix`, so this uses raw `libc` socket calls —
//! consistent with the crate's existing direct-libc usage.

use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::time::Duration;

use crate::error::{BoxletError, Result};
use crate::guestproto::{self, Message};

/// AF_VSOCK address family (Linux UAPI).
const AF_VSOCK: i32 = 40;
/// SOCK_STREAM for vsock.
const SOCK_STREAM: i32 = 1;

#[repr(C)]
struct SockaddrVm {
    svm_family: u16,
    reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    flags: u8,
    zero: [u8; 3],
}

/// Connected vsock stream to the guest agent.
pub struct VsockStream {
    fd: RawFd,
    /// Receive buffer for partial frames.
    rx: Vec<u8>,
}

impl VsockStream {
    /// Connects to `cid:port` in the guest. Fails closed with
    /// [`BoxletError::Runtime`] on any socket error.
    pub fn connect(cid: u32, port: u32, timeout: Duration) -> Result<Self> {
        // Safety: socket(2) with constant args; fd checked below.
        let fd = unsafe { libc::socket(AF_VSOCK, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(BoxletError::Runtime {
                subsystem: "vsock",
                message: format!(
                    "socket(AF_VSOCK) failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }

        let addr = SockaddrVm {
            svm_family: AF_VSOCK as u16,
            reserved1: 0,
            svm_port: port.to_be(),
            svm_cid: cid.to_be(),
            flags: 0,
            zero: [0; 3],
        };
        // Safety: addr is a valid sockaddr_vm; len matches struct size.
        let rc = unsafe {
            libc::connect(
                fd,
                &addr as *const SockaddrVm as *const libc::sockaddr,
                std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            // Safety: fd is ours and valid.
            unsafe { libc::close(fd) };
            return Err(BoxletError::Runtime {
                subsystem: "vsock",
                message: format!(
                    "connect to guest cid {cid} port {port} failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }

        // Best-effort receive timeout so reads can't hang forever.
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        // Safety: fd valid; timeval layout matches.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        Ok(Self { fd, rx: Vec::new() })
    }

    /// Sends one protocol frame.
    pub fn send(&mut self, msg: &Message) -> Result<()> {
        let frame = guestproto::encode_frame(msg).map_err(|e| BoxletError::Runtime {
            subsystem: "guestproto",
            message: e,
        })?;
        // Safety: fd valid; write_all on the raw fd via File semantics.
        let mut file = unsafe { std::fs::File::from_raw_fd(libc::dup(self.fd)) };
        file.write_all(&frame).map_err(|e| BoxletError::Runtime {
            subsystem: "vsock",
            message: format!("vsock write failed: {e}"),
        })?;
        Ok(())
    }

    /// Receives the next protocol frame, buffering partial reads.
    pub fn recv(&mut self) -> Result<Message> {
        let mut tmp = [0u8; 8192];
        loop {
            if let Some((msg, consumed)) =
                guestproto::decode_frame(&self.rx).map_err(|e| BoxletError::Runtime {
                    subsystem: "guestproto",
                    message: e,
                })?
            {
                self.rx.drain(..consumed);
                return Ok(msg);
            }
            // Safety: fd valid; read into stack buffer.
            let n =
                unsafe { libc::read(self.fd, tmp.as_mut_ptr() as *mut libc::c_void, tmp.len()) };
            if n == 0 {
                return Err(BoxletError::Runtime {
                    subsystem: "vsock",
                    message: "guest agent closed the connection".into(),
                });
            }
            if n < 0 {
                return Err(BoxletError::Runtime {
                    subsystem: "vsock",
                    message: format!("vsock read failed: {}", std::io::Error::last_os_error()),
                });
            }
            self.rx.extend_from_slice(&tmp[..n as usize]);
        }
    }

    /// Issues an exec request and collects output until Exit.
    pub fn exec(
        &mut self,
        id: u64,
        argv: &[String],
        env: &[String],
        cwd: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, Option<i32>, Option<i32>)> {
        self.send(&Message::Exec {
            id,
            argv: argv.to_vec(),
            env: env.to_vec(),
            cwd: cwd.to_string(),
        })?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit = (None, None);
        loop {
            match self.recv()? {
                Message::Output {
                    id: mid,
                    stderr: is_err,
                    data,
                } if mid == id => {
                    if is_err {
                        stderr.extend_from_slice(&data);
                    } else {
                        stdout.extend_from_slice(&data);
                    }
                }
                Message::Exit {
                    id: mid,
                    exit_code,
                    signal,
                } if mid == id => {
                    exit = (exit_code, signal);
                    break;
                }
                Message::Error { message } => {
                    return Err(BoxletError::Runtime {
                        subsystem: "guest-agent",
                        message,
                    })
                }
                _ => {}
            }
        }
        Ok((stdout, stderr, exit.0, exit.1))
    }
}

impl Drop for VsockStream {
    fn drop(&mut self) {
        // Safety: fd is ours.
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_fails_closed_without_vsock() {
        // CID 2 (host) is reserved; on non-Linux or vsock-less kernels
        // this must error, never panic or hang.
        let err = VsockStream::connect(2, 1, Duration::from_millis(200));
        assert!(err.is_err());
    }
}
