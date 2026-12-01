//! Host-side guest-agent stream client (ADR-014, Linux only).
//!
//! Firecracker exposes the emulated vsock device to the host as a Unix
//! domain socket (`vsock.uds_path` in the API config). The host connects to
//! that socket and speaks `boxlet-guest/v1` framing directly to the
//! in-guest agent — no AF_VSOCK needed on the host side.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::error::{BoxletError, Result};
use crate::guestproto::{self, Message, AGENT_PORT};

/// `(stdout, stderr, exit_code, signal)` collected until the Exit frame.
type ExecOutcome = (Vec<u8>, Vec<u8>, Option<i32>, Option<i32>);

/// Connected stream to the in-guest agent via the Firecracker vsock UDS.
pub struct VsockStream {
    stream: UnixStream,
    /// Receive buffer for partial frames.
    rx: Vec<u8>,
}

impl VsockStream {
    /// Connects to the guest agent at `AGENT_PORT` through the Firecracker
    /// vsock UDS. Performs the FC host-initiated handshake: `CONNECT <port>`
    /// then reads the `OK <port>` acknowledgement before any protocol frames
    /// flow (firecracker docs/vsock.md). The UDS may not exist until the
    /// guest has booted far enough — callers should retry while the VM starts.
    pub fn connect_unix(uds_path: &Path, timeout: Duration) -> Result<Self> {
        let mut stream = UnixStream::connect(uds_path).map_err(|e| BoxletError::Runtime {
            subsystem: "vsock",
            message: format!(
                "cannot connect to guest-agent UDS '{}': {e}",
                uds_path.display()
            ),
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|_| stream.set_write_timeout(Some(timeout)))
            .map_err(|e| BoxletError::Runtime {
                subsystem: "vsock",
                message: format!("guest-agent socket timeout setup failed: {e}"),
            })?;

        stream
            .write_all(format!("CONNECT {AGENT_PORT}\n").as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| BoxletError::Runtime {
                subsystem: "vsock",
                message: format!("vsock CONNECT handshake write failed: {e}"),
            })?;

        // Read the "OK <port>\n" acknowledgement line.
        let mut ack = Vec::with_capacity(32);
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => {
                    return Err(BoxletError::Runtime {
                        subsystem: "vsock",
                        message: "vsock UDS closed during CONNECT handshake".into(),
                    })
                }
                Ok(_) => {
                    ack.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                    if ack.len() > 64 {
                        return Err(BoxletError::Runtime {
                            subsystem: "vsock",
                            message: "malformed vsock handshake acknowledgement".into(),
                        });
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(BoxletError::Runtime {
                        subsystem: "vsock",
                        message: "vsock CONNECT handshake timed out".into(),
                    })
                }
                Err(e) => {
                    return Err(BoxletError::Runtime {
                        subsystem: "vsock",
                        message: format!("vsock handshake read failed: {e}"),
                    })
                }
            }
        }
        let ack = String::from_utf8_lossy(&ack);
        if !ack.starts_with("OK ") {
            return Err(BoxletError::Runtime {
                subsystem: "vsock",
                message: format!("vsock CONNECT rejected by Firecracker: {ack:?}"),
            });
        }

        Ok(Self {
            stream,
            rx: Vec::new(),
        })
    }

    /// Updates the per-read timeout (e.g. remaining exec budget).
    pub fn set_recv_timeout(&self, timeout: Duration) -> Result<()> {
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| BoxletError::Runtime {
                subsystem: "vsock",
                message: format!("set read timeout failed: {e}"),
            })
    }

    /// Sends one protocol frame.
    pub fn send(&mut self, msg: &Message) -> Result<()> {
        let frame = guestproto::encode_frame(msg).map_err(|e| BoxletError::Runtime {
            subsystem: "guestproto",
            message: e,
        })?;
        self.stream
            .write_all(&frame)
            .map_err(|e| BoxletError::Runtime {
                subsystem: "vsock",
                message: format!("guest-agent write failed: {e}"),
            })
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
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    return Err(BoxletError::Runtime {
                        subsystem: "vsock",
                        message: "guest agent closed the connection".into(),
                    })
                }
                Ok(n) => self.rx.extend_from_slice(&tmp[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(BoxletError::Runtime {
                        subsystem: "vsock",
                        message: "guest-agent read timed out".into(),
                    })
                }
                Err(e) => {
                    return Err(BoxletError::Runtime {
                        subsystem: "vsock",
                        message: format!("guest-agent read failed: {e}"),
                    })
                }
            }
        }
    }

    /// Issues an exec request and collects output until Exit.
    pub fn exec(
        &mut self,
        id: u64,
        argv: &[String],
        env: &[String],
        cwd: &str,
    ) -> Result<ExecOutcome> {
        self.send(&Message::Exec {
            id,
            argv: argv.to_vec(),
            env: env.to_vec(),
            cwd: cwd.to_string(),
        })?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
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
                    return Ok((stdout, stderr, exit_code, signal));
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_unix_fails_closed_on_missing_socket() {
        let dir = tempfile::tempdir().unwrap();
        let err = VsockStream::connect_unix(
            &dir.path().join("nonexistent.sock"),
            Duration::from_millis(100),
        );
        assert!(err.is_err());
    }
}
