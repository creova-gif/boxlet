//! Guest-agent wire protocol (`boxlet-guest/v1`, ADR-014).
//!
//! Length-prefixed JSON frames over a vsock stream connection. The host
//! connects to the agent's well-known port; the agent serves exec requests
//! and streams output back. Platform-neutral so both host and in-guest
//! agent share one implementation.

use serde::{Deserialize, Serialize};

/// Protocol version carried in every envelope.
pub const PROTOCOL_VERSION: u32 = 1;
/// Well-known vsock port the guest agent listens on.
pub const AGENT_PORT: u32 = 1024;
/// Max frame payload (16 MiB) — bounds memory on both sides.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Envelope wrapping every message; `v` must equal [`PROTOCOL_VERSION`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Protocol version; mismatches are rejected fail-closed.
    pub v: u32,
    /// Message body.
    #[serde(flatten)]
    pub msg: Message,
}

/// Top-level protocol messages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// Agent -> host greeting on connect.
    Hello {
        /// Agent protocol version.
        version: u32,
        /// Agent build identifier.
        agent_version: String,
    },
    /// Host -> agent: run a command.
    Exec {
        /// Request correlation id.
        id: u64,
        /// argv (no shell interpolation).
        argv: Vec<String>,
        /// Extra environment (merged over agent defaults).
        env: Vec<String>,
        /// Working directory inside the guest.
        cwd: String,
    },
    /// Agent -> host: stdout/stderr chunk.
    Output {
        /// Correlation id from [`Message::Exec`].
        id: u64,
        /// `true` for stderr, `false` for stdout.
        stderr: bool,
        /// Chunk bytes (base64 when non-UTF8-safe).
        data: Vec<u8>,
    },
    /// Agent -> host: terminal status for an exec request.
    Exit {
        /// Correlation id.
        id: u64,
        /// Exit code, if the process exited normally.
        exit_code: Option<i32>,
        /// Terminating signal, if killed by one.
        signal: Option<i32>,
    },
    /// Either direction: protocol or runtime error.
    Error {
        /// Human-readable error.
        message: String,
    },
}

/// Serializes an envelope into a length-prefixed frame.
pub fn encode_frame(msg: &Message) -> Result<Vec<u8>, String> {
    let env = Envelope {
        v: PROTOCOL_VERSION,
        msg: msg.clone(),
    };
    let body = serde_json::to_vec(&env).map_err(|e| format!("encode: {e}"))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(format!("frame exceeds {MAX_FRAME_BYTES} bytes"));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Parses one length-prefixed frame from `buf`, returning the message and
/// consumed byte count. Returns `Ok(None)` when `buf` holds an incomplete
/// frame (caller should read more).
pub fn decode_frame(buf: &[u8]) -> Result<Option<(Message, usize)>, String> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(format!("frame length {len} exceeds {MAX_FRAME_BYTES}"));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let env: Envelope =
        serde_json::from_slice(&buf[4..4 + len]).map_err(|e| format!("decode: {e}"))?;
    if env.v != PROTOCOL_VERSION {
        return Err(format!(
            "protocol version mismatch: peer sent v{}, we speak v{PROTOCOL_VERSION}",
            env.v
        ));
    }
    Ok(Some((env.msg, 4 + len)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_version_gate() {
        let msg = Message::Exec {
            id: 7,
            argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
            env: vec!["A=1".into()],
            cwd: "/".into(),
        };
        let frame = encode_frame(&msg).unwrap();
        let (decoded, consumed) = decode_frame(&frame).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert_eq!(consumed, frame.len());

        // Incomplete frame -> None.
        assert!(decode_frame(&frame[..frame.len() - 1]).unwrap().is_none());

        // Wrong version -> error.
        let mut bad = frame.clone();
        let pos = bad.windows(6).position(|w| w == b"\"v\":1,").unwrap();
        bad[pos + 4] = b'9';
        assert!(decode_frame(&bad).is_err());
    }

    #[test]
    fn oversized_frame_rejected() {
        let mut buf = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes().to_vec();
        buf.extend_from_slice(b"{}");
        assert!(decode_frame(&buf).is_err());
    }
}
