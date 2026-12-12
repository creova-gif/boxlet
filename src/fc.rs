//! Firecracker VMM process launcher and minimal API client (ADR-014).
//!
//! Spawns the `firecracker` binary as a subprocess with `--api-sock`, then
//! drives the VMM over its REST API on a Unix domain socket using a small
//! hand-rolled HTTP/1.1 client (no new dependencies — see ADR-015 dep
//! budget). Guest execution still requires the guest-agent contract; this
//! module only covers host-side lifecycle and API plumbing.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::error::{BoxletError, Result};

/// How long to wait for the Firecracker API socket to appear.
const API_SOCK_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-request timeout for API calls.
const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors specific to Firecracker process/API handling map onto
/// [`BoxletError::Runtime`] / [`BoxletError::UnsupportedExecution`].
fn runtime(msg: impl Into<String>) -> BoxletError {
    BoxletError::Runtime {
        subsystem: "firecracker",
        message: msg.into(),
    }
}

/// A running Firecracker process with its API socket path.
#[derive(Debug)]
pub struct FirecrackerProcess {
    child: Child,
    api_sock: PathBuf,
}

/// Client for the Firecracker snapshot API (V11-M3).
///
/// Unlike [`FirecrackerProcess`], this attaches to an already-running VMM's
/// `--api-sock` without owning the child process — used by `boxlet
/// checkpoint` to drive snapshot create/load on live VMs.
#[derive(Debug, Clone)]
pub struct FirecrackerApiClient {
    api_sock: PathBuf,
}

/// Snapshot type passed to `PUT /snapshot/create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotType {
    /// Full memory snapshot — self-contained payload.
    Full,
    /// Diff snapshot — shares parent memory via UFFD until written; only
    /// valid on a VM previously restored from a snapshot.
    Diff,
}

impl SnapshotType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::Diff => "Diff",
        }
    }
}

impl FirecrackerApiClient {
    /// Attaches to an existing Firecracker API socket, verifying it accepts
    /// connections. Does not spawn or own a VMM process.
    pub fn connect(api_sock: impl Into<PathBuf>) -> Result<Self> {
        let api_sock = api_sock.into();
        UnixStream::connect(&api_sock).map_err(|e| {
            runtime(format!(
                "cannot connect to firecracker API socket '{}': {e}",
                api_sock.display()
            ))
        })?;
        Ok(Self { api_sock })
    }

    /// Issues an HTTP request against the attached API socket.
    pub fn api_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String)> {
        api_request_on(&self.api_sock, method, path, body)
    }

    /// `PUT` a JSON document; non-2xx is an error.
    pub fn put(&self, path: &str, body: &Value) -> Result<()> {
        let (status, resp) = self.api_request("PUT", path, Some(body))?;
        if !(200..300).contains(&status) {
            return Err(runtime(format!(
                "firecracker PUT {path} failed: HTTP {status}: {resp}"
            )));
        }
        Ok(())
    }

    /// `GET` an API path; returns the body on 2xx.
    pub fn get(&self, path: &str) -> Result<String> {
        let (status, resp) = self.api_request("GET", path, None)?;
        if !(200..300).contains(&status) {
            return Err(runtime(format!(
                "firecracker GET {path} failed: HTTP {status}: {resp}"
            )));
        }
        Ok(resp)
    }

    /// `PUT /snapshot/create` — writes `mem`/`vmstate`/`snap` files under
    /// `dir` using the standard [`crate::vmsnap`] file names.
    pub fn create_snapshot(&self, snapshot_type: SnapshotType, dir: &Path) -> Result<()> {
        self.put(
            "/snapshot/create",
            &serde_json::json!({
                "snapshot_type": snapshot_type.as_str(),
                "snapshot_path": dir.join(crate::vmsnap::SNAP_FILE_NAME),
                "mem_file_path": dir.join(crate::vmsnap::MEM_FILE_NAME),
                "vmstate_path": dir.join(crate::vmsnap::VMSTATE_FILE_NAME),
            }),
        )
    }

    /// `PUT /snapshot/load` — restores VM state from payload files. The
    /// caller resolves paths via [`crate::vmsnap::VmSnapshotStore::resolve_payload`].
    pub fn load_snapshot(
        &self,
        snapshot_path: &Path,
        mem_file_path: &Path,
        vmstate_path: &Path,
        resume_vm: bool,
    ) -> Result<()> {
        self.put(
            "/snapshot/load",
            &serde_json::json!({
                "snapshot_path": snapshot_path,
                "mem_file_path": mem_file_path,
                "vmstate_path": vmstate_path,
                "resume_vm": resume_vm,
                "enable_diff_snapshots": false,
            }),
        )
    }
}

/// Shared HTTP/1.1-over-Unix-socket request path used by both the owning
/// [`FirecrackerProcess`] and the attach-only [`FirecrackerApiClient`].
fn api_request_on(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, String)> {
    let mut stream = UnixStream::connect(api_sock).map_err(|e| {
        runtime(format!(
            "cannot connect to firecracker API socket '{}': {e}",
            api_sock.display()
        ))
    })?;
    stream
        .set_read_timeout(Some(API_REQUEST_TIMEOUT))
        .and_then(|_| stream.set_write_timeout(Some(API_REQUEST_TIMEOUT)))
        .map_err(|e| runtime(format!("firecracker socket timeout setup failed: {e}")))?;

    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| runtime(format!("firecracker API write failed: {e}")))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| runtime(format!("firecracker API read failed: {e}")))?;
    let text = String::from_utf8_lossy(&raw).into_owned();

    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| runtime("malformed firecracker API response"))?;
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            runtime(format!(
                "unparseable firecracker status line: {status_line}"
            ))
        })?;
    Ok((status, resp_body.to_string()))
}

impl FirecrackerProcess {
    /// Spawns `firecracker` with `--api-sock <api_sock>` and waits for the
    /// API socket to become connectable.
    pub fn spawn(binary: &Path, api_sock: &Path, config_file: Option<&Path>) -> Result<Self> {
        if let Some(parent) = api_sock.parent() {
            std::fs::create_dir_all(parent).map_err(|source| BoxletError::StateStore {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let _ = std::fs::remove_file(api_sock);

        let mut cmd = Command::new(binary);
        cmd.arg("--api-sock")
            .arg(api_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(cfg) = config_file {
            cmd.arg("--config-file").arg(cfg);
        }
        let child = cmd.spawn().map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                BoxletError::UnsupportedExecution {
                    backend: "microvm",
                    reason: format!(
                        "firecracker binary not found at '{}'; install Firecracker \
                         and ensure /dev/kvm is available (ADR-014)",
                        binary.display()
                    ),
                }
            } else {
                runtime(format!("failed to spawn firecracker: {source}"))
            }
        })?;

        let mut proc = Self {
            child,
            api_sock: api_sock.to_path_buf(),
        };
        proc.wait_ready()?;
        Ok(proc)
    }

    /// Polls until the API socket accepts connections or the timeout elapses.
    fn wait_ready(&mut self) -> Result<()> {
        let deadline = Instant::now() + API_SOCK_TIMEOUT;
        loop {
            if self
                .child
                .try_wait()
                .map_err(|e| runtime(format!("firecracker wait failed: {e}")))?
                .is_some()
            {
                return Err(runtime("firecracker exited before its API socket came up"));
            }
            match UnixStream::connect(&self.api_sock) {
                Ok(_) => return Ok(()),
                Err(_) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    return Err(runtime(format!(
                        "firecracker API socket '{}' not ready: {e}",
                        self.api_sock.display()
                    )))
                }
            }
        }
    }

    /// Issues an HTTP request against the Firecracker API socket.
    pub fn api_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String)> {
        api_request_on(&self.api_sock, method, path, body)
    }

    /// `PUT` a JSON document to an API path; non-2xx is an error.
    pub fn put(&self, path: &str, body: &Value) -> Result<()> {
        let (status, resp) = self.api_request("PUT", path, Some(body))?;
        if !(200..300).contains(&status) {
            return Err(runtime(format!(
                "firecracker PUT {path} failed: HTTP {status}: {resp}"
            )));
        }
        Ok(())
    }

    /// `GET` an API path; returns the response body on 2xx.
    pub fn get(&self, path: &str) -> Result<String> {
        let (status, resp) = self.api_request("GET", path, None)?;
        if !(200..300).contains(&status) {
            return Err(runtime(format!(
                "firecracker GET {path} failed: HTTP {status}: {resp}"
            )));
        }
        Ok(resp)
    }

    /// Terminates the Firecracker process and removes the API socket.
    pub fn stop(mut self) -> Result<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.api_sock);
        Ok(())
    }
}

impl Drop for FirecrackerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.api_sock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Minimal mock Firecracker API server on a Unix socket.
    fn mock_server(dir: &Path) -> (PathBuf, thread::JoinHandle<()>) {
        let sock = dir.join("fc.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                let mut s = match stream {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                // Read until headers+body complete (Content-Length).
                loop {
                    match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = find_double_crlf(&buf) {
                                let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                                let len: usize = head
                                    .lines()
                                    .find_map(|l| {
                                        l.to_ascii_lowercase()
                                            .strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse().ok())
                                    })
                                    .unwrap_or(0);
                                if buf.len() >= pos + 4 + len {
                                    break;
                                }
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let path = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let body = if path == "/machine-config" {
                    "{\"fault_message\":\"bad\"}"
                } else {
                    "{\"ok\":true}"
                };
                let status = if path == "/machine-config" {
                    "400"
                } else {
                    "204"
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        (sock, handle)
    }

    fn find_double_crlf(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    #[test]
    fn api_client_roundtrips_put_get_and_surfaces_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (sock_path, _server) = mock_server(dir.path());
        let proc = FirecrackerProcess {
            // Safety-free test shim: child is never used by api_request.
            child: Command::new("sleep").arg("30").spawn().unwrap(),
            api_sock: sock_path,
        };

        proc.put("/boot-source", &json!({"kernel_image_path": "/vmlinux"}))
            .unwrap();
        let body = proc.get("/machine-config").unwrap_err();
        assert!(body.to_string().contains("HTTP 400"));
    }

    #[test]
    fn api_client_snapshot_create_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let (sock_path, _server) = mock_server(dir.path());
        let client = FirecrackerApiClient::connect(&sock_path).unwrap();

        let snap_dir = dir.path().join("snap-1");
        std::fs::create_dir_all(&snap_dir).unwrap();
        client
            .create_snapshot(SnapshotType::Full, &snap_dir)
            .unwrap();
        client
            .load_snapshot(
                &snap_dir.join("snap"),
                &snap_dir.join("mem"),
                &snap_dir.join("vmstate"),
                true,
            )
            .unwrap();
        client
            .load_snapshot(
                &snap_dir.join("snap"),
                &snap_dir.join("mem"),
                &snap_dir.join("vmstate"),
                false,
            )
            .unwrap();
    }

    #[test]
    fn api_client_connect_rejects_missing_socket() {
        let dir = tempfile::tempdir().unwrap();
        let err = FirecrackerApiClient::connect(dir.path().join("nope.sock")).unwrap_err();
        assert!(err.to_string().contains("cannot connect"));
    }

    #[test]
    fn spawn_reports_missing_binary_as_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let err = FirecrackerProcess::spawn(
            Path::new("/nonexistent/firecracker"),
            &dir.path().join("api.sock"),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, BoxletError::UnsupportedExecution { .. }));
    }
}
