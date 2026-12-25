//! `boxlet serve` — the ADR-015 control seam: HTTP/1.1 over a Unix domain
//! socket (plus `--stdio` JSON-RPC parity) exposing asynchronous sandbox run
//! submission, polling, cancellation, and bounded output retrieval.
//!
//! Design invariants:
//! - `POST /runs` never executes inline; it enqueues onto a bounded worker
//!   pool that calls the synchronous `Engine::run` (eng-review E1).
//! - The registry is in-memory; restart loses run state (control seam, not
//!   a datastore).
//! - Every error response uses the stable `{code, message, retryable}`
//!   envelope from ADR-015 so agents can branch on `code`.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::collections::VecDeque;
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{BoxletError, Result};
#[cfg(target_os = "linux")]
use crate::oci::validate_container_id;
use crate::policy::{ExecutionPolicy, ExecutionResult};

/// Default worker count: host parallelism, overridable via `BOXLET_SERVE_WORKERS`.
const DEFAULT_WORKERS_ENV: &str = "BOXLET_SERVE_WORKERS";
/// Default terminal-record TTL: 1 hour (`BOXLET_SERVE_RUN_TTL_SECS`).
const DEFAULT_RUN_TTL_ENV: &str = "BOXLET_SERVE_RUN_TTL_SECS";
/// Default cap on queued+running records (`BOXLET_SERVE_MAX_RUNS`).
#[cfg(target_os = "linux")]
const DEFAULT_MAX_RUNS_ENV: &str = "BOXLET_SERVE_MAX_RUNS";
/// Maximum accepted request body size (1 MiB).
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum request-head size (64 KiB).
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Configuration for [`run_serve`].
#[derive(Debug, Clone)]
pub struct ServeConfig {
    /// Unix socket path (`--socket`); `None` selects the `--stdio` mode.
    pub socket_path: Option<PathBuf>,
    /// JSON-RPC stdio mode instead of the socket listener.
    pub stdio: bool,
    /// Container state root passed to `LinuxBackend`.
    pub state_root: PathBuf,
    /// cgroup v2 parent passed to `LinuxBackend`.
    pub cgroup_parent: PathBuf,
    /// Optional loopback TCP bind (e.g. `127.0.0.1:8080`) exposing the same
    /// HTTP API plus the browser console at `/console`.
    pub bind: Option<SocketAddr>,
    /// Optional append-only audit ledger path; enables `GET /api/audit` and
    /// records run lifecycle events when the Linux engine is active.
    pub audit_log: Option<PathBuf>,
}

impl ServeConfig {
    /// Builds a config from the process environment for worker/TTL/cap tuning.
    pub fn resolve_workers(&self) -> usize {
        env_usize(DEFAULT_WORKERS_ENV)
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
            .max(1)
    }

    fn run_ttl(&self) -> Duration {
        Duration::from_secs(env_usize(DEFAULT_RUN_TTL_ENV).unwrap_or(3600) as u64)
    }

    #[cfg(target_os = "linux")]
    fn max_runs(&self) -> usize {
        env_usize(DEFAULT_MAX_RUNS_ENV).unwrap_or(1024).max(1)
    }
}

fn env_usize(key: &str) -> Option<usize> {
    std::env::var(key).ok()?.parse().ok()
}

/// Run lifecycle status (`queued | running | succeeded | failed | cancelled`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunStatus {
    /// Accepted and waiting for a worker.
    Queued,
    /// A worker is executing `Engine::run`.
    Running,
    /// `Engine::run` returned `Ok`.
    Succeeded,
    /// `Engine::run` returned `Err`.
    Failed,
    /// Cancelled before or after execution began.
    Cancelled,
}

impl RunStatus {
    fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// Stable machine-readable error attached to failed/cancelled-adjacent records
/// and returned in the HTTP error envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    /// Stable snake_case code (see ADR-015 error table).
    pub code: String,
    /// Human-readable description.
    pub message: String,
    /// Whether retrying the identical request may succeed.
    pub retryable: bool,
}

impl ApiError {
    fn new(code: &str, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            retryable,
        }
    }
}

/// The `RunRecord` schema from ADR-015.
#[derive(Debug, Clone, Serialize)]
pub struct RunRecord {
    /// Server-assigned `run_<ts>-<seq>` identifier.
    pub run_id: String,
    /// Container identifier used for the execution.
    pub container_id: String,
    /// Lifecycle status.
    pub status: RunStatus,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 start timestamp (`null` until running).
    pub started_at: Option<String>,
    /// RFC 3339 finish timestamp (`null` until terminal).
    pub finished_at: Option<String>,
    /// True when a cancel was requested while running.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cancel_requested: bool,
    /// Full `ExecutionResult` on success.
    pub result: Option<ExecutionResult>,
    /// Unsigned `boxlet-receipt/v1` provenance document when receipts are enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<crate::receipt::Receipt>,
    /// Failure detail on failure.
    pub error: Option<ApiError>,
}

struct RunEntry {
    record: RunRecord,
    /// Job payload retained until the worker picks it up (Linux only).
    #[cfg(target_os = "linux")]
    job: Option<RunJob>,
    /// Unix-ms timestamp used for TTL GC.
    terminal_at_ms: Option<u64>,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct RunJob {
    container_id: String,
    bundle: PathBuf,
    policy: ExecutionPolicy,
}

struct Registry {
    runs: HashMap<String, RunEntry>,
    #[cfg(target_os = "linux")]
    queue: VecDeque<String>,
    #[cfg(target_os = "linux")]
    seq: u64,
}

impl Registry {
    fn new() -> Self {
        Self {
            runs: HashMap::new(),
            #[cfg(target_os = "linux")]
            queue: VecDeque::new(),
            #[cfg(target_os = "linux")]
            seq: 0,
        }
    }

    #[cfg(target_os = "linux")]
    fn next_run_id(&mut self) -> String {
        self.seq += 1;
        let ms = unix_ms();
        format!("run_{ms:x}-{:x}", self.seq)
    }

    #[cfg(target_os = "linux")]
    fn active_count(&self) -> usize {
        self.runs
            .values()
            .filter(|e| !e.record.status.is_terminal())
            .count()
    }

    /// Drops terminal records older than `ttl`.
    fn gc(&mut self, ttl: Duration) {
        let cutoff = unix_ms().saturating_sub(ttl.as_millis() as u64);
        self.runs
            .retain(|_, e| e.terminal_at_ms.is_none_or(|t| t >= cutoff));
    }
}

/// Shared serve state: run registry + optional Linux execution engine.
pub struct ServeState {
    registry: Mutex<Registry>,
    #[cfg(target_os = "linux")]
    engine: crate::Engine<crate::LinuxBackend>,
    config: ServeConfig,
}

impl ServeState {
    /// Creates serve state. On Linux the engine is live; elsewhere the
    /// backend is reported unavailable and run submission returns 503.
    pub fn new(config: ServeConfig) -> Self {
        #[cfg(target_os = "linux")]
        let engine = crate::Engine::new(crate::LinuxBackend::new(
            config.state_root.clone(),
            config.cgroup_parent.clone(),
        ))
        .with_receipt_dir(config.state_root.join("receipts"))
        .with_optional_audit_logger(
            config
                .audit_log
                .clone()
                .map(crate::audit::JsonlAuditLogger::new),
        );
        Self {
            registry: Mutex::new(Registry::new()),
            #[cfg(target_os = "linux")]
            engine,
            config,
        }
    }

    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "linux"
        }
        #[cfg(not(target_os = "linux"))]
        {
            "unavailable"
        }
    }

    fn workers(&self) -> usize {
        self.config.resolve_workers()
    }

    /// Enqueues a run and returns the queued `RunRecord` (or an `ApiError`).
    fn submit_run(
        &self,
        container_id: Option<String>,
        bundle: PathBuf,
        policy: Option<ExecutionPolicy>,
        timeout_secs: Option<u64>,
    ) -> std::result::Result<RunRecord, ApiError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (container_id, bundle, policy, timeout_secs);
            Err(ApiError::new(
                "backend_unavailable",
                "boxlet serve execution requires Linux (cgroup v2 / namespaces)",
                true,
            ))
        }
        #[cfg(target_os = "linux")]
        {
            let mut policy = policy.unwrap_or_default();
            if let Some(secs) = timeout_secs {
                policy.timeout = Some(Duration::from_secs(secs));
            }
            // ADR-018 §6: ingress mappings only function under mediated
            // networking — reject silently-dead rules at admission.
            if let Some(egress) = policy.egress.as_ref() {
                if !egress.ingress.is_empty()
                    && policy.network != Some(crate::policy::NetworkMode::Mediated)
                {
                    return Err(ApiError::new(
                        "policy_invalid",
                        "egress.ingress rules require network=mediated",
                        false,
                    ));
                }
            }
            let id = match container_id {
                Some(id) => {
                    validate_container_id(&id)
                        .map_err(|e| ApiError::new(e.code(), e.to_string(), false))?;
                    id
                }
                None => format!("cell-{:08x}", (unix_ms() as u32) ^ (std::process::id())),
            };
            if !bundle.is_dir() {
                return Err(ApiError::new(
                    "invalid_request",
                    format!("bundle path '{}' is not a directory", bundle.display()),
                    false,
                ));
            }

            let mut reg = self.registry.lock().unwrap_or_else(|p| p.into_inner());
            reg.gc(self.config.run_ttl());
            let duplicate = reg
                .runs
                .values()
                .any(|e| e.record.container_id == id && !e.record.status.is_terminal());
            if duplicate {
                return Err(ApiError::new(
                    "run_exists",
                    format!("container id '{id}' already has an active run"),
                    false,
                ));
            }
            if reg.active_count() >= self.config.max_runs() {
                return Err(ApiError::new(
                    "capacity_exceeded",
                    format!(
                        "serve run capacity reached ({} active); retry later",
                        self.config.max_runs()
                    ),
                    true,
                ));
            }

            let run_id = reg.next_run_id();
            let now = rfc3339_now();
            let record = RunRecord {
                run_id: run_id.clone(),
                container_id: id.clone(),
                status: RunStatus::Queued,
                created_at: now,
                started_at: None,
                finished_at: None,
                cancel_requested: false,
                result: None,
                receipt: None,
                error: None,
            };
            reg.runs.insert(
                run_id.clone(),
                RunEntry {
                    record: record.clone(),
                    job: Some(RunJob {
                        container_id: id,
                        bundle,
                        policy,
                    }),
                    terminal_at_ms: None,
                },
            );
            reg.queue.push_back(run_id);
            Ok(record)
        }
    }

    /// Fetches a run record by id.
    fn get_run(&self, run_id: &str) -> Option<RunRecord> {
        let mut reg = self.registry.lock().unwrap_or_else(|p| p.into_inner());
        reg.gc(self.config.run_ttl());
        reg.runs.get(run_id).map(|e| e.record.clone())
    }

    /// Lists run records newest-first, capped at 256 entries.
    fn list_runs(&self) -> Vec<RunRecord> {
        let mut reg = self.registry.lock().unwrap_or_else(|p| p.into_inner());
        reg.gc(self.config.run_ttl());
        let mut records: Vec<RunRecord> = reg.runs.values().map(|e| e.record.clone()).collect();
        records.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        records.truncate(256);
        records
    }

    /// Cancels a run: queued jobs are cancelled immediately; running jobs are
    /// flagged and reported `cancelled` when the worker finishes (best-effort
    /// — `Engine::run` is synchronous and cannot be interrupted mid-flight).
    fn cancel_run(&self, run_id: &str) -> Option<RunRecord> {
        let mut reg = self.registry.lock().unwrap_or_else(|p| p.into_inner());
        reg.gc(self.config.run_ttl());
        let entry = reg.runs.get_mut(run_id)?;
        match entry.record.status {
            RunStatus::Queued => {
                entry.record.status = RunStatus::Cancelled;
                entry.record.finished_at = Some(rfc3339_now());
                entry.record.error = Some(ApiError::new(
                    "cancelled",
                    "run cancelled while queued",
                    false,
                ));
                #[cfg(target_os = "linux")]
                {
                    entry.job = None;
                }
                entry.terminal_at_ms = Some(unix_ms());
            }
            RunStatus::Running => {
                entry.record.cancel_requested = true;
            }
            _ => {}
        }
        Some(entry.record.clone())
    }

    /// Worker loop: drains the queue and executes jobs via `Engine::run`.
    #[cfg(target_os = "linux")]
    fn worker_loop(state: Arc<Self>) {
        loop {
            let job = {
                let mut reg = state.registry.lock().unwrap_or_else(|p| p.into_inner());
                let run_id = reg.queue.pop_front();
                match run_id {
                    Some(id) => {
                        if let Some(entry) = reg.runs.get_mut(&id) {
                            if entry.record.status == RunStatus::Queued && entry.job.is_some() {
                                entry.record.status = RunStatus::Running;
                                entry.record.started_at = Some(rfc3339_now());
                                entry.job.take().map(|job| (id, job))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            };
            let Some((run_id, job)) = job else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };

            let result = state
                .engine
                .run_with_receipt(&job.container_id, &job.bundle, &job.policy);

            let mut reg = state.registry.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = reg.runs.get_mut(&run_id) {
                entry.record.finished_at = Some(rfc3339_now());
                entry.terminal_at_ms = Some(unix_ms());
                if entry.record.cancel_requested {
                    entry.record.status = RunStatus::Cancelled;
                    entry.record.error = Some(ApiError::new(
                        "cancelled",
                        "run cancelled during execution",
                        false,
                    ));
                } else {
                    match result {
                        Ok((exec, receipt)) => {
                            entry.record.status = RunStatus::Succeeded;
                            entry.record.result = Some(exec);
                            entry.record.receipt = receipt;
                        }
                        Err(err) => {
                            entry.record.status = RunStatus::Failed;
                            entry.record.error = Some(ApiError::new(
                                err.code(),
                                err.to_string(),
                                matches!(
                                    err,
                                    BoxletError::UnsupportedExecution { .. }
                                        | BoxletError::UnsupportedPlatform { .. }
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn rfc3339_now() -> String {
    rfc3339_from_unix_ms(unix_ms())
}

/// Formats unix epoch milliseconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
fn rfc3339_from_unix_ms(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let rem = ms % 86_400_000;
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600_000;
    let minute = (rem / 60_000) % 60;
    let second = (rem / 1_000) % 60;
    let millis = rem % 1_000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------
// HTTP/1.1 over Unix socket (dependency-free, mirrors src/fc.rs posture)
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, value: &impl Serialize) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json",
            body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn error(status: u16, reason: &'static str, api: ApiError) -> Self {
        #[derive(Serialize)]
        struct Envelope {
            error: ApiError,
        }
        Self::json(status, reason, &Envelope { error: api })
    }

    fn raw(status: u16, reason: &'static str, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type,
            body,
        }
    }

    fn write_to(&self, mut stream: impl Write) -> std::io::Result<()> {
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(&self.body)?;
        stream.flush()
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Reads one HTTP/1.1 request (headers + Content-Length body) from `stream`.
fn read_http_request(stream: &mut impl Read) -> std::io::Result<Option<HttpRequest>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if head.len() >= MAX_HEAD_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request head exceeds 64 KiB",
            ));
        }
        match stream.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    let head_str = String::from_utf8_lossy(&head);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (method, target) = match (parts.next(), parts.next()) {
        (Some(m), Some(t)) => (m.to_string(), t.to_string()),
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed request line",
            ))
        }
    };
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_length > MAX_BODY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request body exceeds 1 MiB",
        ));
    }
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body)?;

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target, None),
    };
    Ok(Some(HttpRequest {
        method,
        path,
        query,
        body,
    }))
}

/// Routes one parsed request to a response.
fn route(state: &ServeState, req: &HttpRequest) -> HttpResponse {
    let segments: Vec<&str> = req.path.split('/').filter(|s| !s.is_empty()).collect();

    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["healthz"]) => HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "status": "ok",
                "backend": state.backend_name(),
                "workers": state.workers(),
            }),
        ),
        ("POST", ["runs"]) => post_run(state, &req.body),
        ("GET", ["runs", id]) => match state.get_run(id) {
            Some(record) => HttpResponse::json(200, "OK", &record),
            None => not_found_run(),
        },
        ("DELETE", ["runs", id]) => match state.cancel_run(id) {
            Some(record) => HttpResponse::json(200, "OK", &record),
            None => not_found_run(),
        },
        ("GET", ["runs", id, "output"]) => run_output(state, id, req.query.as_deref()),
        ("GET", ["runs", id, "artifacts"]) => run_artifacts(state, id),
        ("GET", []) | ("GET", ["console"]) => console_html(),
        ("GET", ["console", "brand.css"]) => console_css(),
        ("GET", ["runs"]) => HttpResponse::json(200, "OK", &state.list_runs()),
        ("GET", ["api", "meta"]) => api_meta(state),
        ("GET", ["api", "sessions"]) => api_sessions(),
        ("GET", ["api", "sessions", id]) => api_session(id),
        ("GET", ["api", "vm-snapshots", "stats"]) => api_vm_snapshot_stats(),
        ("GET", ["api", "vm-snapshots"]) => api_vm_snapshots(),
        ("GET", ["api", "receipts"]) => api_receipts(state),
        ("GET", ["api", "receipts", id]) => api_receipt(state, id),
        ("GET", ["api", "audit"]) => api_audit(state),
        ("GET", ["api", "doctor"]) => api_doctor(state),
        _ => HttpResponse::error(
            404,
            "Not Found",
            ApiError::new(
                "invalid_request",
                format!("no route for {} {}", req.method, req.path),
                false,
            ),
        ),
    }
}

fn not_found_run() -> HttpResponse {
    HttpResponse::error(
        404,
        "Not Found",
        ApiError::new("run_not_found", "unknown run_id", false),
    )
}

#[derive(Deserialize)]
struct PostRunBody {
    id: Option<String>,
    bundle: String,
    policy: Option<ExecutionPolicy>,
    timeout_secs: Option<u64>,
}

fn post_run(state: &ServeState, body: &[u8]) -> HttpResponse {
    let parsed: PostRunBody = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => {
            return HttpResponse::error(
                400,
                "Bad Request",
                ApiError::new(
                    "invalid_request",
                    format!("malformed run request: {e}"),
                    false,
                ),
            )
        }
    };
    match state.submit_run(
        parsed.id,
        PathBuf::from(&parsed.bundle),
        parsed.policy,
        parsed.timeout_secs,
    ) {
        Ok(record) => HttpResponse::json(202, "Accepted", &record),
        Err(api) => {
            let (status, reason) = match api.code.as_str() {
                "invalid_request" => (400, "Bad Request"),
                "run_exists" => (409, "Conflict"),
                "capacity_exceeded" | "backend_unavailable" => (503, "Service Unavailable"),
                "policy_invalid" | "unsupported_seccomp_rule" | "unsupported_network_mode" => {
                    (422, "Unprocessable Entity")
                }
                _ => (500, "Internal Server Error"),
            };
            HttpResponse::error(status, reason, api)
        }
    }
}

fn run_output(state: &ServeState, run_id: &str, query: Option<&str>) -> HttpResponse {
    let Some(record) = state.get_run(run_id) else {
        return not_found_run();
    };
    let Some(result) = record.result else {
        return HttpResponse::error(
            409,
            "Conflict",
            ApiError::new(
                "run_not_finished",
                format!("run '{run_id}' has not produced a result yet"),
                true,
            ),
        );
    };
    let stream = query
        .and_then(|q| {
            q.split('&')
                .find_map(|p| p.strip_prefix("stream="))
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "stdout".to_string());
    let bytes = match stream.as_str() {
        "stdout" => result.stdout.clone(),
        "stderr" => result.stderr.clone(),
        other => {
            return HttpResponse::error(
                400,
                "Bad Request",
                ApiError::new(
                    "invalid_request",
                    format!("unknown stream '{other}' (expected stdout|stderr)"),
                    false,
                ),
            )
        }
    };
    HttpResponse::raw(200, "OK", "application/octet-stream", bytes)
}

fn run_artifacts(state: &ServeState, run_id: &str) -> HttpResponse {
    let Some(record) = state.get_run(run_id) else {
        return not_found_run();
    };
    if record.result.is_none() && !record.status.is_terminal() {
        return HttpResponse::error(
            409,
            "Conflict",
            ApiError::new(
                "run_not_finished",
                format!("run '{run_id}' has not finished"),
                true,
            ),
        );
    }
    let receipt_ref = record.receipt.as_ref().map(|r| {
        serde_json::json!({
            "schema": r.schema,
            "receipt_id": r.receipt_id,
            "signed": r.signature.is_some(),
        })
    });
    HttpResponse::json(
        200,
        "OK",
        &serde_json::json!({
            "diff_manifest": null,
            "snapshot_refs": [],
            "receipt": receipt_ref,
        }),
    )
}

/// Embedded browser console (Paper brand file 01M8MC3CEVP9M2MM18X17DEVD3).
const CONSOLE_HTML: &str = include_str!("../console/index.html");
const CONSOLE_CSS: &str = include_str!("../console/brand.css");

fn console_html() -> HttpResponse {
    HttpResponse::raw(
        200,
        "OK",
        "text/html; charset=utf-8",
        CONSOLE_HTML.as_bytes().to_vec(),
    )
}

fn console_css() -> HttpResponse {
    HttpResponse::raw(
        200,
        "OK",
        "text/css; charset=utf-8",
        CONSOLE_CSS.as_bytes().to_vec(),
    )
}

/// `GET /api/meta` — server identity, transport, and store locations.
fn api_meta(state: &ServeState) -> HttpResponse {
    HttpResponse::json(
        200,
        "OK",
        &serde_json::json!({
            "schema": "boxlet-serve-meta/v1",
            "version": env!("CARGO_PKG_VERSION"),
            "backend": state.backend_name(),
            "workers": state.workers(),
            "bind": state.config.bind.map(|a| a.to_string()),
            "socket_path": state.config.socket_path,
            "stdio": state.config.stdio,
            "state_root": state.config.state_root,
            "cgroup_parent": state.config.cgroup_parent,
            "boxlet_home": crate::receipt::boxlet_home(),
            "audit_log": state.config.audit_log,
        }),
    )
}

fn store_error(err: &crate::error::BoxletError) -> HttpResponse {
    HttpResponse::error(
        500,
        "Internal Server Error",
        ApiError::new("state_store", err.to_string(), true),
    )
}

/// `GET /api/sessions` — every `boxlet-session/v1` document in the default store.
fn api_sessions() -> HttpResponse {
    let store = crate::session::SessionStore::new(crate::session::SessionStore::default_dir());
    match store.list() {
        Ok(sessions) => HttpResponse::json(200, "OK", &sessions),
        Err(e) => store_error(&e),
    }
}

/// `GET /api/sessions/:id` — one session document.
fn api_session(id: &str) -> HttpResponse {
    if id.contains(['/', '\\']) || id.contains("..") {
        return HttpResponse::error(
            400,
            "Bad Request",
            ApiError::new("invalid_request", "invalid session id", false),
        );
    }
    let store = crate::session::SessionStore::new(crate::session::SessionStore::default_dir());
    match store.load(id) {
        Ok(session) => HttpResponse::json(200, "OK", &session),
        Err(e) => store_error(&e),
    }
}

fn vm_snapshot_store() -> Result<crate::vmsnap::VmSnapshotStore> {
    crate::vmsnap::VmSnapshotStore::new(crate::receipt::boxlet_home().join("vm-snapshots"))
}

/// `GET /api/vm-snapshots` — registered VM snapshot manifests + accounting.
fn api_vm_snapshots() -> HttpResponse {
    match vm_snapshot_store().and_then(|s| s.list()) {
        Ok(entries) => HttpResponse::json(200, "OK", &entries),
        Err(e) => store_error(&e),
    }
}

/// `GET /api/vm-snapshots/stats` — aggregate store metrics.
fn api_vm_snapshot_stats() -> HttpResponse {
    match vm_snapshot_store().and_then(|s| s.stats()) {
        Ok(stats) => HttpResponse::json(200, "OK", &stats),
        Err(e) => store_error(&e),
    }
}

/// Receipt directory for this serve instance (`<state_root>/receipts`).
fn receipt_dir(state: &ServeState) -> PathBuf {
    state.config.state_root.join("receipts")
}

/// `GET /api/receipts` — persisted `boxlet-receipt/v1` documents, newest first.
fn api_receipts(state: &ServeState) -> HttpResponse {
    let dir = receipt_dir(state);
    let mut receipts = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&path) {
                if let Ok(receipt) = serde_json::from_str::<crate::receipt::Receipt>(&text) {
                    receipts.push(receipt);
                }
            }
        }
    }
    receipts.sort_by_key(|r| std::cmp::Reverse(r.issued_at_unix_ms));
    receipts.truncate(256);
    HttpResponse::json(200, "OK", &receipts)
}

/// `GET /api/receipts/:id` — one receipt document (`<id>` is the receipt_id).
fn api_receipt(state: &ServeState, id: &str) -> HttpResponse {
    if id.contains(['/', '\\']) || id.contains("..") {
        return HttpResponse::error(
            400,
            "Bad Request",
            ApiError::new("invalid_request", "invalid receipt id", false),
        );
    }
    let path = receipt_dir(state).join(format!("{id}.json"));
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => {
            return HttpResponse::error(
                404,
                "Not Found",
                ApiError::new("receipt_not_found", "unknown receipt id", false),
            )
        }
    };
    match serde_json::from_str::<crate::receipt::Receipt>(&text) {
        Ok(receipt) => HttpResponse::json(200, "OK", &receipt),
        Err(e) => store_error(&crate::error::BoxletError::Registry {
            reason: format!("corrupt receipt {id}: {e}"),
        }),
    }
}

/// `GET /api/audit` — integrity + summary of the configured audit ledger.
fn api_audit(state: &ServeState) -> HttpResponse {
    let Some(path) = state.config.audit_log.clone() else {
        return HttpResponse::error(
            404,
            "Not Found",
            ApiError::new(
                "audit_not_configured",
                "serve was started without --audit-log",
                false,
            ),
        );
    };
    let logger = crate::audit::JsonlAuditLogger::new(path.clone());
    // A configured-but-never-written ledger is an empty, valid ledger.
    if !path.exists() {
        return HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "path": path,
                "integrity_ok": true,
                "empty": true,
                "summary": crate::audit::AuditSummary::default(),
            }),
        );
    }
    let integrity = logger.verify_integrity().unwrap_or(false);
    match logger.summarize() {
        Ok(summary) => HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "path": path,
                "integrity_ok": integrity,
                "summary": summary,
            }),
        ),
        Err(e) => store_error(&e),
    }
}

/// `GET /api/doctor` — host readiness diagnostics (same checks as `boxlet doctor`).
fn api_doctor(state: &ServeState) -> HttpResponse {
    let report = crate::doctor::run_doctor(&state.config.state_root, &state.config.cgroup_parent);
    HttpResponse::json(200, "OK", &report)
}

fn handle_connection<S>(state: &Arc<ServeState>, mut stream: S)
where
    S: Read + Write,
{
    let request = match read_http_request(&mut stream) {
        Ok(Some(req)) => req,
        Ok(None) => return,
        Err(e) => {
            let msg = e.to_string();
            let (status, api) = if msg.contains("1 MiB") {
                (
                    413,
                    ApiError::new("invalid_request", "request body exceeds 1 MiB", false),
                )
            } else {
                (
                    400,
                    ApiError::new("invalid_request", format!("bad request: {msg}"), false),
                )
            };
            let _ = HttpResponse::error(status, reason_phrase(status), api).write_to(&mut stream);
            return;
        }
    };
    let response = route(state, &request);
    let _ = response.write_to(&mut stream);
}

/// Runs the Unix-socket HTTP server until the process exits.
pub fn run_socket_server(state: Arc<ServeState>, socket_path: &Path) -> Result<()> {
    if socket_path.exists() {
        // Stale-socket reclamation: probe with a connect; success means a live
        // server owns it.
        if UnixStream::connect(socket_path).is_ok() {
            return Err(BoxletError::Registry {
                reason: format!(
                    "serve socket '{}' is already in use by a live server",
                    socket_path.display()
                ),
            });
        }
        std::fs::remove_file(socket_path).map_err(|source| BoxletError::StateStore {
            path: socket_path.to_path_buf(),
            source,
        })?;
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| BoxletError::StateStore {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let listener = UnixListener::bind(socket_path).map_err(|source| BoxletError::StateStore {
        path: socket_path.to_path_buf(),
        source,
    })?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
        |source| BoxletError::StateStore {
            path: socket_path.to_path_buf(),
            source,
        },
    )?;

    #[cfg(target_os = "linux")]
    {
        let workers = state.workers();
        for _ in 0..workers {
            let worker_state = Arc::clone(&state);
            std::thread::spawn(move || ServeState::worker_loop(worker_state));
        }
    }

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let conn_state = Arc::clone(&state);
                std::thread::spawn(move || handle_connection(&conn_state, stream));
            }
            Err(e) => {
                eprintln!("boxlet serve: accept error: {e}");
            }
        }
    }
    Ok(())
}

/// Runs the loopback TCP HTTP server (browser-console transport). The bind
/// address is validated to loopback by [`run_serve`] before this is spawned.
pub fn run_tcp_server(state: Arc<ServeState>, bind: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(bind).map_err(|source| BoxletError::StateStore {
        path: PathBuf::from(format!("tcp://{bind}")),
        source,
    })?;
    eprintln!("boxlet serve: listening on http://{bind} (console: http://{bind}/console)");
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_nodelay(true);
                let conn_state = Arc::clone(&state);
                std::thread::spawn(move || handle_connection(&conn_state, stream));
            }
            Err(e) => {
                eprintln!("boxlet serve: tcp accept error: {e}");
            }
        }
    }
    Ok(())
}

/// Runs the `--stdio` JSON-RPC 2.0 parity mode on stdin/stdout.
pub fn run_stdio(state: Arc<ServeState>) -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|source| BoxletError::StateStore {
                path: PathBuf::from("<stdin>"),
                source,
            })?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = handle_jsonrpc(&state, trimmed);
        if let Some(resp) = response {
            writeln!(stdout, "{resp}").map_err(|source| BoxletError::StateStore {
                path: PathBuf::from("<stdout>"),
                source,
            })?;
            stdout.flush().map_err(|source| BoxletError::StateStore {
                path: PathBuf::from("<stdout>"),
                source,
            })?;
        }
    }
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<serde_json::Value>,
    method: String,
    #[serde(default)]
    params: Option<serde_json::Value>,
}

fn jsonrpc_error(id: Option<serde_json::Value>, code: i64, message: String) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn jsonrpc_result(id: Option<serde_json::Value>, result: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

/// Dispatches one JSON-RPC line; returns `None` for notifications.
fn handle_jsonrpc(state: &ServeState, line: &str) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            return Some(jsonrpc_error(None, -32700, format!("parse error: {e}")).to_string())
        }
    };
    if req.jsonrpc.as_deref() != Some("2.0") {
        return Some(
            jsonrpc_error(
                req.id.clone(),
                -32600,
                "invalid JSON-RPC version".to_string(),
            )
            .to_string(),
        );
    }
    let is_notification = req.id.is_none();

    let result = match req.method.as_str() {
        "run.submit" => {
            #[derive(Deserialize)]
            struct SubmitParams {
                id: Option<String>,
                bundle: String,
                policy: Option<ExecutionPolicy>,
                timeout_secs: Option<u64>,
            }
            let params: SubmitParams =
                match serde_json::from_value(req.params.clone().unwrap_or(serde_json::Value::Null))
                {
                    Ok(p) => p,
                    Err(e) => {
                        return Some(
                            jsonrpc_error(req.id.clone(), -32602, format!("invalid params: {e}"))
                                .to_string(),
                        )
                    }
                };
            match state.submit_run(
                params.id,
                PathBuf::from(&params.bundle),
                params.policy,
                params.timeout_secs,
            ) {
                Ok(record) => serde_json::to_value(&record).unwrap_or(serde_json::Value::Null),
                Err(api) => {
                    return Some(
                        jsonrpc_error(
                            req.id.clone(),
                            -32000,
                            format!("{}: {}", api.code, api.message),
                        )
                        .to_string(),
                    )
                }
            }
        }
        "run.get" => {
            let run_id = req
                .params
                .as_ref()
                .and_then(|p| p.get("run_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            match state.get_run(&run_id) {
                Some(record) => serde_json::to_value(&record).unwrap_or(serde_json::Value::Null),
                None => {
                    return Some(
                        jsonrpc_error(req.id.clone(), -32004, "run_not_found".to_string())
                            .to_string(),
                    )
                }
            }
        }
        "run.cancel" => {
            let run_id = req
                .params
                .as_ref()
                .and_then(|p| p.get("run_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            match state.cancel_run(&run_id) {
                Some(record) => serde_json::to_value(&record).unwrap_or(serde_json::Value::Null),
                None => {
                    return Some(
                        jsonrpc_error(req.id.clone(), -32004, "run_not_found".to_string())
                            .to_string(),
                    )
                }
            }
        }
        other => {
            return Some(
                jsonrpc_error(req.id.clone(), -32601, format!("method not found: {other}"))
                    .to_string(),
            )
        }
    };

    if is_notification {
        None
    } else {
        Some(jsonrpc_result(req.id.clone(), result).to_string())
    }
}

/// Entrypoint used by `boxlet serve`: spawns workers and serves socket, TCP,
/// or stdio transports. A `--bind` address adds a loopback TCP listener
/// alongside the Unix socket so the browser console is reachable.
pub fn run_serve(config: ServeConfig) -> Result<()> {
    if let Some(bind) = config.bind {
        if !bind.ip().is_loopback() {
            return Err(BoxletError::Registry {
                reason: format!("--bind must be a loopback address, got {bind}"),
            });
        }
    }
    let state = Arc::new(ServeState::new(config.clone()));
    if let Some(bind) = config.bind {
        let tcp_state = Arc::clone(&state);
        std::thread::spawn(move || {
            if let Err(e) = run_tcp_server(tcp_state, bind) {
                eprintln!("boxlet serve: tcp listener failed: {e}");
            }
        });
    }
    if config.stdio {
        #[cfg(unix)]
        {
            return run_stdio(state);
        }
        #[cfg(not(unix))]
        {
            return Err(BoxletError::Registry {
                reason: "boxlet serve requires a unix platform".to_string(),
            });
        }
    }
    let socket = config
        .socket_path
        .clone()
        .ok_or_else(|| BoxletError::Registry {
            reason: "boxlet serve requires --socket <path> or --stdio".to_string(),
        })?;
    run_socket_server(state, &socket)
}

/// Default socket path: `$XDG_RUNTIME_DIR/boxlet/serve.sock`, falling back to
/// `/tmp/boxlet-$UID/serve.sock`.
pub fn default_socket_path() -> PathBuf {
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("boxlet").join("serve.sock");
    }
    #[cfg(unix)]
    {
        PathBuf::from(format!("/tmp/boxlet-{}/serve.sock", fallback_uid_dir()))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from("boxlet-serve.sock")
    }
}

#[cfg(unix)]
fn fallback_uid_dir() -> String {
    // No libc dependency: shells export UID on unix; fall back to a shared dir.
    std::env::var("UID").unwrap_or_else(|_| "shared".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_formats_known_epoch() {
        // 2024-01-01T00:00:00Z = 1704067200_000 ms
        assert_eq!(
            rfc3339_from_unix_ms(1_704_067_200_000),
            "2024-01-01T00:00:00.000Z"
        );
        // 1970-01-01T00:00:00.001Z
        assert_eq!(rfc3339_from_unix_ms(1), "1970-01-01T00:00:00.001Z");
    }

    #[test]
    fn civil_from_days_matches_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn http_request_parses_content_length() {
        let mut buf: &[u8] = b"POST /runs HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello";
        let req = read_http_request(&mut buf).unwrap().unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/runs");
        assert_eq!(req.body, b"hello");
    }

    #[test]
    fn route_healthz_and_404() {
        let state = Arc::new(ServeState::new(ServeConfig {
            socket_path: None,
            stdio: true,
            state_root: PathBuf::from("/tmp/boxlet-test"),
            cgroup_parent: PathBuf::from("/tmp/boxlet-test-cg"),
            bind: None,
            audit_log: None,
        }));
        let resp = route(
            &state,
            &HttpRequest {
                method: "GET".into(),
                path: "/healthz".into(),
                query: None,
                body: vec![],
            },
        );
        assert_eq!(resp.status, 200);
        let resp = route(
            &state,
            &HttpRequest {
                method: "GET".into(),
                path: "/nope".into(),
                query: None,
                body: vec![],
            },
        );
        assert_eq!(resp.status, 404);
    }

    fn get(state: &ServeState, path: &str) -> HttpResponse {
        route(
            state,
            &HttpRequest {
                method: "GET".into(),
                path: path.into(),
                query: None,
                body: vec![],
            },
        )
    }

    #[test]
    fn console_and_api_routes_respond() {
        let tmp = tempfile::tempdir().unwrap();
        let state = ServeState::new(ServeConfig {
            socket_path: None,
            stdio: true,
            state_root: tmp.path().to_path_buf(),
            cgroup_parent: tmp.path().join("cg"),
            bind: Some("127.0.0.1:8080".parse().unwrap()),
            audit_log: None,
        });

        let resp = get(&state, "/console");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, "text/html; charset=utf-8");
        assert!(resp
            .body
            .windows(b"boxlet console".len())
            .any(|w| w == b"boxlet console"));

        let resp = get(&state, "/console/brand.css");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, "text/css; charset=utf-8");

        let resp = get(&state, "/");
        assert_eq!(resp.status, 200);

        let resp = get(&state, "/api/meta");
        assert_eq!(resp.status, 200);
        let meta: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(meta["schema"], "boxlet-serve-meta/v1");
        assert_eq!(meta["bind"], "127.0.0.1:8080");

        for path in [
            "/runs",
            "/api/sessions",
            "/api/vm-snapshots",
            "/api/vm-snapshots/stats",
            "/api/receipts",
            "/api/doctor",
        ] {
            let resp = get(&state, path);
            assert_eq!(resp.status, 200, "{path} should return 200");
        }

        // Unconfigured audit ledger reports an honest 404, not fake data.
        let resp = get(&state, "/api/audit");
        assert_eq!(resp.status, 404);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["error"]["code"], "audit_not_configured");

        // Traversal attempts are rejected.
        let resp = get(&state, "/api/sessions/..");
        assert_eq!(resp.status, 400);
        let resp = get(&state, "/api/receipts/..%2F..%2Fetc");
        assert_eq!(resp.status, 400);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn submit_and_get_run_roundtrip() {
        let state = ServeState::new(ServeConfig {
            socket_path: None,
            stdio: true,
            state_root: std::env::temp_dir().join("boxlet-serve-test-state"),
            cgroup_parent: std::env::temp_dir().join("boxlet-serve-test-cg"),
            bind: None,
            audit_log: None,
        });
        // Nonexistent bundle → invalid_request.
        let err = state
            .submit_run(None, PathBuf::from("/nonexistent-bundle"), None, None)
            .unwrap_err();
        assert_eq!(err.code, "invalid_request");
        assert!(state.get_run("run_nonexistent").is_none());
    }
}
