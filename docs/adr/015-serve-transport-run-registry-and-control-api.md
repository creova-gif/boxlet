# ADR-015: Serve Transport, Run Registry, and Control API Contract
- **Status:** Proposed
- **Owner:** Justin Mafie

## Context

`boxlet serve` is the embeddable control seam for trusted local callers —
the surface sibling products (SmallCloud, Keelway) and agent harnesses use
to submit, observe, and collect sandboxed executions without shelling out
to the CLI per call. The v11 platform design fixes the shape
(`docs/designs/boxlet-v11-platform.md`): `POST /runs`, `GET /runs/{id}`,
`DELETE /runs/{id}`, artifact + receipt retrieval, and `--stdio`
JSON-RPC parity, served over a Unix socket, local-only by design.

Two hard constraints shape the decision:

1. **`Engine::run` is synchronous and blocking.** It performs rootfs
   preparation, backend spawn, and (on the VM path) waits for guest
   completion — runs take seconds to minutes. A request handler that
   calls `Engine::run` inline serializes all submissions and pins HTTP
   connections open for the run's duration. The serve layer therefore
   needs a run-registry + worker model, not per-request execution.
2. **The crate is deliberately dependency-minimal.** `src/fc.rs` already
   carries a hand-rolled, dependency-free HTTP/1.1 client over Unix
   sockets. Pulling axum/hyper/tokio into the crate for one local
   listener would add an async runtime and ~50 transitive deps to a
   binary whose stated value is a small auditable surface.

DX review adds two contract requirements: the endpoint/method list and
JSON schemas must be specified *in this ADR* so clients can be written
against them before implementation (D1), and every error response must
carry a stable machine-readable `code` agents can branch on (D4).

## Decision

### Transport

- **`boxlet serve --socket <path>`** — HTTP/1.1 over a Unix domain
  socket. Default path: `$XDG_RUNTIME_DIR/boxlet/serve.sock` (fallback
  `/tmp/boxlet-$UID/serve.sock`). Socket created mode `0600`; the serve
  process refuses to start if the path exists and is not its own stale
  socket. No TCP listener exists in v1 — local-only is a security
  property, not a limitation.
- **`boxlet serve --stdio`** — newline-delimited JSON-RPC 2.0 subset on
  stdin/stdout for embedders that prefer in-process pipes over sockets.
  Method names mirror the HTTP surface (`run.submit`, `run.get`,
  `run.cancel`); identical request/response schemas. This is a parity
  contract, not a second API.
- **HTTP implementation:** a minimal synchronous HTTP/1.1 server in
  `src/serve.rs` — accept loop on the UDS, one thread per connection,
  Content-Length framing, `Connection: close` semantics. Reuses the
  same no-dependency posture as `src/fc.rs`. Thread-per-connection is
  correct here: connections are few, trusted-local, and short-lived
  (POST returns immediately; GETs are polls).

### Run registry and concurrency (resolves eng-review E1)

- `POST /runs` validates the request, allocates a `run_id`
  (`run_<ulid>`), enqueues a `RunJob`, and returns `202 Accepted` with
  the run record in `queued` state. It **never** calls `Engine::run`
  inline.
- A fixed worker pool — `min(available_parallelism, BOXLET_SERVE_WORKERS)`
  threads, default `available_parallelism` — drains the queue. Each
  worker constructs/reuses an `Engine<LinuxBackend>` (or the configured
  backend) and calls `Engine::run` synchronously. Runs are CPU/IO-heavy
  and short-lived; thread-per-run within the bounded pool is sufficient
  for v1. No async runtime.
- `GET /runs/{id}` returns the run record: `status`
  (`queued | running | succeeded | failed | cancelled`), timestamps,
  and on completion the full `ExecutionResult` (bounded stdout/stderr
  inline up to `max_output_bytes`; larger output retrievable via
  `GET /runs/{id}/output?stream=stdout|stderr` with range support).
- `DELETE /runs/{id}` cancels: `queued` → `cancelled` immediately;
  `running` → best-effort backend teardown (Firecracker process kill /
  cgroup removal where the backend supports it) then `cancelled`.
  Idempotent; deleting a finished run returns its final state.
- Registry is in-memory with a TTL GC (`BOXLET_SERVE_RUN_TTL`, default
  1h after completion) and a hard cap (`BOXLET_SERVE_MAX_RUNS`, default
  1024 queued+running). Eviction of a *running* job is not permitted;
  only terminal records age out. Restart loses all run state — serve is
  a control seam, not a datastore.

### Endpoint contract (resolves DX D1)

All bodies are JSON. Requests larger than 1 MiB are rejected `413`.

| Method & path | Request | Success | Errors |
|---|---|---|---|
| `GET /healthz` | — | `200 {"status":"ok","backend":"...","workers":N}` | — |
| `POST /runs` | `{id?, bundle, policy?, timeout_secs?}` | `202 RunRecord` (`queued`) | `400 invalid_request`, `409 run_exists`, `422 policy_invalid`, `503 backend_unavailable` |
| `GET /runs/{id}` | — | `200 RunRecord` | `404 run_not_found` |
| `DELETE /runs/{id}` | — | `200 RunRecord` (final state) | `404 run_not_found` |
| `GET /runs/{id}/output?stream=stdout\|stderr` | — | `200` raw bytes, `Content-Length` | `404 run_not_found`, `409 run_not_finished` |
| `GET /runs/{id}/artifacts` | — | `200 {diff_manifest?, snapshot_refs?}` — populated when the backend produces them (M1 receipts extend this) | `404 run_not_found`, `409 run_not_finished` |

`RunRecord` schema:

```json
{
  "run_id": "run_01J...",
  "container_id": "cell-7f3a",
  "status": "queued|running|succeeded|failed|cancelled",
  "created_at": "RFC3339",
  "started_at": "RFC3339|null",
  "finished_at": "RFC3339|null",
  "result": "ExecutionResult|null",
  "error": {"code": "...", "message": "..."} | null
}
```

`POST /runs` request schema:

```json
{
  "id": "optional container id (validated by validate_container_id)",
  "bundle": "/abs/path/to/oci-bundle",
  "policy": "ExecutionPolicy object (same shape as `boxlet run --policy`)",
  "timeout_secs": "optional override, clamped to policy bounds"
}
```

### Error envelope (resolves DX D4)

Every non-2xx response:

```json
{"error": {"code": "<stable_code>", "message": "<human readable>", "retryable": false}}
```

Stable codes, mapped from `BoxletError` variants:

| code | HTTP | Source |
|---|---|---|
| `invalid_request` | 400 | malformed JSON, bad path id, missing fields |
| `run_not_found` | 404 | unknown run_id |
| `run_not_finished` | 409 | output/artifacts requested mid-run |
| `run_exists` | 409 | duplicate container id already queued/running |
| `policy_invalid` | 422 | `InvalidPolicy`, `UnsupportedSeccompRule`, `UnsupportedNetworkMode` |
| `container_not_found` | 404 | bundle/state lookup miss |
| `backend_unavailable` | 503 | `UnsupportedExecution`, `UnsupportedPlatform` — retryable |
| `internal` | 500 | anything else — retryable false |

`code` values are part of the contract; new codes may be added, existing
ones never renamed. `BoxletError` gains a `fn code(&self) -> &'static str`
method so CLI stderr and serve errors share one mapping.

### Trust and bounds

- UDS peer credentials (`SO_PEERCRED`) are checked when
  `--allow-uid <uid>` is passed; default allows any local uid (the socket
  file mode already restricts to the owner).
- Concurrency, body size, run TTL, and queue cap are env-tunable with
  the defaults above. No request field can widen them.
- Serve does not expose snapshot, branch, or audit mutation endpoints in
  v1 — read-only `artifacts` retrieval only. Those land with the receipt
  ADR.

## Alternatives Considered

- **axum/hyper + tokio** — idiomatic async HTTP, but adds an async
  runtime and ~50 transitive deps to a crate whose value is a small
  auditable surface; the engine is sync anyway, so async buys nothing
  (eng-review E3). Rejected.
- **gRPC / tonic** — stronger typing, but protobuf toolchain + tokio;
  the consumers are local processes that can speak HTTP/JSON trivially.
  Rejected.
- **Per-request `Engine::run` on the handler thread** — simplest, but
  serializes all runs and holds connections open for minutes; violates
  the "agents submit many parallel cells" premise. Rejected (E1).
- **Thread-per-request spawn** — unbounded; a burst of POSTs spawns
  unbounded workers each doing rootfs prep. Rejected in favor of the
  bounded queue + worker pool.
- **stdio-only, no socket** — simpler, but forces one serve process per
  consumer and complicates multi-client hosts (SmallCloud admission
  control wants one daemon). Kept as parity mode, not the only mode.

## Consequences & Failure Modes

- **Positive:** clients get a stable, versioned contract (`serve/v1`)
  before any code lands; the run-registry decouples submission latency
  from execution latency; zero new dependencies; honest `503
  backend_unavailable` instead of hangs on non-Linux hosts.
- **In-memory registry is ephemeral** — restart drops run history.
  Acceptable: serve is a control seam; durable history is the audit
  log's job (already append-only on disk).
- **Worker pool sizing** — `available_parallelism` workers each running
  a full sandbox may oversubscribe memory on small hosts. Mitigation:
  `BOXLET_SERVE_WORKERS` override + admission control is the consumer's
  job in v1 (documented, not enforced).
- **UDS vs TCP** — no remote access in v1 is deliberate; remote/multi-
  tenant serve is a v12+ ADR with authn/z, TLS, and per-tenant quotas.
- **Receipt/artifact schema** is intentionally deferred — this ADR fixes
  the transport and run lifecycle; `boxlet-receipt/v1` and attestation
  get their own ADR per the design doc's next-steps list.
