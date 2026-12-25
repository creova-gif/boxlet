# ADR-024: Serve Read API, Browser Console, and Loopback TCP Transport

- **Status:** Accepted (implemented; Linux execution paths remain CI-gated)
- **Date:** 2026-12-12
- **Deciders:** Boxlet maintainers
- **Related:** ADR-015 (serve transport/run registry/control API), ADR-017 (receipts/audit chain), ADR-022 (VM snapshots), ADR-023 (agent sessions)

## Context

`boxlet serve` (ADR-015) exposed a minimal control API — run submission,
polling, cancellation, output retrieval — over a Unix socket or stdio
JSON-RPC. Two gaps remained for the product surface:

1. **Observability was CLI-only.** Sessions, VM snapshots, receipts, the
   audit ledger, and host diagnostics were only visible via individual
   `boxlet` subcommands; there was no unified read surface.
2. **No browser-reachable transport.** The Unix socket cannot be opened by
   a browser, so the Paper-designed console concept (brand file
   `01M8MC3CEVP9M2MM18X17DEVD3`, applications page 05.8–05.12) could not be
   served by the product itself.

## Decision

Extend the existing `route()` dispatcher — no new server framework — with
read-only endpoints, and embed a single-file browser console in the binary.

### Read API (`GET` only)

| Route | Source |
|---|---|
| `GET /runs` | In-memory `RunRegistry` (newest first, capped at 256) |
| `GET /api/meta` | Version, backend, transports, store paths |
| `GET /api/sessions[/:id]` | `SessionStore` at `$BOXLET_HOME/sessions` |
| `GET /api/vm-snapshots[/stats]` | `VmSnapshotStore` at `$BOXLET_HOME/vm-snapshots` |
| `GET /api/receipts[/:id]` | `<state_root>/receipts/*.json` (`boxlet-receipt/v1`) |
| `GET /api/audit` | `--audit-log` ledger: integrity + `AuditSummary` |
| `GET /api/doctor` | `run_doctor(state_root, cgroup_parent)` |

All store reads are best-effort: a missing/unreadable store returns an
empty list or a `state_store` error envelope — never fabricated data. A
configured-but-empty audit ledger returns `empty: true` with a default
summary rather than an error. ID path segments reject `/`, `\`, and `..`.

`--audit-log` (previously only wired to `boxlet run`) now also attaches a
`JsonlAuditLogger` to the serve engine on Linux, so `POST /runs` executions
record lifecycle events that `/api/audit` can verify.

### Console

`GET /console` (and `/`) serves `console/index.html`, embedded via
`include_str!`, styled by `console/brand.css` (the Paper brand tokens).
The UI is deliberately read-only and honest: every panel renders only data
the API actually returns, with explicit empty states naming the CLI command
that produces the data (`boxlet checkpoint create`, `boxlet session create`,
`boxlet attest`). No simulated metrics, no placeholder controls.

### Loopback TCP transport

`boxlet serve --bind <addr>` adds a `TcpListener` alongside the Unix
socket, sharing the same `Arc<ServeState>` (one registry — runs submitted
via TCP are visible via UDS and vice versa). The bind address **must be
loopback**; `run_serve` rejects anything else before spawning, because the
control API has no authentication and must never be exposed off-host.
`--bind` conflicts with `--stdio`.

`handle_connection` was generalized from `UnixStream` to `Read + Write`;
per-connection timeouts moved to the accept loops where the concrete stream
type is known.

## Consequences

- The console turns the moat artifacts (receipts, audit chain, sessions,
  snapshot lineage) into a visible product surface — brand-trust and
  switching-cost moats get a UI without new backend machinery.
- TCP is opt-in and loopback-only; the default Unix-socket posture
  (0600, same-UID) is unchanged.
- Read endpoints enumerate `$BOXLET_HOME` stores, so the console reflects
  CLI-created sessions/snapshots/receipts too — one source of truth.
- Deferred: authenticated remote console, SSE live updates, write actions
  (session resume, snapshot fork) through the UI.
