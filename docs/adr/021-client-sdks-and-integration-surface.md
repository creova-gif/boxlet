# ADR-021: Client SDKs and the Integration Surface

- **Status:** Accepted (Python + TypeScript SDKs implemented)
- **Date:** 2026-02-01
- **Deciders:** Boxlet maintainers
- **Related:** ADR-015 (serve transport), ADR-017 (receipts), ADR-020 (templates)

## Context

Boxlet's differentiated value — verified isolation, mediated networking,
signed templates, receipts — only compounds if third parties can drive it.
The directive calls for "a reusable ecosystem of SDKs and integration
adapters" and preservation of standalone value alongside Keelway and other
agent infrastructure.

The serve API (ADR-015) already exposes two transports: HTTP/1.1 over a
Unix socket and `--stdio` JSON-RPC. Both are stable, versioned-by-schema
contracts. What was missing is a maintained client that turns raw HTTP
into typed calls.

## Decision

**The serve wire contract is the SDK contract.** SDKs are thin,
hand-maintained clients over the existing transports — no new server
surface, no RPC framework, no generated stubs in v1.

1. **`sdks/python/boxlet-client`** (implemented): stdlib-only Python 3.9+
   package. `BoxletClient(socket_path)` with `healthz`, `submit_run`,
   `get_run`, `cancel_run`, `output`, `artifacts`, `wait`. Typed
   `RunRecord`/`RunStatus`/`ApiError` mirrors; `BoxletError` carries the
   stable snake_case `code` + `retryable` from the ADR-015 error table.
   Default socket path mirrors the server's `$XDG_RUNTIME_DIR` →
   `/tmp/boxlet-$UID` fallback.

2. **Transport choice**: HTTP-over-UDS is the canonical SDK transport
   (request/response maps cleanly, error envelope is HTTP-native).
   `--stdio` JSON-RPC remains the parity/embed mode for agent harnesses
   that spawn `boxlet serve` as a subprocess; SDKs may add it later but
   v1 does not.

3. **Schema mirroring, not codegen**: `RunRecord`, `ApiError`, and the
   `boxlet-receipt/v1` document are small, stable, and serde-typed on the
   server. Hand-written dataclasses/Pydantic models per SDK are cheaper
   to maintain than a codegen pipeline at this schema size; revisit if
   the contract grows a second axis (e.g., streaming output).

4. **Keelway seam**: Keelway (and other agent infrastructure) integrates
   at the *serve* boundary — submit runs, poll records, verify receipts —
   not by linking the boxlet crate. The Python SDK is the reference
   adapter shape; a Keelway adapter is a thin wrapper that adds its own
   auth/workspace concepts on top of `BoxletClient`. No boxlet-side
   changes required for v1 integration.

## Consequences

- Third parties get typed access today with zero server changes; the
  socket-mode-0600 boundary and error codes are the entire trust surface.
- SDK releases track CLI semver; schema additions are additive-only
  (serde defaults) so old clients keep working.
- `sdks/typescript/@boxlet/client` (implemented): zero-dependency ESM
  package (`index.js` + `index.d.ts`), Node >= 18 via `node:http` over
  `socketPath`; identical method surface and error semantics to the
  Python SDK. Tests use `node --test` against an in-process stub UDS
  server.
- `StdioClient` in the Python SDK (implemented): line-delimited
  JSON-RPC 2.0 over a spawned `boxlet serve --stdio` subprocess —
  `run.submit`/`run.get`/`run.cancel` with domain-error mapping back to
  `BoxletError`. Verified against the real binary.
- `StdioClient` in the TS SDK (implemented): same JSON-RPC contract via
  `node:child_process` + `node:readline`; both SDKs now cover both
  transports.
- Verify helpers in both SDKs (implemented): `verify_template`/
  `verify_receipt` (Python) and `verifyTemplate`/`verifyReceipt` (TS)
  wrap `boxlet template-verify --json` / `boxlet verify --json`,
  shelling out to the binary (`BOXLET_BIN` or PATH) so signature
  verification always uses the canonical implementation — no ported
  crypto. `boxlet verify` gained a `--json` report mode to support this.
  Verified end-to-end: signed template verifies, tampered template
  fails `signature.sig`.
- Template lifecycle helpers in both SDKs (implemented):
  `compose_templates`/`build_template_index` (Python) and
  `composeTemplates`/`buildTemplateIndex` (TS) wrap
  `boxlet template-compose` / `boxlet template-index --json`, completing
  SDK parity with the full ADR-020 template lifecycle.
- Remaining follow-ons: none planned for v1; SDK surface tracks the
  serve/template/receipt contracts as they evolve.
