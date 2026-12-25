# TODOS

Deferred work captured during `/plan-ceo-review` of the boxlet v11 design
(`docs/designs/boxlet-v11-platform.md`, 2026-12-01).

## Deferred from v11 scope

- **CRIU-on-namespaces checkpoint spike (E6).** Timeboxed experiment for
  `LinuxBackend` process-state checkpoint alongside Firecracker VM snapshots.
  Landscape assessment: CRIU breaks on live TCP/mTLS/credentials; VM path is
  primary. Value: covers non-VMM hosts if it works.
- **Metered billing / usage-based pricing export.** v11 ships resource-envelope
  caps + `boxlet cost` usage-accounting events (CPU-seconds, memory peak,
  io bytes, wall time). True metered billing needs a pricing/rating layer —
  SmallCloud's concern, not boxlet's.
- **Public SDK/CLI polish.** v11 optimizes for Keelway + SmallCloud integration
  depth; a public SDK is layered on after contracts stabilize.
- **VM-backend demo arc.** `boxlet demo` shipped the namespace-backend
  acceptance arc (snapshot → race → diff → promote → verify, CI check 29).
  The design's full cinematic arc — pull → serve → checkpoint → fork-N →
  race → promote → verify — still needs the Firecracker path, gated on the
  KVM CI runner (`firecracker-spike`).
- **Agent OS north-star items.** The minimal run-chain primitive shipped in
  ADR-023 (`boxlet session`: portable `boxlet-session/v1` store, honest
  resume classes, fs-snapshot resume on Linux). Still deferred: session
  persistence beyond run-chains (live process state, `vm_state_restore`
  execution once KVM-validated), session GC/retention, agent-to-agent
  messaging, tool marketplace — documented direction, explicitly out of v11
  scope.
- **Snapshot store retention/GC policy.** Filesystem side shipped:
  `boxlet snapshot-gc` (`gc_snapshots`) provides TTL/max-count/max-bytes
  eviction, `--keep` pinning, and `--dry-run`. VM side shipped in ADR-022:
  `boxlet checkpoint gc` adds fork refcounting (payload owners referenced by
  live forks are protected), per-class TTL overrides (`--class-ttl`),
  `--keep` pins, dry-run, and `checkpoint stats` store metrics. Shipped
  since: orphan-payload sweeper (`checkpoint gc` collects manifest-less
  payload dirs past a grace window, reports corrupt manifests as `suspect`)
  and CPU-template enforcement at restore (`fork`/`restore` fail closed on
  `machine-config` mismatch). Surfaced by /plan-ceo-review Section 7.
