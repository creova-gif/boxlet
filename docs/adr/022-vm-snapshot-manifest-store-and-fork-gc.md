# ADR-022: VM Snapshot Manifest, Fork Refcounting, and Retention GC

- **Status:** Accepted (store + CLI implemented; live Firecracker path KVM-gated)
- **Date:** 2026-12-12
- **Deciders:** Boxlet maintainers
- **Related:** ADR-014 (VMM execution), ADR-017 (receipts), ADR-018 (networking), V11-M3 design (`docs/designs/boxlet-v11-platform.md`)

## Context

V11-M3 adds `boxlet checkpoint` (create/fork/restore) over Firecracker
`snapshot.create`/`snapshot.load`. Two problems must be solved before that is
safe to operate:

1. **Portability pins.** Firecracker snapshots are only restorable on the same
   snapshot-format version, CPU model class, and kernel — the design doc
   requires manifests that pin these so incompatible restores fail before
   touching the VMM.
2. **Fork disk economics.** N-way VM branching shares parent memory until
   written (diff snapshots / lazy restore). Per-VM snapshot dirs multiply
   disk; TODOS.md deferred "refcounting for forks, per-session/per-class
   retention, and store-size metrics."

## Decision

A portable `vmsnap` module (`src/vmsnap.rs`) owns a manifest registry at
`<store>/<id>/manifest.json` (`boxlet-vm-snapshot/v1`-shaped
`VmSnapshotManifest`):

- **Pins:** `snapshot_format_version`, `cpu_template`, `kernel_release`,
  `mem_mib`, `vcpu_count`, plus network plumbing (`tap_device`,
  `block_file`, `vsock_socket`) and `rootfs_digest`.
- **Lineage & sharing:** `parent_id` records fork lineage;
  `payload_source` records which snapshot's directory holds the actual
  `mem`/`vmstate`/`snap` files. A fork registers with
  `payload_source = parent's payload_source` and no file names; it shares
  until `record_payload` marks divergence.
- **Fail-closed resolution:** `resolve_payload` returns absolute paths only
  when all three payload files exist; restores never fabricate state.
- **GC:** `gc` orders candidates by `(created_at_unix, id)`, applies TTL
  (global `--older-than` with per-`class` overrides via `--class-ttl`),
  count, and byte caps, and *protects* any payload owner still referenced by
  a live fork (`protected` list in the report). `delete` refuses to remove a
  referenced payload owner.
- **Metrics:** `stats` reports snapshot count, total bytes, and sharing
  topology for unit-economics tracking.

CLI (`boxlet checkpoint`): `create`/`fork`/`restore` attach to a running
VMM's `--api-sock` via `FirecrackerApiClient` (no process ownership), call
the FC snapshot API, then maintain the manifest store; `list`/`gc`/`stats`
are pure store operations that work without KVM.

## Alternatives Considered

- **Reusing `WorkspaceSnapshot`/`gc_snapshots`:** rejected — those model
  rootfs trees for the namespace backend; VM snapshots need lineage,
  payload sharing, and VMM-compat pins that filesystem manifests don't have.
- **Copy-on-write payload dedup (reflink/overlay):** deferred — FC diff
  snapshots already share memory host-side; our refcount model tracks the
  accounting without filesystem tricks that aren't portable.
- **Embedding manifests in the audit chain:** possible later (receipts can
  cite snapshot ids); kept out of v1 to avoid coupling retention to signing.

## Consequences & Failure Modes

- **Orphaned payload dirs:** `create` writes FC payload files before
  registering the manifest; a crash between leaves files without a manifest.
  GC ignores non-manifest dirs today — a sweeper for manifest-less dirs is a
  known gap (reported, not silent).
- **CPU-template pinning is declarative:** `cpu_template` is recorded but
  not yet enforced at restore time; enforcement lands with the restore-path
  compat check in a follow-up.
- **Shared-fork accounting:** byte caps measure real on-disk bytes; a store
  of mostly-shared forks can be under its byte cap while logically large —
  acceptable, since disk is the constrained resource.
- **KVM gate:** `create`/`fork`/`restore` are untested against real
  Firecracker until the `firecracker-spike` CI job runs on a KVM runner;
  the API shapes follow the FC v1.x REST contract and are mock-tested.
