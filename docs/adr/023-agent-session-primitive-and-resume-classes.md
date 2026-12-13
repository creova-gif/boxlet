# ADR-023: Agent Session Primitive with Honest Resume Classes

- **Status:** Accepted (store + portable CLI implemented; run/resume execution Linux-gated)
- **Date:** 2026-12-12
- **Deciders:** Boxlet maintainers
- **Related:** ADR-014 (VMM execution), ADR-017 (receipts), ADR-022 (VM snapshots), V11-M3 design (`docs/designs/boxlet-v11-platform.md`)

## Context

V11-M3 calls for a minimal agent-session primitive: named, resumable
run-chains that let an agent (or operator) save work and continue later.
The hard requirement from the design doc is *honesty*: a session must never
claim a stronger resume guarantee than the underlying checkpoint provides.
A filesystem snapshot restores the workspace but loses process memory; a
Firecracker VM snapshot restores live state but only on compatible
hardware/backend.

## Decision

A portable `session` module (`src/session.rs`) owns `boxlet-session/v1`
documents at `$BOXLET_HOME/sessions/<id>.json` (pretty JSON, one file per
session — portable, inspectable, exportable).

- **`AgentSession`:** id (validated container-id-safe), name, backend label,
  OCI bundle path, ordered `steps`, creation/update timestamps.
- **`SessionStep`:** ordinal, label, recorded command argv, receipt id,
  `fs_snapshot_id`, `vm_snapshot_id`, `resume_class`, status, timestamp.
- **`ResumeClass` (never upgraded silently):**
  - `vm_state_restore` — live VM state restore (reserved; recorded only when
    a VM snapshot actually exists).
  - `fs_snapshot_restart` — fs snapshot restore + command restart; process
    memory is lost. This is what `session run`/`session checkpoint` record.
  - `fresh_start` — no checkpoint; resume re-runs the recorded command.
- **CLI (`boxlet session`):** `create`/`list`/`show`/`checkpoint` are fully
  portable (no sandbox execution). `run` executes `sh -c <CMD>` through the
  Linux engine, checkpoints the bundle rootfs into `<store>/snapshots/`, and
  appends a step carrying its receipt id and `fs_snapshot_restart` class.
  `resume [--step N]` loads the selected step, restores its fs snapshot over
  the bundle rootfs (reporting the applied `FsDiff`), and re-executes the
  recorded argv verbatim — then checkpoints and records the new step.
  `vm_state_restore` steps fail closed with guidance to `checkpoint restore`.
- **Policy surface:** `session run|resume` accept a focused flag subset plus
  `--policy <ExecutionPolicy.json>` as a fallback base — the same
  cli-over-file merge semantics as `run --template` (ADR-020) — avoiding a
  second full flag surface to maintain.

## Consequences

- Session documents are plain JSON: diffable, exportable, and readable by
  external tooling without boxlet (data portability, no lock-in).
- Resume is honest by construction: the recorded `resume_class` reflects
  exactly what was checkpointed, and `session resume` emits a
  `boxlet-session-resume/v1`-shaped report (`ResumeReport`) with the applied
  fs diff and restart argv.
- Live VM-state resume through sessions is deliberately *not* wired yet;
  attempting it errors rather than degrading silently. Recorded
  `vm_snapshot_id` fields leave room for the Firecracker path once the KVM
  runner validates ADR-022 end-to-end.
- Deferred (TODOS.md): session GC/retention over `snapshots/`, resume into
  an alternate rootfs without mutating the source bundle, and
  `vm_state_restore` execution.
