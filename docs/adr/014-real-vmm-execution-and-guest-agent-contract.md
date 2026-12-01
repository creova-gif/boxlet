# ADR-014: Real VMM Execution and Guest-Agent Contract
- **Status:** Proposed
- **Owner:** Justin Mafie

## Context
`MicroVmBackend::run` (`src/microvm.rs:495-582`) never launches a VM: it
writes a VMM config JSON, transitions state-store statuses
(`create`→`start`→`kill`→`delete`), and returns `exit_code: Some(0)` with
the config JSON as stdout and configured memory as `memory_peak_bytes`.
This fabricates success — `boxlet eval`, branch promotion, and any future
execution receipt would record outcomes for runs that never happened.
V11-M0 exists because a control plane on a stub poisons every receipt
built on it.

The v11 design (`docs/designs/boxlet-v11-platform.md`) requires a real
VMM path before `serve`, `checkpoint`, or mediated networking: guest
commands must be observable by the host, guest stdio/credentials must
flow over a defined channel, and unsupported environments must fail
closed.

## Decision
1. **Firecracker is the primary VMM.** It is launched as a real process
   (never in-process), jailed via the Firecracker jailer or equivalent
   namespace isolation, with `/dev/kvm` access required. `libkrun` is
   **not** implemented in M0 — a post-M0 spike ADR evaluates it only if
   Firecracker's footprint or snapshot ergonomics prove problematic
   (zero-C constraint preserved either way; both are external binaries,
   not linked libraries).
2. **Honest execution invariant.** Until a guest command's stdout is
   independently observed by the host, `MicroVmBackend::run` returns an
   explicit `UnsupportedExecution`-class error. Fabricated exit codes,
   synthetic stdout, and configured-values-as-observed are prohibited.
   This is a breaking behavior change shipped with a changelog note.
3. **Guest-agent contract.** Arbitrary OCI images contain no boxlet agent.
   Rootfs conversion (the same path `image-unpack`/bundle preparation
   already uses) **injects a pinned, versioned guest agent binary** plus
   a minimal init that spawns it. The agent speaks a versioned RPC over
   vsock (CID assigned per VM; vsock device required in guest kernel —
   documented image requirement) with serial console as fallback for
   debugging only, never as the control channel. Exec requests, stdio
   streaming, and injected-credential delivery all flow through the
   agent. Images that cannot be converted (read-only layers that reject
   injection, incompatible agent ABI) fail at convert/pull time with an
   explicit error — never at run time.
4. **Privilege model.** The jailer drops to a dedicated unprivileged
   user; `/dev/kvm` access is the only hardware privilege, granted via
   group or udev rule (CI needs an x86_64 runner + udev fix — macOS dev
   hosts verify compile/lint only). Snapshot directories live under the
   state root with per-VM subdirectories; tap/vsock paths are recorded in
   the snapshot manifest for M3 portability.
5. **Deterministic teardown.** Every VM lifecycle ends in `kill`+`delete`
   of the Firecracker process and jailer resources, even on error paths;
   leaked VMM processes are a bug, audited by `doctor`.

## Alternatives Considered
- **CRIU on namespaces** — rejected: breaks on live TCP/mTLS/credential
  state; deferred to TODOS.md as a post-M3 spike.
- **In-process VMM library (rust-vmm/firecracker as a crate)** — rejected:
  no mature embeddable crate exists; subprocess + API socket is the
  supported integration and keeps blast radius outside boxlet.
- **Serial console as control channel** — rejected as primary: no
  multiplexing, no auth boundary, fragile parsing; retained for debug.
- **Agent fetched at runtime from network** — rejected: violates
  fail-closed egress and digest-pinning; agent is baked at convert time.

## Consequences & Failure Modes
- **Breaking change:** `MicroVmBackend::run` stops returning fabricated
  success; callers relying on `exit_code: 0` on unsupported hosts now get
  `UnsupportedExecution`. Changelog + migration note required.
- **New hard dependency:** Firecracker binary + `/dev/kvm` on Linux x86_64.
  `doctor` must detect and report this; absence is a clean error, not a
  panic.
- **Guest agent is a supply-chain surface:** pinned version, sha256 in
  the conversion manifest, signed release artifacts; agent bugs are
  confined to the guest but can lie about exit codes — receipts record
  agent-reported vs host-observed values distinctly.
- **Snapshot disk economics:** per-VM snapshot dirs multiply disk on
  fork; retention/GC policy remains in TODOS.md (D9).
- **Verification boundary:** M0 acceptance requires a guest hello-world
  on Linux CI with stdout observed on the host — not claimed from unit
  tests alone.
