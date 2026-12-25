# Changelog

All notable changes to **Boxlet** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

#### Serve read API, browser console, and loopback TCP transport (ADR-024)
- **`boxlet serve` read endpoints:** `GET /runs` (registry list), `GET /api/meta`, `GET /api/sessions[/:id]`, `GET /api/vm-snapshots[/stats]`, `GET /api/receipts[/:id]`, `GET /api/audit`, `GET /api/doctor` — all read-only, all backed by the real on-disk stores (`$BOXLET_HOME/sessions`, `$BOXLET_HOME/vm-snapshots`, `<state_root>/receipts`, `--audit-log`), never fabricated data.
- **Embedded browser console:** `GET /console` (and `/`) serves a single-file UI (`console/index.html` + `console/brand.css`, Paper brand tokens) with Overview, Executions, Sessions, Snapshots, Receipts, Audit, and Diagnostics views that fetch the live API — including run cancellation and receipt/audit inspection.
- **`boxlet serve --bind <addr>`:** opt-in loopback TCP listener alongside the Unix socket sharing one `ServeState`; non-loopback binds are rejected before spawn (the control API is unauthenticated by design). `--bind` conflicts with `--stdio`.
- **Audit wiring:** `--audit-log` now attaches a `JsonlAuditLogger` to the serve engine on Linux, so API-submitted runs record ledger events verifiable via `GET /api/audit`.

#### V11-M3 foundation — VM checkpoint store, fork GC, and Firecracker snapshot API (ADR-022)
- **`boxlet checkpoint` subcommand group:** `create`/`fork`/`restore` drive a running Firecracker VMM over its `--api-sock` via the new attach-only `FirecrackerApiClient` (`PUT /snapshot/create`, `PUT /snapshot/load`); `list`/`gc`/`stats` operate on the local store without KVM.
- **`src/vmsnap.rs` — `VmSnapshotStore`:** versioned `VmSnapshotManifest` pinning snapshot-format version, CPU template, kernel release, mem/vCPU, and tap/block/vsock plumbing; fork lineage (`parent_id`) with payload sharing (`payload_source`) until divergence; fail-closed `resolve_payload`.
- **Fork-safe retention GC:** `checkpoint gc` evicts by TTL (global + per-class `--class-ttl`), count, and byte caps while protecting payload owners still referenced by live forks; `checkpoint stats` reports store bytes and sharing topology.
- **Moat enforcement docs:** permanent moat policy in `AGENTS.md`/`CLAUDE.md`, `docs/MOAT.md`, `docs/strategy/moat_register.yaml` (7 moats, honest M0–M2 gates), research agenda, evaluation methodology, and defensibility roadmap.

#### V11-M3 — `boxlet replay` receipt re-execution and semantic diff
- **`boxlet replay <receipt.json>`:** re-executes a `boxlet-receipt/v1` run's pinned bundle under caller-supplied policy flags (same flag surface as `run`, including `--template`), recomputes every content binding (`image`/`input`/`policy`/`spec` digests), and emits a `boxlet-replay/v1` report.
- **Honest verdicts, never a false pass:** `byte_exact`, `semantic_match` (only with `--semantic` tolerances plus `--stdout-file`/`--stderr-file` original bytes), `inconclusive` (undecidable checks, e.g. output digest mismatch without original bytes, cross-backend replay, duration outside `--duration-tolerance-ms`), or `diverged`. Exit codes: 0 match, 1 diverged, 2 inconclusive.
- **`src/replay.rs`:** portable report builder + `normalize_stream` tolerance engine; 9 unit tests covering byte-exact, divergence, semantic match/mismatch, inconclusive, and schema rejection.
- **Dev-experience fix:** `.cargo/config.toml` raises `RUST_MIN_STACK` to 64 MiB — debug-build clap command-tree construction overflows the default 2 MiB test-thread stack.

#### V11-M3 — `boxlet snapshot-log` git-like snapshot history
- **`boxlet snapshot-log --dir <base>`:** lists every snapshot directory newest-first (directory mtime + id ordering, same as `snapshot-gc`) with manifest entry counts and per-snapshot `FsDiff` (`+added ~modified -deleted`) against the chronologically previous snapshot; `--json` emits the `SnapshotLogReport`. Per-directory read errors are reported inline rather than aborting the listing.

#### V11-M3 — `boxlet session` agent-session primitive (ADR-023)
- **`src/session.rs` — `boxlet-session/v1` store:** named, resumable run-chains as plain portable JSON at `$BOXLET_HOME/sessions/<id>.json`; each `SessionStep` records command argv, receipt id, fs/VM snapshot ids, status, and an honest `ResumeClass` (`vm_state_restore` / `fs_snapshot_restart` / `fresh_start`) — never claiming a stronger guarantee than the checkpoint provides.
- **CLI:** `session create|list|show|checkpoint` are fully portable; `session run` executes through the Linux engine, checkpoints the bundle rootfs into `<store>/snapshots/`, and appends a step with its receipt id; `session resume [--step N]` restores the recorded fs snapshot (reporting the applied `FsDiff`) and re-executes the recorded argv verbatim, then records the new step. `vm_state_restore` steps fail closed until the Firecracker path is KVM-validated.
- **Policy surface:** `session run|resume` take a focused flag subset plus `--policy <ExecutionPolicy.json>` fallback (same merge semantics as `run --template`).

#### V11-M3 — `boxlet demo` acceptance arc
- **`boxlet demo <bundle>`:** one-command cinematic arc over the namespace backend — snapshot the workspace → race candidate branches in isolation (`run_branches_with_promotion`) → per-candidate `FsDiff` → promote the first passing candidate → verify (marker present, content match, post-promote diff equals promoted diff). Emits a `boxlet-demo/v1` `DemoReport`; exit 0 only when every applicable check passes.
- **Built-in 3-candidate arc:** one clean winner (`alpha`), one failing candidate (`exit 1`), one alternate passer that must not win — proving first-passing promotion order. `--candidate <CMD>` (repeatable) and `--marker <PATH>` override for custom arcs; custom candidates record `marker_content_matches: null` (unverifiable, not a failure).
- **CI gate:** `scripts/demo-v1.sh` gains Check 29 (`boxlet demo --json`), Check 30 (`boxlet session` create → run → resume round-trip asserting `fs_snapshot_restart` resume class), and Check 31 (`boxlet run` receipt → `boxlet replay` re-execution asserting a `byte_exact`/`semantic_match` verdict on the namespace backend) on the privileged Linux suite (now 31 checks).
- **Orphan-payload sweeper:** `checkpoint gc` now collects manifest-less payload directories left by crashed `checkpoint create` runs (payload written, manifest never registered). Orphans bypass TTL/count/byte caps but honor `--keep`, `--dry-run`, and a grace window (`--orphan-grace-secs`, default 3600s) measured from last filesystem activity to protect in-flight creates. Directories with unreadable/corrupt `manifest.json` are reported as `suspect` — never auto-deleted.
- **CPU-template enforcement at restore:** `checkpoint fork`/`restore` now read the target VMM's `cpu_template` via `GET /machine-config` and fail closed when it differs from the snapshot manifest's pin — cross-template restores are rejected before `load_snapshot` touches the VMM.

### Fixed

- `cargo audit`: bumped `serde_json` to 1.0.157 for RUSTSEC-2026-0649/0650/0659 and yanked `serde` 1.0.229 → 1.0.230.

## [0.1.0] - 2026-11-26

### Added

#### V1 — OCI Runtime & Programmable Policy Engine (Milestones 0–3)
- **OCI v1.0.2 State Machine (`src/oci.rs`, `src/engine.rs`):** File-locked (`flock`) atomic `state.json` persistence supporting `create`, `start`, `state`, `kill`, and `delete` ([ADR-001](docs/adr/001-v1-architecture-and-seams.md)).
- **Programmable Execution Policy (`src/policy.rs`):** `ExecutionPolicy`, `NetworkMode`, `ExecutionResult`, `ResourceUsage`, `PolicyViolations`, `CleanupReport`, and bounded stdout/stderr ring/head capture (`BoundedBuffer`).
- **Linux 5.15+ Isolation Backend (`src/linux/`):** Self-re-exec container init (`boxlet __init`), `CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET` namespaces, `pivot_root`, `/proc` & `/dev` provisioning, capability dropping via `caps`, `PR_SET_NO_NEW_PRIVS`, pure-Rust `seccompiler` cBPF syscall filtering, and unified cgroup v2 (`memory.max`, `cpu.max`, `pids.max`, `cgroup.kill`) with 7-step deterministic teardown.

#### V2 — Deterministic Snapshots, Diffs, Parallel Branching & Rollback (Milestones 4–5)
- **Workspace Snapshots & Diffs (`src/snapshot.rs`):** 64-bit FNV-1a content & symlink digests (`TreeManifest`), `WorkspaceSnapshot`, single-pass `O(N)` `FsDiff` (`added`, `modified`, `deleted`), and `OverlayRootfsProvider` ([ADR-002](docs/adr/002-filesystem-snapshots-and-diffing.md)).
- **Parallel Multi-Agent Branch Execution (`boxlet branch-run`):** Concurrent isolated candidate branch evaluation via `Engine::run_branches` ([ADR-003](docs/adr/003-parallel-branch-execution.md)).
- **Candidate Winner Promotion & Rollback (`--promote-winner`, `boxlet restore`):** Automatic first-clean-winner promotion (`Engine::run_branches_with_promotion`, `BranchBatchReport`) and 4-stage deterministic workspace rollback (`WorkspaceSnapshot::restore`) ([ADR-004](docs/adr/004-branch-promotion-and-rollback.md)).

#### V3 — Structured Audit Trail, Bundle Scaffolding & Container Inventory (Milestones 6–7)
- **Append-Only JSONL Audit Trail (`src/audit.rs`, `--audit-log`):** `flock`-synchronized `0600` JSONL audit logger (`JsonlAuditLogger`, `AuditEvent`) and chronological telemetry aggregation (`boxlet audit --file`, `AuditSummary`) ([ADR-005](docs/adr/005-audit-trail-and-bundle-scaffolding.md), [ADR-006](docs/adr/006-container-inventory-prune-and-audit-analytics.md)).
- **Zero-Config OCI Bundle Scaffolding (`boxlet init-bundle`, `BundleBuilder`):** BusyBox rootfs & `config.json` generator with automatic applet symlink provisioning.
- **Container Inventory & Garbage Collection (`boxlet list`, `boxlet prune`):** Live PID-refreshed container inventory (`Engine::list`) and stopped/active container garbage collection (`Engine::prune`, `PruneReport`).

#### V4 — Host Readiness Diagnostics & Declarative Evaluation Rubrics (Milestone 8)
- **Host Readiness Diagnostics (`src/doctor.rs`, `boxlet doctor`):** Structured kernel version, root privilege, unified cgroup v2 controller (`memory`, `cpu`, `pids`), seccomp architecture, and state directory readiness checks (`DoctorReport`) ([ADR-007](docs/adr/007-doctor-diagnostics-and-declarative-eval-rubrics.md)).
- **Declarative Multi-Agent Evaluation Rubrics (`src/eval.rs`, `boxlet eval --spec`):** `EvalSpec` and `EvalRubric` guardrails (`require_exit_zero`, `required_stdout_contains`, `forbidden_stderr_contains`, `required_added_paths`, `forbidden_modified_paths`, `max_changed_files`) with deterministic candidate scoring and winner promotion (`EvalReport`).

#### V5 — MicroVM Hardware-Virtualization Backend & Portable OCI Rootfs Tar Archives (Milestones 9–10)
- **Portable OCI Rootfs Tar Importer/Exporter (`src/image.rs`, `boxlet image-export`, `boxlet image-import`):** Deterministic USTAR tar archive export (`export_rootfs_tar`, sorted paths, `mtime=0`, `uid=0`, `gid=0`, 64-bit FNV-1a digest) and fail-closed tar extraction (`import_rootfs_tar`, `RootfsArchiveReport`) rejecting path traversal and device special files ([ADR-008](docs/adr/008-microvm-backend-and-oci-image-archives.md)).
- **MicroVM Hardware-Virtualization Backend (`src/microvm.rs`, `boxlet microvm-config`):** `VmmDriver` (`Firecracker`, `Libkrun`), `MicroVmConfig`, `FirecrackerVmSpec`, `LibkrunVmSpec`, and `MicroVmBackend` implementing `RuntimeBackend` for hardware-isolated multi-tenant execution.

#### V6 — Enterprise Hardening, Tamper-Evident Audit Ledger, Prometheus Metrics, Bounded Concurrency & Rootless Support (Milestones 11–12)
- **Tamper-Evident Hash-Chained Audit Ledger (`src/audit.rs`, `boxlet audit --file`):** Lock-serialized (`File::lock()`) monotonic sequence numbers (`seq`), 64-bit FNV-1a cryptographic hash chaining (`prev_hash_fnv1a64`, `record_hash_fnv1a64`), and `hash_chain_valid` verification in `AuditSummary` ([ADR-009](docs/adr/009-enterprise-audit-hash-chaining-worker-pool-and-rootless.md)).
- **Prometheus / OpenMetrics Telemetry Export (`boxlet audit --file ... --prometheus`, `AuditSummary::to_prometheus_text`):** Zero-dependency Prometheus text-exposition format metric exporter (`boxlet_audit_records_total`, `boxlet_runs_completed_total`, `boxlet_audit_hash_chain_valid`, `boxlet_audit_chronological_valid`, etc.).
- **Bounded Worker-Pool Concurrency (`--max-concurrency <N>`, `ExecutionPolicy::max_concurrency`):** Configurable worker-pool throttling for parallel multi-agent branch fan-out in `boxlet branch-run` (`Engine::run_branches`) and `boxlet eval` (`EvalSpec`).
- **Rootless User Namespace Scaffolding & Mapping (`boxlet init-bundle --rootless`, `BundleBuilder::with_rootless`, `CLONE_NEWUSER`):** Unprivileged container support via `CLONE_NEWUSER`, `/proc/self/setgroups` `"deny"` enforcement, and host-to-container UID/GID mapping (`uid_map`, `gid_map`, `uidMappings`, `gidMappings`).

#### V7 — Cgroup v2 Block I/O Bandwidth/IOPS Throttling & Multi-Layer OCI Image Layout (Milestones 13–14)
- **Cgroup v2 Block I/O Bandwidth & IOPS Throttling (`--io-max`, `IoMaxRule`, `ExecutionPolicy::io_max`):** Fail-closed parsing, validation, and unified cgroup v2 `io.max` rule formatting (`<MAJ>:<MIN> rbps=... wbps=... riops=... wiops=...`) across `ExecutionPolicy`, `LinuxResources::block_io_max`, `CgroupV2::apply_limits`, and `boxlet doctor` (`+io` controller readiness) ([ADR-010](docs/adr/010-cgroup-io-max-and-oci-image-layout.md)).
- **Multi-Layer OCI Image Layout v1.0 Packing & Unpacking with Whiteouts (`src/image.rs`, `boxlet image-pack`, `boxlet image-unpack`):** Deterministic content-addressable OCI Image Layout v1.0 generator (`oci-layout`, `index.json`, `blobs/fnv1a64/<digest>`, `OciImageLayoutReport`, `OciLayerDescriptor`) and multi-layer unpacker supporting `.wh.<name>` explicit whiteouts and `.wh..wh..opq` opaque directory markers with fail-closed path-traversal protection.

#### V8 — Cgroup v2 PSI Telemetry, POSIX `setrlimit(2)` Resource Enforcement & Deterministic Benchmark Suite (Milestones 15–16)
- **Cgroup v2 Pressure Stall Information (`*.pressure` PSI) Telemetry (`PsiMetrics`, `ResourceUsage::psi`, `boxlet audit --prometheus`):** Harvests `cpu.pressure`, `memory.pressure`, and `io.pressure` (`some` / `full` `total=` stall microseconds) into `PsiMetrics` prior to cgroup teardown and exports `boxlet_psi_*_microseconds_total` counters in `AuditSummary::to_prometheus_text` ([ADR-011](docs/adr/011-psi-telemetry-rlimits-and-benchmark-suite.md)).
- **POSIX `setrlimit(2)` Resource Enforcement (`--nofile <N>`, `ExecutionPolicy::nofile_limit`, `PosixRlimit`):** Enforces `RLIMIT_CORE = 0` unconditionally before `execve` to prevent sensitive workload memory core-dump leaks and applies configurable `RLIMIT_NOFILE` open file-descriptor caps (`--nofile <N>` / `process.rlimits`) with fail-closed validation (`nofile == 0` rejected).
- **Deterministic Latency & Throughput Benchmark Suite (`src/bench.rs`, `boxlet bench`, `Engine::run_benchmark`):** Built-in benchmark harness (`BenchmarkConfig`, `BenchmarkReport`, `LatencySummary`) measuring `sandbox_run`, `workspace_snapshot_diff`, and `parallel_branch_batch` latency percentiles (`min_us`, `p50_us`, `p95_us`, `p99_us`, `max_us`, `mean_us`) and throughput (`runs_per_sec`, `branches_per_sec`) with JSON (`--json`) and Markdown table (`--markdown`) reports.

#### V9 — Declarative Host Bind Mounts & Seccomp Profile Management (Milestones 17–18)
- **Declarative Host Bind Mounts (`--mount <SRC>:<DST>[:ro|rw]`, `BindMountSpec`, `ExecutionPolicy::bind_mounts`, `OciMount`):** Fail-closed parsing, path-traversal and reserved-destination (`/`, `/proc`, `/sys`, `/dev`) rejection, read-only default (`ro`), and in-namespace recursive bind-mount provisioning prior to `pivot_root` with `MS_BIND | MS_REC` followed by `MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NODEV` (plus `MS_RDONLY` when read-only) ([ADR-012](docs/adr/012-bind-mounts-and-seccomp-profile-management.md)).
- **Seccomp Profile Export & Custom Profile Enforcement (`boxlet seccomp-export`, `--seccomp-profile <PATH>`, `build_default_seccomp_profile`, `load_seccomp_profile`):** Cross-platform OCI `LinuxSeccomp` baseline profile generator (`build_default_seccomp_profile`, `boxlet seccomp-export [--out <PATH>]`) and fail-closed custom seccomp JSON profile loader (`load_seccomp_profile`, `ExecutionPolicy::seccomp_profile_path`) integrated with `boxlet run` and `boxlet branch-run`.

#### V10 — Ephemeral Size-Bounded `tmpfs` Scratch Mounts & Per-Run Process Overrides (Milestones 19–20)
- **Ephemeral Size-Bounded `tmpfs` Scratch Mounts (`--tmpfs <DST>[:size=<BYTES>,mode=<OCTAL>,noexec|exec]`, `TmpfsMountSpec`, `ExecutionPolicy::tmpfs_mounts`):** Fail-closed parsing, reserved-destination and path-traversal rejection, default `size=64m,mode=1777,noexec`, and in-namespace `tmpfs` mount provisioning prior to `pivot_root` with `MS_NOSUID | MS_NODEV` (plus `MS_NOEXEC` when `noexec=true`) enabling safe in-memory scratch directories inside read-only rootfs bundles ([ADR-013](docs/adr/013-ephemeral-tmpfs-mounts-and-process-overrides.md)).
- **Per-Run Process Overrides (`--cmd <SHELL_CMD>`, `-e` / `--env <KEY=VALUE>`, `--cwd <DIR>`, `ExecutionPolicy::args_override`, `env_overrides`, `cwd_override`):** Per-invocation entrypoint command, key-deduplicated environment variable, and working directory overrides across `boxlet run` and `boxlet branch-run`, allowing immutable base bundles to be reused without mutating `config.json`.
