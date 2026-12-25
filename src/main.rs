//! Thin `clap` CLI driving the shared `boxlet::Engine` and workspace snapshot/diff tools.

#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(unix)]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(target_os = "linux")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};

#[cfg(target_os = "linux")]
use boxlet::engine::BranchSpec;
use boxlet::error::{BoxletError, Result};
use boxlet::oci::state::DEFAULT_STATE_ROOT;
#[cfg(target_os = "linux")]
use boxlet::policy::{merge_policies, ExecutionPolicy, IoMaxRule, NetworkMode};
#[cfg(target_os = "linux")]
use boxlet::session::ResumeReport;
use boxlet::session::{ResumeClass, SessionStore, StepStatus};
use boxlet::snapshot::{gc_snapshots, snapshot_log, GcOptions, TreeManifest, WorkspaceSnapshot};
use boxlet::vmsnap::{VmGcOptions, VmSnapshotManifest, VmSnapshotStore};
#[cfg(unix)]
use boxlet::{boxlet_home, FirecrackerApiClient, SnapshotType};
use boxlet::{run_doctor, BundleBuilder, DoctorStatus, JsonlAuditLogger};

const DEFAULT_CGROUP_PARENT: &str = "/sys/fs/cgroup/boxlet.slice";

#[derive(Debug, Parser)]
#[command(
    name = "boxlet",
    version,
    about = "Minimal Linux OCI-compatible container runtime and programmable execution sandbox"
)]
struct Cli {
    /// Root directory for container state persistence.
    #[arg(long, global = true, default_value = DEFAULT_STATE_ROOT)]
    root: PathBuf,

    /// Dedicated cgroup v2 parent slice for container leaf cgroups.
    #[arg(long, global = true, default_value = DEFAULT_CGROUP_PARENT)]
    cgroup_parent: PathBuf,

    /// Optional path to an append-only JSON Lines (`.jsonl`) audit log file.
    #[arg(long, global = true)]
    audit_log: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

/// Subcommands of `boxlet attest`.
#[derive(Debug, Subcommand)]
enum AttestCommand {
    /// Generate the local ed25519 signing keypair under `$BOXLET_HOME/keys/`.
    Keygen {
        /// Rotate the key even if one already exists.
        #[arg(long)]
        force: bool,
    },
    /// Sign an unsigned receipt file into a `boxlet-receipt/v1` artifact.
    Sign {
        /// Path to the unsigned receipt JSON (as emitted under `<root>/receipts/`).
        receipt: PathBuf,
        /// Output path (default: `<receipt>.signed.json`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Export a signed `boxlet-checkpoint/v1` for an audit ledger (anti-rollback).
    Checkpoint {
        /// Path to the `.jsonl` audit log file.
        #[arg(long)]
        file: PathBuf,
        /// Output path (default: `<ledger>.checkpoint.json`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Subcommands of `boxlet checkpoint` — Firecracker VM-state snapshots
/// (V11-M3, ADR-022). `create`/`fork`/`restore` drive a running VMM over its
/// `--api-sock`; `list`/`gc`/`stats` operate on the local snapshot store and
/// work without KVM.
#[cfg(unix)]
#[derive(Debug, Subcommand)]
enum CheckpointCommand {
    /// Create a VM snapshot on a running Firecracker VMM and register it.
    Create {
        /// Firecracker `--api-sock` of the running VMM.
        #[arg(long)]
        api_sock: PathBuf,
        /// Snapshot id to register (directory name under the store).
        id: String,
        /// Snapshot payload type (`full` or `diff`; diff requires a VM that
        /// was itself restored from a snapshot).
        #[arg(long, value_parser = ["full", "diff"], default_value = "full")]
        snapshot_type: String,
        /// VM snapshot store base dir (default: `$BOXLET_HOME/vm-snapshots`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// Session label for per-session retention.
        #[arg(long)]
        session: Option<String>,
        /// Workload class label for per-class retention overrides.
        #[arg(long)]
        class: Option<String>,
        /// Guest memory pin in MiB (default: read from the VMM machine-config).
        #[arg(long)]
        mem_mib: Option<u64>,
        /// Guest vCPU pin (default: read from the VMM machine-config).
        #[arg(long)]
        vcpu_count: Option<u8>,
        /// CPU template compatibility pin.
        #[arg(long, default_value = "host")]
        cpu_template: String,
        /// Guest kernel release compatibility pin.
        #[arg(long)]
        kernel_release: Option<String>,
        /// Firecracker snapshot-format version pin.
        #[arg(long, default_value = "1")]
        snapshot_format: u32,
        /// Emit the registered `VmSnapshotManifest` as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Load a registered snapshot into a running VMM and register the result
    /// as a fork sharing the parent's payload until it diverges.
    Fork {
        /// Firecracker `--api-sock` of the target VMM.
        #[arg(long)]
        api_sock: PathBuf,
        /// Registered snapshot id to load.
        from: String,
        /// New fork id to register.
        new_id: String,
        /// Do not resume the VM after loading (default: resume).
        #[arg(long)]
        no_resume: bool,
        /// VM snapshot store base dir (default: `$BOXLET_HOME/vm-snapshots`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// Emit the child `VmSnapshotManifest` as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Load a registered snapshot into a running VMM without registering a
    /// new manifest; optionally record the restored VM as a fork via `--as`.
    Restore {
        /// Firecracker `--api-sock` of the target VMM.
        #[arg(long)]
        api_sock: PathBuf,
        /// Registered snapshot id to load.
        id: String,
        /// Register the restored VM as a new fork of `id` under this id.
        #[arg(long = "as", value_name = "NEW_ID")]
        as_new: Option<String>,
        /// Do not resume the VM after loading (default: resume).
        #[arg(long)]
        no_resume: bool,
        /// VM snapshot store base dir (default: `$BOXLET_HOME/vm-snapshots`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// Emit the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List registered VM snapshots with payload sharing and sizes.
    List {
        /// VM snapshot store base dir (default: `$BOXLET_HOME/vm-snapshots`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// Emit the entries as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Garbage-collect VM snapshots (retention, per-class TTL, fork-safe).
    Gc {
        /// VM snapshot store base dir (default: `$BOXLET_HOME/vm-snapshots`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// Remove snapshots older than this many seconds.
        #[arg(long)]
        older_than: Option<u64>,
        /// Maximum number of snapshot manifests to retain.
        #[arg(long)]
        max_count: Option<usize>,
        /// Maximum total payload bytes across retained snapshots.
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Snapshot id exempt from collection (repeatable).
        #[arg(long = "keep")]
        keep: Vec<String>,
        /// Per-class TTL override (`class=seconds`, repeatable; overrides
        /// `--older-than` for matching manifests).
        #[arg(long = "class-ttl", value_name = "CLASS=SECS")]
        class_ttl: Vec<String>,
        /// Minimum age (seconds since last filesystem activity) before a
        /// manifest-less payload dir is swept as an orphan.
        #[arg(long)]
        orphan_grace_secs: Option<u64>,
        /// Report what would be removed without deleting.
        #[arg(long)]
        dry_run: bool,
        /// Emit the `VmGcReport` as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print VM snapshot store metrics (counts, bytes, sharing topology).
    Stats {
        /// VM snapshot store base dir (default: `$BOXLET_HOME/vm-snapshots`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,
        /// Emit the stats as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Policy override flags shared by `session run` and `session resume`.
#[derive(Debug, clap::Args)]
struct SessionPolicyArgs {
    /// Hard cgroup v2 memory limit (e.g. 128m, 1g, 65536).
    #[arg(long)]
    memory: Option<String>,
    /// CPU limit in cores (e.g. 0.5, 2.0).
    #[arg(long)]
    cpus: Option<f64>,
    /// Maximum number of processes/threads (`pids.max`).
    #[arg(long)]
    pids: Option<i64>,
    /// Network isolation mode (`none` or `host`).
    #[arg(long)]
    network: Option<String>,
    /// Set or override an environment variable (`KEY=VALUE`, repeatable).
    #[arg(short = 'e', long = "env")]
    envs: Vec<String>,
    /// Override the working directory inside the container (must start with `/`).
    #[arg(long)]
    cwd: Option<String>,
    /// Maximum execution timeout in seconds.
    #[arg(long)]
    timeout: Option<u64>,
    /// Maximum bytes captured per stream (`stdout` and `stderr`).
    #[arg(long)]
    max_output_bytes: Option<usize>,
    /// Full `ExecutionPolicy` JSON used as the base; explicit flags override it field-wise.
    #[arg(long)]
    policy: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum SessionCommand {
    /// Create a named agent session bound to an OCI bundle.
    Create {
        /// Session id (validated container-id-safe name).
        id: String,
        /// Human-facing session name (defaults to the id).
        #[arg(long)]
        name: Option<String>,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
        /// Backend label recorded on the session (e.g. `linux-cgroup-v2`,
        /// `firecracker-vm`); updated automatically on `session run`.
        #[arg(long, default_value = "unspecified")]
        backend: String,
        /// Session store directory (default: `$BOXLET_HOME/sessions`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Emit the `boxlet-session/v1` document as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List recorded agent sessions.
    List {
        /// Session store directory (default: `$BOXLET_HOME/sessions`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Emit the sessions as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show a session document including its ordered step chain.
    Show {
        /// Session id.
        id: String,
        /// Session store directory (default: `$BOXLET_HOME/sessions`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Emit the `boxlet-session/v1` document as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Execute `sh -c <CMD>` as the next step of a session (Linux backend),
    /// then checkpoint the bundle rootfs into a filesystem snapshot so the
    /// step records an honest `fs_snapshot_restart` resume class.
    Run {
        /// Session id.
        id: String,
        /// Step label recorded on the session chain.
        #[arg(long)]
        label: Option<String>,
        /// Shell command (`sh -c <CMD>`) executed inside the sandbox.
        #[arg(long)]
        cmd: String,
        #[command(flatten)]
        policy: SessionPolicyArgs,
        /// Session store directory (default: `$BOXLET_HOME/sessions`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Emit the run result and appended step as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Checkpoint the session bundle's rootfs into the session store and
    /// record a step. Portable: performs no sandbox execution.
    Checkpoint {
        /// Session id.
        id: String,
        /// Step label recorded on the session chain.
        #[arg(long)]
        label: Option<String>,
        /// Session store directory (default: `$BOXLET_HOME/sessions`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Emit the appended step as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Resume a session: restore the selected step's filesystem snapshot over
    /// the bundle rootfs and re-run its recorded command (Linux backend).
    /// Steps recorded as `vm_state_restore` or without a checkpoint resume
    /// with an honest weaker class.
    Resume {
        /// Session id.
        id: String,
        /// Step ordinal to resume from (default: latest step).
        #[arg(long)]
        step: Option<u64>,
        /// Step label for the resumed run.
        #[arg(long)]
        label: Option<String>,
        #[command(flatten)]
        policy: SessionPolicyArgs,
        /// Session store directory (default: `$BOXLET_HOME/sessions`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Emit the `boxlet-session-resume/v1` report as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a container from an OCI bundle (`config.json` honored verbatim).
    Create {
        /// Path to the OCI bundle directory containing `config.json`.
        #[arg(short = 'b', long, default_value = ".")]
        bundle: PathBuf,
        /// Unique container identifier.
        id: String,
    },
    /// Start a previously created container (`Created -> Running`).
    Start {
        /// Container identifier.
        id: String,
    },
    /// Print the OCI state JSON of a container.
    State {
        /// Container identifier.
        id: String,
    },
    /// Send a signal to a running container.
    Kill {
        /// Container identifier.
        id: String,
        /// Signal name or number (e.g. SIGTERM, SIGKILL, 9, 15).
        #[arg(default_value = "SIGTERM")]
        signal: String,
    },
    /// Delete a stopped container (or force-kill and remove it).
    Delete {
        /// Force-kill via cgroup.kill before removing state.
        #[arg(short = 'f', long)]
        force: bool,
        /// Container identifier.
        id: String,
    },
    /// List all tracked containers in the state root.
    List {
        /// Emit the container states as a JSON array to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Remove stopped containers (or force-remove all containers when `--force` is set).
    Prune {
        /// Force-kill and remove active (`Creating`, `Created`, `Running`) containers as well.
        #[arg(short = 'f', long)]
        force: bool,
        /// Emit the `PruneReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Inspect and summarize an append-only JSON Lines (`.jsonl`) audit log file.
    Audit {
        /// Path to the `.jsonl` audit log file to inspect.
        #[arg(long)]
        file: PathBuf,
        /// Emit the `AuditSummary` as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Emit the summary in Prometheus / OpenMetrics text exposition format.
        #[arg(long, conflicts_with = "json")]
        prometheus: bool,
    },
    /// Manage the local ed25519 signing key and attest execution receipts (ADR-017).
    Attest {
        #[command(subcommand)]
        command: AttestCommand,
    },
    /// Manage Firecracker VM-state checkpoints: create, fork, restore, list,
    /// gc, stats (V11-M3, ADR-022).
    #[cfg(unix)]
    Checkpoint {
        #[command(subcommand)]
        command: CheckpointCommand,
    },
    /// Manage named, resumable agent sessions: ordered run-chains with
    /// honest resume-class tracking (V11-M3).
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Verify a signed `boxlet-receipt/v1` offline against its embedded key,
    /// an optional pinned fingerprint, an audit ledger, and/or a chain checkpoint.
    Verify {
        /// Path to the receipt JSON file.
        receipt: PathBuf,
        /// Render the provenance chain and per-check results.
        #[arg(long)]
        explain: bool,
        /// Emit the verification report as JSON (`{receipt_id, valid, checks}`).
        #[arg(long, conflicts_with = "explain")]
        json: bool,
        /// Audit `.jsonl` ledger to check the embedded audit head against.
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// `boxlet-checkpoint/v1` file for anti-rollback comparison (use with `--ledger`).
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Pin the expected signer `ed25519:<fingerprint>`.
        #[arg(long)]
        key_fingerprint: Option<String>,
    },
    /// Emit per-run `boxlet-cost-event/v1` usage events from an audit ledger.
    Cost {
        /// Path to the `.jsonl` audit log file.
        #[arg(long)]
        file: PathBuf,
        /// Emit Prometheus / OpenMetrics text instead of JSONL events.
        #[arg(long, conflicts_with = "json")]
        prometheus: bool,
        /// Emit the `AuditSummary` as JSON (default: JSONL cost events).
        #[arg(long)]
        json: bool,
    },
    /// Run host preflight diagnostics for Linux namespaces, cgroup v2, and state directories.
    Doctor {
        /// Emit the `DoctorReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Evaluate parallel sandbox candidates against a declarative JSON rubric (`EvalSpec`).
    Eval {
        /// Path to the JSON `EvalSpec` file.
        #[arg(long)]
        spec: PathBuf,
        /// Override maximum number of candidate branches to execute concurrently.
        #[arg(long)]
        max_concurrency: Option<usize>,
        /// Override `promote_winner = true` to promote the winning candidate back to the bundle rootfs.
        #[arg(long)]
        promote_winner: bool,
        /// Emit the full `EvalReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Path to the base OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Run a container end-to-end with explicit policy limits and structured observability.
    Run {
        /// Optional container ID (auto-generated if omitted).
        #[arg(long)]
        id: Option<String>,
        /// Hard cgroup v2 memory limit (e.g. 128m, 1g, 65536).
        #[arg(long)]
        memory: Option<String>,
        /// CPU limit in cores (e.g. 0.5, 2.0).
        #[arg(long)]
        cpus: Option<f64>,
        /// Maximum number of processes/threads (`pids.max`).
        #[arg(long)]
        pids: Option<i64>,
        /// Per-device cgroup v2 io.max limit (e.g. "8:0 rbps=10485760 wbps=5242880", repeatable).
        #[arg(long = "io-max")]
        io_max: Vec<String>,
        /// Maximum open file descriptors (`RLIMIT_NOFILE`) inside the container.
        #[arg(long)]
        nofile: Option<u64>,
        /// Bind-mount a host path into the container (`<src>:<dst>[:ro|rw]`, repeatable; defaults to `:ro`).
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Mount an ephemeral size-bounded tmpfs inside the container (`<dst>[:size=64m,mode=1777,noexec|exec]`, repeatable).
        #[arg(long = "tmpfs")]
        tmpfs_mounts: Vec<String>,
        /// Override container entrypoint with `/bin/sh -c <CMD>`.
        #[arg(long)]
        cmd: Option<String>,
        /// Set or override an environment variable (`KEY=VALUE`, repeatable).
        #[arg(short = 'e', long = "env")]
        envs: Vec<String>,
        /// Override the working directory inside the container (must start with `/`).
        #[arg(long)]
        cwd: Option<String>,
        /// Path to a custom OCI LinuxSeccomp JSON profile file.
        #[arg(long)]
        seccomp_profile: Option<PathBuf>,
        /// Network isolation mode (`none`, `host`, or `mediated`).
        #[arg(long)]
        network: Option<String>,
        /// Allowed egress domain suffix (repeatable; requires `--network mediated`).
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,
        /// Allowed egress endpoint `IP:port[:tcp|udp|both]` (repeatable; requires `--network mediated`).
        #[arg(long = "allow-endpoint")]
        allow_endpoints: Vec<String>,
        /// Path to a full `EgressPolicy` JSON file (credentials, ingress; ADR-018).
        #[arg(long = "egress-policy")]
        egress_policy: Option<PathBuf>,
        /// Maximum execution timeout in seconds.
        #[arg(long)]
        timeout: Option<u64>,
        /// Maximum bytes captured per stream (`stdout` and `stderr`).
        #[arg(long)]
        max_output_bytes: Option<usize>,
        /// Emit the full structured `ExecutionResult` as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Verify-then-run a `boxlet-template/v1` file (ADR-020). The template's
        /// embedded policy is the base; explicit flags override it field-wise.
        #[arg(long)]
        template: Option<PathBuf>,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Re-execute a `boxlet-receipt/v1` run and diff the outcome against its
    /// pinned bindings, emitting a `boxlet-replay/v1` report (V11-M3).
    /// Pass the same policy flags used for the original run; supply
    /// `--stdout-file`/`--stderr-file` with the original captured streams to
    /// enable semantic (tolerance-based) output comparison.
    Replay {
        /// Path to the receipt JSON file.
        receipt: PathBuf,
        /// Optional container ID for the re-execution (auto-generated if omitted).
        #[arg(long)]
        id: Option<String>,
        /// Hard cgroup v2 memory limit (e.g. 128m, 1g, 65536).
        #[arg(long)]
        memory: Option<String>,
        /// CPU limit in cores (e.g. 0.5, 2.0).
        #[arg(long)]
        cpus: Option<f64>,
        /// Maximum number of processes/threads (`pids.max`).
        #[arg(long)]
        pids: Option<i64>,
        /// Per-device cgroup v2 io.max limit (e.g. "8:0 rbps=10485760 wbps=5242880", repeatable).
        #[arg(long = "io-max")]
        io_max: Vec<String>,
        /// Maximum open file descriptors (`RLIMIT_NOFILE`) inside the container.
        #[arg(long)]
        nofile: Option<u64>,
        /// Bind-mount a host path into the container (`<src>:<dst>[:ro|rw]`, repeatable; defaults to `:ro`).
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Mount an ephemeral size-bounded tmpfs inside the container (`<dst>[:size=64m,mode=1777,noexec|exec]`, repeatable).
        #[arg(long = "tmpfs")]
        tmpfs_mounts: Vec<String>,
        /// Override container entrypoint with `/bin/sh -c <CMD>`.
        #[arg(long)]
        cmd: Option<String>,
        /// Set or override an environment variable (`KEY=VALUE`, repeatable).
        #[arg(short = 'e', long = "env")]
        envs: Vec<String>,
        /// Override the working directory inside the container (must start with `/`).
        #[arg(long)]
        cwd: Option<String>,
        /// Path to a custom OCI LinuxSeccomp JSON profile file.
        #[arg(long)]
        seccomp_profile: Option<PathBuf>,
        /// Network isolation mode (`none`, `host`, or `mediated`).
        #[arg(long)]
        network: Option<String>,
        /// Allowed egress domain suffix (repeatable; requires `--network mediated`).
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,
        /// Allowed egress endpoint `IP:port[:tcp|udp|both]` (repeatable; requires `--network mediated`).
        #[arg(long = "allow-endpoint")]
        allow_endpoints: Vec<String>,
        /// Path to a full `EgressPolicy` JSON file (credentials, ingress; ADR-018).
        #[arg(long = "egress-policy")]
        egress_policy: Option<PathBuf>,
        /// Maximum execution timeout in seconds.
        #[arg(long)]
        timeout: Option<u64>,
        /// Maximum bytes captured per stream (`stdout` and `stderr`).
        #[arg(long)]
        max_output_bytes: Option<usize>,
        /// Verify-then-run a `boxlet-template/v1` file (ADR-020); same semantics as `run --template`.
        #[arg(long)]
        template: Option<PathBuf>,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
        /// Original captured stdout bytes from the receipted run (enables semantic diff).
        #[arg(long)]
        stdout_file: Option<PathBuf>,
        /// Original captured stderr bytes from the receipted run (enables semantic diff).
        #[arg(long)]
        stderr_file: Option<PathBuf>,
        /// Enable stream tolerances: normalize line endings and trim trailing whitespace.
        #[arg(long)]
        semantic: bool,
        /// Allowed absolute difference in `duration_ms` between receipt and rerun.
        #[arg(long)]
        duration_tolerance_ms: Option<u64>,
        /// Emit the full `boxlet-replay/v1` report as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Create an immutable workspace snapshot and capture its deterministic `TreeManifest`.
    Snapshot {
        /// Path to the source rootfs directory to checkpoint.
        #[arg(long)]
        rootfs: PathBuf,
        /// Base output directory where `<out>/<id>` will be created.
        #[arg(long)]
        out: PathBuf,
        /// Emit the full `WorkspaceSnapshot` metadata and manifest as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Unique snapshot identifier (or `create` followed by `<ID>`).
        id: String,
        /// Optional snapshot identifier when invoked as `boxlet snapshot create ... <ID>`.
        #[arg(hide = true)]
        trailing_id: Option<String>,
    },
    /// Compute the deterministic filesystem diff (`added`, `modified`, `deleted`) between two directories.
    Diff {
        /// Emit the structured `FsDiff` as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Base ("before") rootfs directory (flag form of `<BEFORE>`).
        #[arg(long = "before", value_name = "DIR", conflicts_with = "before")]
        before_flag: Option<PathBuf>,
        /// Target ("after") rootfs directory (flag form of `<AFTER>`).
        #[arg(long = "after", value_name = "DIR", conflicts_with = "after")]
        after_flag: Option<PathBuf>,
        /// Base ("before") rootfs directory.
        #[arg(value_name = "BEFORE", required_unless_present = "before_flag")]
        before: Option<PathBuf>,
        /// Target ("after") rootfs directory.
        #[arg(value_name = "AFTER", required_unless_present = "after_flag")]
        after: Option<PathBuf>,
    },
    /// Restore a target rootfs directory to match a previously captured snapshot directory.
    Restore {
        /// Path to the snapshot directory (`<out>/<id>`).
        #[arg(long)]
        snapshot: PathBuf,
        /// Path to the target rootfs directory to restore.
        #[arg(long)]
        target: PathBuf,
        /// Emit the applied `FsDiff` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Garbage-collect snapshot directories under a base directory.
    ///
    /// Removes snapshots older than `--older-than` seconds, and evicts the
    /// oldest snapshots until `--max-count`/`--max-bytes` limits hold.
    /// `--keep <ID>` pins snapshots from collection. `--dry-run` reports
    /// without deleting.
    SnapshotGc {
        /// Base directory containing `<id>` snapshot directories.
        #[arg(long)]
        dir: PathBuf,
        /// Remove snapshots whose directory mtime is older than this many seconds.
        #[arg(long)]
        older_than: Option<u64>,
        /// Maximum number of snapshot directories to retain.
        #[arg(long)]
        max_count: Option<usize>,
        /// Maximum total bytes across retained snapshot directories.
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Snapshot id exempt from collection (repeatable).
        #[arg(long = "keep")]
        keep: Vec<String>,
        /// Report what would be removed without deleting.
        #[arg(long)]
        dry_run: bool,
        /// Emit the `GcReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// List snapshots under a base directory as a git-like log, newest-first,
    /// with per-snapshot diffs against the chronologically previous snapshot.
    SnapshotLog {
        /// Base directory containing `<id>` snapshot directories.
        #[arg(long)]
        dir: PathBuf,
        /// Emit the `SnapshotLogReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Fan out N isolated sandbox branches in parallel from a base OCI bundle and collect diffs.
    BranchRun {
        /// Shell command (`sh -c <CMD>`) to execute in each parallel branch (repeatable).
        #[arg(long = "cmd", required = true)]
        cmds: Vec<String>,
        /// Hard cgroup v2 memory limit per branch (e.g. 128m, 1g, 65536).
        #[arg(long)]
        memory: Option<String>,
        /// CPU limit in cores per branch (e.g. 0.5, 2.0).
        #[arg(long)]
        cpus: Option<f64>,
        /// Maximum number of processes/threads (`pids.max`) per branch.
        #[arg(long)]
        pids: Option<i64>,
        /// Per-device cgroup v2 io.max limit (e.g. "8:0 rbps=10485760 wbps=5242880", repeatable).
        #[arg(long = "io-max")]
        io_max: Vec<String>,
        /// Maximum open file descriptors (`RLIMIT_NOFILE`) inside the container.
        #[arg(long)]
        nofile: Option<u64>,
        /// Bind-mount a host path into the container (`<src>:<dst>[:ro|rw]`, repeatable; defaults to `:ro`).
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Mount an ephemeral size-bounded tmpfs inside each branch container (`<dst>[:size=64m,mode=1777,noexec|exec]`, repeatable).
        #[arg(long = "tmpfs")]
        tmpfs_mounts: Vec<String>,
        /// Set or override an environment variable in each branch (`KEY=VALUE`, repeatable).
        #[arg(short = 'e', long = "env")]
        envs: Vec<String>,
        /// Override the working directory inside each branch container (must start with `/`).
        #[arg(long)]
        cwd: Option<String>,
        /// Path to a custom OCI LinuxSeccomp JSON profile file.
        #[arg(long)]
        seccomp_profile: Option<PathBuf>,
        /// Network isolation mode (`none` or `host`).
        #[arg(long)]
        network: Option<String>,
        /// Maximum execution timeout in seconds per branch.
        #[arg(long)]
        timeout: Option<u64>,
        /// Maximum bytes captured per stream (`stdout` and `stderr`) per branch.
        #[arg(long)]
        max_output_bytes: Option<usize>,
        /// Maximum number of branches to execute concurrently.
        #[arg(long)]
        max_concurrency: Option<usize>,
        /// Promote the first passing branch (`exit_code == 0`, no violations) back onto the bundle rootfs.
        #[arg(long)]
        promote_winner: bool,
        /// Emit the full `Vec<BranchExecutionResult>` (or `BranchBatchReport` with `--promote-winner`) as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Path to the base OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Run the V11-M3 demo arc: snapshot → race candidate branches → diff →
    /// promote winner → verify, emitting a `boxlet-demo/v1` report.
    Demo {
        /// Candidate shell commands (`sh -c <CMD>`) raced in isolated
        /// branches (repeatable; defaults to the built-in 3-candidate arc).
        #[arg(long = "candidate")]
        candidates: Vec<String>,
        /// Marker path inside the container rootfs candidates write to.
        #[arg(long, default_value = "/demo-result.txt")]
        marker: String,
        /// Hard cgroup v2 memory limit (e.g. 128m, 1g, 65536).
        #[arg(long)]
        memory: Option<String>,
        /// CPU limit in cores (e.g. 0.5, 2.0).
        #[arg(long)]
        cpus: Option<f64>,
        /// Maximum number of processes/threads (`pids.max`).
        #[arg(long)]
        pids: Option<i64>,
        /// Maximum execution timeout in seconds per candidate.
        #[arg(long)]
        timeout: Option<u64>,
        /// Maximum bytes captured per stream per candidate.
        #[arg(long)]
        max_output_bytes: Option<usize>,
        /// Maximum number of candidates executed concurrently.
        #[arg(long)]
        max_concurrency: Option<usize>,
        /// Emit the `boxlet-demo/v1` report as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Run deterministic cold-start, snapshot/diff, and parallel branch latency benchmarks.
    Bench {
        /// Number of measured benchmark iterations (`>= 1`).
        #[arg(long, default_value_t = 5)]
        iterations: usize,
        /// Number of unmeasured warmup iterations before timing begins.
        #[arg(long, default_value_t = 1)]
        warmup: usize,
        /// Number of concurrent branches per iteration in the parallel branch phase (`>= 1`).
        #[arg(long, default_value_t = 2)]
        branches: usize,
        /// Emit the benchmark report as a GitHub-Flavored Markdown table.
        #[arg(long, conflicts_with = "json")]
        markdown: bool,
        /// Emit the `BenchmarkReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Run the ADR-019 isolation probe battery and reproducibility checks.
    Security {
        /// Number of identical runs for the reproducibility check (`>= 1`).
        #[arg(long, default_value_t = 3)]
        repro: usize,
        /// Emit the `IsolationReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Emit the report as a GitHub-Flavored Markdown table.
        #[arg(long, conflicts_with = "json")]
        markdown: bool,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Pack an OCI bundle into an unsigned `boxlet-template/v1` descriptor (ADR-020).
    TemplatePack {
        /// Template name.
        #[arg(long)]
        name: String,
        /// Optional `ExecutionPolicy` JSON to embed in the template.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Output path (default: `<name>.boxlet-template.json` in cwd).
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Sign a template file in place with the local ed25519 key (ADR-020).
    TemplateSign {
        /// Path to the `boxlet-template/v1` JSON file.
        template: PathBuf,
    },
    /// Verify a template signature and (optionally) the live bundle binding.
    TemplateVerify {
        /// Path to the `boxlet-template/v1` JSON file.
        template: PathBuf,
        /// Recompute the bundle manifest against this directory.
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Pin verification to a specific `ed25519:<fingerprint>` key id.
        #[arg(long)]
        key_fingerprint: Option<String>,
        /// Emit the `TemplateVerifyReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Compose a delta template over a base template (ADR-020 base+delta).
    ///
    /// The delta supplies name/bundle binding; unset policy fields inherit
    /// from the base field-wise. Both inputs are signature-verified first —
    /// a tampered signed input aborts composition. The output is unsigned;
    /// run `boxlet template-sign` to attest it.
    TemplateCompose {
        /// Base template JSON (provides policy/annotation defaults).
        #[arg(long)]
        base: PathBuf,
        /// Delta template JSON (wins on name, bundle binding, set policy fields).
        #[arg(long)]
        delta: PathBuf,
        /// Output path for the composed (unsigned) template.
        #[arg(short = 'o', long)]
        out: PathBuf,
    },
    /// Build a `boxlet-template-index/v1` manifest over a directory of
    /// template JSON files (ADR-020 registry index).
    TemplateIndex {
        /// Directory containing `*.json` template files.
        dir: PathBuf,
        /// Write the index JSON to this path instead of stdout.
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        /// Emit the full `TemplateIndex` JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a minimal OCI bundle directory (`config.json` + `rootfs` hierarchy).
    InitBundle {
        /// Shell command (`sh -c <CMD>`) to configure as the container entrypoint.
        #[arg(long, default_value = "echo boxlet-ok")]
        cmd: String,
        /// Optional path to a static `busybox` binary to populate `/bin/busybox` and standard applets.
        #[arg(long)]
        busybox: Option<PathBuf>,
        /// Container UTS hostname.
        #[arg(long, default_value = "boxlet-sandbox")]
        hostname: String,
        /// Working directory inside the container rootfs.
        #[arg(long, default_value = "/")]
        cwd: String,
        /// Mark the root filesystem read-only in `config.json`.
        #[arg(long)]
        readonly: bool,
        /// Configure rootless user namespace (`CLONE_NEWUSER`) mapping container root (0:0) to the current host UID/GID.
        #[arg(long)]
        rootless: bool,
        /// Emit a JSON summary of the generated bundle to stdout.
        #[arg(long)]
        json: bool,
        /// Target directory where `<bundle>/config.json` and `<bundle>/rootfs` will be created.
        bundle: PathBuf,
    },
    /// Export a rootfs directory into a deterministic POSIX USTAR `.tar` archive.
    ImageExport {
        /// Source rootfs directory to archive.
        #[arg(long)]
        rootfs: PathBuf,
        /// Output `.tar` archive file path.
        #[arg(long)]
        out: PathBuf,
        /// Emit the `RootfsArchiveReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Import a POSIX USTAR `.tar` archive into a target rootfs directory with path-traversal protection.
    ImageImport {
        /// Input `.tar` archive file path.
        #[arg(long)]
        archive: PathBuf,
        /// Target rootfs directory to populate.
        #[arg(long)]
        out: PathBuf,
        /// Emit the `RootfsArchiveReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Pack one or more rootfs layer directories into an OCI Image Layout v1.1.0 directory.
    ImagePack {
        /// Base rootfs layer directory to pack.
        #[arg(long)]
        rootfs: PathBuf,
        /// Additional upper layer directories applied on top of `--rootfs` in order (repeatable).
        #[arg(long = "layer")]
        layers: Vec<PathBuf>,
        /// Output OCI Image Layout directory path.
        #[arg(long)]
        out: PathBuf,
        /// Image reference tag recorded in `index.json`.
        #[arg(long, default_value = "latest")]
        tag: String,
        /// Emit the `OciImageLayoutReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Unpack a multi-layer OCI Image Layout directory into a target rootfs with whiteout support.
    ImageUnpack {
        /// Input OCI Image Layout directory containing `oci-layout` and `index.json`.
        #[arg(long)]
        layout: PathBuf,
        /// Target rootfs directory to materialize.
        #[arg(long)]
        out: PathBuf,
        /// Emit the `OciImageLayoutReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Pull an OCI image from a registry into a local OCI Image Layout directory.
    #[cfg(feature = "pull")]
    Pull {
        /// Image reference: `[registry/][namespace/]repo[:tag|@sha256:digest]`.
        /// Docker Hub short names (e.g. `alpine`) are supported; default tag `latest`.
        image: String,
        /// Output OCI Image Layout directory (`oci-layout`, `index.json`, `blobs/sha256/`).
        #[arg(long)]
        out: PathBuf,
        /// Additionally unpack the pulled layers into this rootfs directory.
        #[arg(long)]
        unpack: Option<PathBuf>,
        /// Emit the `PullReport` as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Serve the boxlet control API (ADR-015): HTTP/1.1 over a Unix socket,
    /// or `--stdio` JSON-RPC parity mode. Accepts asynchronous sandbox runs.
    #[cfg(unix)]
    Serve {
        /// Unix socket path. Defaults to `$XDG_RUNTIME_DIR/boxlet/serve.sock`,
        /// falling back to `/tmp/boxlet-$UID/serve.sock`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Use JSON-RPC 2.0 over stdin/stdout instead of the socket listener.
        #[arg(long, conflicts_with = "socket")]
        stdio: bool,
        /// Container state root for the Linux backend.
        #[arg(long, default_value = "/run/boxlet")]
        root: PathBuf,
        /// cgroup v2 parent for the Linux backend.
        #[arg(long, default_value = "/sys/fs/cgroup/boxlet.slice")]
        cgroup_parent: PathBuf,
        /// Also listen for HTTP on a loopback TCP address (e.g. `127.0.0.1:8080`)
        /// so the browser console at `/console` and `/api/*` are reachable.
        #[arg(long, conflicts_with = "stdio")]
        bind: Option<SocketAddr>,
    },
    /// Generate a validated Firecracker or `libkrun` microVM configuration from an OCI bundle.
    MicrovmConfig {
        /// VMM driver target (`firecracker` or `libkrun`).
        #[arg(long, default_value = "firecracker")]
        driver: String,
        /// Sandbox identifier.
        #[arg(long, default_value = "microvm-1")]
        id: String,
        /// Guest kernel image path (`vmlinux`) for Firecracker.
        #[arg(long, default_value = "/var/lib/boxlet/vmlinux")]
        kernel: PathBuf,
        /// Optional guest initrd path.
        #[arg(long)]
        initrd: Option<PathBuf>,
        /// Guest memory size in MiB (or overridden via `--memory`).
        #[arg(long, default_value_t = 128)]
        mem_mib: u64,
        /// Guest vCPU count.
        #[arg(long, default_value_t = 1)]
        vcpus: u8,
        /// Optional output file path for the generated JSON config (prints to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Path to the OCI bundle directory containing `config.json`.
        bundle: PathBuf,
    },
    /// Export Boxlet's baseline default-deny OCI seccomp profile as JSON for auditing or customization.
    SeccompExport {
        /// Optional output file path for the JSON seccomp profile (prints to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Hidden internal self-re-exec container init stage.
    #[command(name = "__init", hide = true)]
    InternalInit {
        /// Path to the serialized `init.json` handshake config.
        config: PathBuf,
    },
    /// Hidden internal per-sandbox mediated-networking proxy (ADR-018).
    #[command(name = "__proxy", hide = true)]
    InternalProxy {
        /// Transparent-proxy TCP port (tproxy target).
        #[arg(long)]
        port: u16,
        /// Path to the per-sandbox `EgressPolicy` JSON.
        #[arg(long)]
        policy: PathBuf,
        /// Sandbox gateway IP inside the proxy netns.
        #[arg(long)]
        bind_ip: String,
        /// JSONL file receiving egress-denied observations.
        #[arg(long)]
        egress_log: PathBuf,
        /// JSONL file receiving ingress-accepted observations.
        #[arg(long)]
        ingress_log: PathBuf,
        /// Guest IPv4 address inside the sandbox netns.
        #[arg(long)]
        guest_ip: String,
        /// boxlet0-side address the host ingress forwarders connect to.
        #[arg(long)]
        ingress_bind: String,
        /// Named netns to enter.
        #[arg(long, default_value = "boxlet0")]
        netns: String,
        /// Container id for log context.
        #[arg(long)]
        container_id: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("boxlet error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Snapshot {
            rootfs,
            out,
            json,
            id,
            trailing_id,
        } => {
            let effective_id = match (id.as_str(), trailing_id) {
                ("create", Some(real_id)) => real_id,
                (_, None) => id,
                (other, Some(extra)) => {
                    return Err(BoxletError::InvalidPolicy {
                        reason: format!(
                            "unexpected extra argument '{extra}' for snapshot '{other}'"
                        ),
                    });
                }
            };
            let snapshot = WorkspaceSnapshot::create(&effective_id, &rootfs, &out)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snapshot)?);
            } else {
                println!(
                    "snapshot={} path={} entries={}",
                    snapshot.id,
                    snapshot.snapshot_dir.display(),
                    snapshot.manifest.entries.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            json,
            before_flag,
            after_flag,
            before,
            after,
        } => {
            let before_dir = before_flag
                .or(before)
                .ok_or_else(|| BoxletError::InvalidPolicy {
                    reason: "missing 'before' directory for diff".to_string(),
                })?;
            let after_dir = after_flag
                .or(after)
                .ok_or_else(|| BoxletError::InvalidPolicy {
                    reason: "missing 'after' directory for diff".to_string(),
                })?;
            let before_manifest = TreeManifest::capture(&before_dir)?;
            let after_manifest = TreeManifest::capture(&after_dir)?;
            let diff = before_manifest.diff(&after_manifest);
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                for path in &diff.added {
                    println!("+ {}", path.display());
                }
                for path in &diff.modified {
                    println!("~ {}", path.display());
                }
                for path in &diff.deleted {
                    println!("- {}", path.display());
                }
                if diff.is_empty() {
                    println!("(no filesystem changes)");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Restore {
            snapshot,
            target,
            json,
        } => {
            let diff = WorkspaceSnapshot::restore_from_dir(&snapshot, &target)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                println!(
                    "restored target={} changes={}",
                    target.display(),
                    diff.total_changes()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::SnapshotGc {
            dir,
            older_than,
            max_count,
            max_bytes,
            keep,
            dry_run,
            json,
        } => {
            let report = gc_snapshots(
                &dir,
                &GcOptions {
                    older_than_secs: older_than,
                    max_count,
                    max_bytes,
                    keep,
                    dry_run,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for id in &report.removed {
                    println!("- {id}");
                }
                println!(
                    "gc scanned={} removed={} freed_bytes={} dry_run={}",
                    report.scanned,
                    report.removed.len(),
                    report.freed_bytes,
                    report.dry_run
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::SnapshotLog { dir, json } => {
            let report = snapshot_log(&dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for snap in &report.snapshots {
                    let diff = snap.diff_from_previous.as_ref();
                    let changes = diff
                        .map(|d| {
                            format!(
                                "+{} ~{} -{}",
                                d.added.len(),
                                d.modified.len(),
                                d.deleted.len()
                            )
                        })
                        .unwrap_or_else(|| "(root)".to_string());
                    let err = snap
                        .error
                        .as_ref()
                        .map(|e| format!(" error={e}"))
                        .unwrap_or_default();
                    println!(
                        "{} entries={} mtime_ms={} {}{}",
                        snap.id, snap.entries, snap.modified_ms, changes, err
                    );
                }
                if report.snapshots.is_empty() {
                    println!("(no snapshots under {})", dir.display());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::InitBundle {
            cmd,
            busybox,
            hostname,
            cwd,
            readonly,
            rootless,
            json,
            bundle,
        } => {
            let mut builder = BundleBuilder::new()
                .with_shell_command(cmd)
                .with_hostname(hostname)
                .with_cwd(cwd)
                .with_readonly_rootfs(readonly)
                .with_rootless(rootless);
            if let Some(bb) = busybox {
                builder = builder.with_busybox(bb);
            }
            let spec = builder.build(&bundle)?;
            if json {
                let summary = serde_json::json!({
                    "bundle": bundle,
                    "config": bundle.join("config.json"),
                    "rootfs": bundle.join("rootfs"),
                    "oci_version": spec.version(),
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "initialized bundle={} config={} rootfs={}",
                    bundle.display(),
                    bundle.join("config.json").display(),
                    bundle.join("rootfs").display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Audit {
            file,
            json,
            prometheus,
        } => {
            let summary = JsonlAuditLogger::new(&file).summarize()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else if prometheus {
                println!("{}", summary.to_prometheus_metrics());
            } else {
                println!(
                    "records={} runs={} batches={} chronological_valid={} hash_chain_valid={}",
                    summary.total_records,
                    summary.runs_completed,
                    summary.branch_batches_completed,
                    summary.chronological_valid,
                    summary.hash_chain_valid
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Attest { command } => dispatch_attest(command),
        Commands::Verify {
            receipt,
            explain,
            json,
            ledger,
            checkpoint,
            key_fingerprint,
        } => dispatch_verify(receipt, explain, json, ledger, checkpoint, key_fingerprint),
        Commands::Cost {
            file,
            prometheus,
            json,
        } => {
            let logger = JsonlAuditLogger::new(&file);
            if prometheus {
                let summary = logger.summarize()?;
                println!("{}", summary.to_prometheus_metrics());
            } else if json {
                let summary = logger.summarize()?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                let records = logger.read_all()?;
                print!("{}", boxlet::cost_events_jsonl(&records)?);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor { json } => {
            let report = run_doctor(&cli.root, &cli.cgroup_parent);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for check in &report.checks {
                    let status_label = match check.status {
                        DoctorStatus::Pass => "pass",
                        DoctorStatus::Warn => "warn",
                        DoctorStatus::Fail => "fail",
                    };
                    println!("[{status_label}] {}: {}", check.name, check.detail);
                }
            }
            if report.overall_ready {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::ImageExport { rootfs, out, json } => {
            let report = boxlet::export_rootfs_tar(&rootfs, &out)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "exported rootfs={} archive={} entries={} bytes={} fnv1a64={:#018x}",
                    report.rootfs_path.display(),
                    report.archive_path.display(),
                    report.entry_count,
                    report.total_file_bytes,
                    report.archive_fnv1a64
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::ImageImport { archive, out, json } => {
            let report = boxlet::import_rootfs_tar(&archive, &out)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "imported archive={} rootfs={} entries={} bytes={} fnv1a64={:#018x}",
                    report.archive_path.display(),
                    report.rootfs_path.display(),
                    report.entry_count,
                    report.total_file_bytes,
                    report.archive_fnv1a64
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::ImagePack {
            rootfs,
            layers,
            out,
            tag,
            json,
        } => {
            let mut all_layers = Vec::with_capacity(1 + layers.len());
            all_layers.push(rootfs);
            all_layers.extend(layers);
            let report = boxlet::pack_oci_image_layout(&all_layers, &out, &tag)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "packed layout={} tag={} layers={} bytes={} index_digest={}",
                    report.layout_dir.display(),
                    report.tag,
                    report.layer_count,
                    report.total_bytes,
                    report.index_digest
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::ImageUnpack { layout, out, json } => {
            let report = boxlet::unpack_oci_image_layout(&layout, &out)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "unpacked layout={} rootfs={} tag={} layers={} bytes={} index_digest={}",
                    report.layout_dir.display(),
                    out.display(),
                    report.tag,
                    report.layer_count,
                    report.total_bytes,
                    report.index_digest
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::TemplatePack {
            name,
            policy,
            out,
            bundle,
        } => {
            let policy = match policy {
                Some(path) => {
                    let text =
                        std::fs::read_to_string(&path).map_err(|e| BoxletError::InvalidPolicy {
                            reason: format!("cannot read policy '{}': {e}", path.display()),
                        })?;
                    let p: boxlet::policy::ExecutionPolicy =
                        serde_json::from_str(&text).map_err(|e| BoxletError::InvalidPolicy {
                            reason: format!("invalid policy JSON: {e}"),
                        })?;
                    p.validate()?;
                    Some(p)
                }
                None => None,
            };
            let tpl = boxlet::pack_template(&bundle, &name, policy)?;
            let out_path =
                out.unwrap_or_else(|| PathBuf::from(format!("{name}.boxlet-template.json")));
            boxlet::write_template(&out_path, &tpl)?;
            println!(
                "packed template '{}' -> {} (config={}… rootfs_manifest={}… files={} bytes={})",
                tpl.name,
                out_path.display(),
                &tpl.bundle.config_sha256[..12.min(tpl.bundle.config_sha256.len())],
                &tpl.bundle.rootfs_manifest_sha256
                    [..12.min(tpl.bundle.rootfs_manifest_sha256.len())],
                tpl.bundle.file_count,
                tpl.bundle.total_bytes
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::TemplateSign { template } => {
            let tpl = boxlet::sign_template_file(&template)?;
            println!(
                "signed template '{}' (key_id={})",
                tpl.name,
                tpl.signature
                    .as_ref()
                    .map(|s| s.key_id.as_str())
                    .unwrap_or("?")
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::TemplateVerify {
            template,
            bundle,
            key_fingerprint,
            json,
        } => {
            let tpl = boxlet::read_template(&template)?;
            let report =
                boxlet::verify_template(&tpl, bundle.as_deref(), key_fingerprint.as_deref());
            if json {
                let payload = serde_json::json!({
                    "valid": report.valid,
                    "template": tpl.name,
                    "checks": report.checks.iter().map(|(n, ok, d)| serde_json::json!({
                        "name": n, "ok": ok, "detail": d,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                for (name, ok, detail) in &report.checks {
                    println!("[{}] {name}: {detail}", if *ok { "pass" } else { "fail" });
                }
            }
            Ok(if report.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Commands::TemplateCompose { base, delta, out } => {
            let base_tpl = boxlet::read_template(&base)?;
            let delta_tpl = boxlet::read_template(&delta)?;
            let composed = boxlet::compose_templates(&base_tpl, &delta_tpl)?;
            boxlet::write_template(&out, &composed)?;
            println!(
                "composed template '{}' (base='{}' delta='{}') -> {}",
                composed.name,
                base_tpl.name,
                delta_tpl.name,
                out.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::TemplateIndex { dir, out, json } => {
            let index = boxlet::build_template_index(&dir)?;
            let payload = serde_json::to_string_pretty(&index)?;
            if let Some(ref path) = out {
                std::fs::write(path, format!("{payload}\n")).map_err(|e| BoxletError::Runtime {
                    subsystem: "template-index",
                    message: format!("cannot write '{}': {e}", path.display()),
                })?;
            }
            if json || out.is_none() {
                println!("{payload}");
            } else {
                let invalid = index.templates.iter().filter(|t| !t.valid).count();
                println!(
                    "indexed {} templates from {} ({} invalid)",
                    index.templates.len(),
                    dir.display(),
                    invalid
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(feature = "pull")]
        Commands::Pull {
            image,
            out,
            unpack,
            json,
        } => {
            let report = boxlet::pull_image(&image, &out)?;
            if let Some(rootfs) = unpack {
                boxlet::unpack_oci_image_layout(&out, &rootfs)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "pulled image={} layout={} manifest={} layers={} bytes={}",
                    report.image,
                    report.layout_dir.display(),
                    report.manifest_digest,
                    report.layer_count,
                    report.total_bytes
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        Commands::Serve {
            socket,
            stdio,
            root,
            cgroup_parent,
            bind,
        } => {
            let config = boxlet::ServeConfig {
                socket_path: socket.or_else(|| {
                    if stdio {
                        None
                    } else {
                        Some(boxlet::default_socket_path())
                    }
                }),
                stdio,
                state_root: root,
                cgroup_parent,
                bind,
                audit_log: cli.audit_log.clone(),
            };
            boxlet::run_serve(config)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::MicrovmConfig {
            driver,
            id,
            kernel,
            initrd,
            mem_mib,
            vcpus,
            out,
            bundle,
        } => {
            let vmm_driver: boxlet::VmmDriver = driver.parse()?;
            let spec = boxlet::oci::load_bundle_spec(&bundle)?;
            let vm_cfg = boxlet::MicroVmConfig {
                driver: vmm_driver,
                kernel_image_path: kernel,
                initrd_path: initrd,
                vcpu_count: vcpus,
                mem_size_mib: mem_mib,
                ..boxlet::MicroVmConfig::default()
            };
            let rendered = match vmm_driver {
                boxlet::VmmDriver::Firecracker => {
                    let fc_spec = vm_cfg.build_firecracker_spec(&id, &bundle, &spec, None)?;
                    serde_json::to_string_pretty(&fc_spec)?
                }
                boxlet::VmmDriver::Libkrun => {
                    let lk_spec = vm_cfg.build_libkrun_spec(&id, &bundle, &spec, None)?;
                    serde_json::to_string_pretty(&lk_spec)?
                }
            };
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|source| {
                            BoxletError::StateStore {
                                path: parent.to_path_buf(),
                                source,
                            }
                        })?;
                    }
                }
                std::fs::write(&out_path, format!("{rendered}\n")).map_err(|source| {
                    BoxletError::StateStore {
                        path: out_path,
                        source,
                    }
                })?;
            } else {
                println!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::SeccompExport { out } => {
            let profile = boxlet::build_default_seccomp_profile()?;
            let rendered = serde_json::to_string_pretty(&profile)?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|source| {
                            BoxletError::StateStore {
                                path: parent.to_path_buf(),
                                source,
                            }
                        })?;
                    }
                }
                std::fs::write(&out_path, format!("{rendered}\n")).map_err(|source| {
                    BoxletError::StateStore {
                        path: out_path,
                        source,
                    }
                })?;
            } else {
                println!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        Commands::Checkpoint { command } => dispatch_checkpoint(command),
        Commands::Session { command } => dispatch_session(
            command,
            cli.root,
            cli.cgroup_parent,
            cli.audit_log.map(JsonlAuditLogger::new),
        ),
        other => dispatch_platform(
            cli.root,
            cli.cgroup_parent,
            cli.audit_log.map(JsonlAuditLogger::new),
            other,
        ),
    }
}

fn dispatch_attest(command: AttestCommand) -> Result<ExitCode> {
    match command {
        AttestCommand::Keygen { force } => {
            let key = boxlet::keygen(force)?;
            println!(
                "generated ed25519 keypair at {} (key_id={})",
                boxlet::keys_dir().display(),
                key.key_id
            );
            Ok(ExitCode::SUCCESS)
        }
        AttestCommand::Sign { receipt, out } => {
            let key = boxlet::load_key()?.ok_or_else(|| BoxletError::Receipt {
                reason: format!(
                    "no signing key found; run `boxlet attest keygen` (keys live under {})",
                    boxlet::keys_dir().display()
                ),
            })?;
            let mut doc = boxlet::read_receipt(&receipt)?;
            if doc.signature.is_some() {
                return Err(BoxletError::Receipt {
                    reason: format!("receipt {} is already signed", doc.receipt_id),
                });
            }
            let block = boxlet::sign_receipt(&mut doc, &key);
            let out_path = out.unwrap_or_else(|| {
                let mut p = receipt.clone().into_os_string();
                p.push(".signed.json");
                PathBuf::from(p)
            });
            let text = serde_json::to_string_pretty(&doc)?;
            std::fs::write(&out_path, text).map_err(|source| BoxletError::StateStore {
                path: out_path.clone(),
                source,
            })?;
            println!(
                "signed receipt {} with {} -> {}",
                doc.receipt_id,
                block.key_id,
                out_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        AttestCommand::Checkpoint { file, out } => {
            let key = boxlet::load_key()?.ok_or_else(|| BoxletError::Receipt {
                reason: "no signing key found; run `boxlet attest keygen`".to_string(),
            })?;
            let summary = JsonlAuditLogger::new(&file).summarize()?;
            let checkpoint = boxlet::build_checkpoint(
                &file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| file.display().to_string()),
                &summary,
                &key,
            )?;
            let out_path = out.unwrap_or_else(|| {
                let mut p = file.clone().into_os_string();
                p.push(".checkpoint.json");
                PathBuf::from(p)
            });
            let text = serde_json::to_string_pretty(&checkpoint)?;
            std::fs::write(&out_path, text).map_err(|source| BoxletError::StateStore {
                path: out_path.clone(),
                source,
            })?;
            println!(
                "checkpoint seq={} head={} signed by {} -> {}",
                checkpoint.body.seq,
                &checkpoint.body.chain_head_sha256
                    [..16.min(checkpoint.body.chain_head_sha256.len())],
                checkpoint.signer.key_id,
                out_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn dispatch_verify(
    receipt: PathBuf,
    explain: bool,
    json: bool,
    ledger: Option<PathBuf>,
    checkpoint: Option<PathBuf>,
    key_fingerprint: Option<String>,
) -> Result<ExitCode> {
    let doc = boxlet::read_receipt(&receipt)?;
    let mut report = boxlet::verify_receipt(&doc, key_fingerprint.as_deref());

    if let Some(ledger_path) = &ledger {
        let summary = JsonlAuditLogger::new(ledger_path).summarize()?;
        let head = summary
            .head_hash_sha256
            .clone()
            .unwrap_or_else(|| "0".repeat(64));
        match &doc.audit.ledger_head_sha256 {
            Some(receipt_head) if *receipt_head == head => {
                report.checks.push((
                    "audit.ledger_head".to_string(),
                    true,
                    format!("receipt head matches ledger head ({})", &head[..16]),
                ));
            }
            other => {
                report.checks.push((
                    "audit.ledger_head".to_string(),
                    false,
                    format!(
                        "receipt head {:?} != ledger head {} — ledger rolled back or receipt stale",
                        other, head
                    ),
                ));
                report.valid = false;
            }
        }
        if let Some(seq) = doc.audit.ledger_seq {
            if seq != summary.total_records as u64 {
                report.checks.push((
                    "audit.ledger_seq".to_string(),
                    false,
                    format!(
                        "receipt seq {seq} != ledger records {}",
                        summary.total_records
                    ),
                ));
                report.valid = false;
            }
        }
        if let Some(cp_path) = &checkpoint {
            let cp_text =
                std::fs::read_to_string(cp_path).map_err(|source| BoxletError::StateStore {
                    path: cp_path.clone(),
                    source,
                })?;
            let cp: boxlet::Checkpoint = serde_json::from_str(&cp_text)?;
            if boxlet::verify_checkpoint(&cp) {
                report.checks.push((
                    "checkpoint.signature".to_string(),
                    true,
                    format!("checkpoint signed by {}", cp.signer.key_id),
                ));
            } else {
                report.checks.push((
                    "checkpoint.signature".to_string(),
                    false,
                    "checkpoint signature does not verify".to_string(),
                ));
                report.valid = false;
            }
            let mismatches = boxlet::checkpoint_mismatches(&cp, &summary);
            if mismatches.is_empty() {
                report.checks.push((
                    "checkpoint.head".to_string(),
                    true,
                    "checkpoint matches current ledger head".to_string(),
                ));
            } else {
                for m in &mismatches {
                    report
                        .checks
                        .push(("checkpoint.head".to_string(), false, m.clone()));
                }
                report.valid = false;
            }
        }
    } else if checkpoint.is_some() {
        eprintln!("warning: --checkpoint without --ledger verifies the checkpoint signature only");
    }

    if json {
        let payload = serde_json::json!({
            "receipt_id": doc.receipt_id,
            "valid": report.valid,
            "checks": report.checks.iter().map(|(n, ok, d)| serde_json::json!({
                "name": n, "ok": ok, "detail": d,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else if explain {
        print!("{}", boxlet::explain_verify(&report, &doc));
    } else {
        println!(
            "verify {}: {} checks, {} failed",
            doc.receipt_id,
            report.checks.len(),
            report.checks.iter().filter(|(_, ok, _)| !*ok).count()
        );
        for (name, ok, detail) in &report.checks {
            if !ok {
                println!("  FAIL {name}: {detail}");
            }
        }
    }
    Ok(if report.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(target_os = "linux")]
fn dispatch_platform(
    root: PathBuf,
    cgroup_parent: PathBuf,
    audit_logger: Option<JsonlAuditLogger>,
    command: Commands,
) -> Result<ExitCode> {
    if let Commands::InternalInit { config } = command {
        boxlet::run_internal_init(&config)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Commands::InternalProxy {
        port,
        policy,
        bind_ip,
        egress_log,
        ingress_log,
        guest_ip,
        ingress_bind,
        netns,
        container_id,
    } = command
    {
        let bind_ip: std::net::IpAddr = bind_ip.parse().map_err(|_| BoxletError::Runtime {
            subsystem: "netproxy",
            message: format!("invalid --bind-ip '{bind_ip}'"),
        })?;
        let guest_ip: std::net::IpAddr = guest_ip.parse().map_err(|_| BoxletError::Runtime {
            subsystem: "netproxy",
            message: format!("invalid --guest-ip '{guest_ip}'"),
        })?;
        let ingress_bind: std::net::IpAddr =
            ingress_bind.parse().map_err(|_| BoxletError::Runtime {
                subsystem: "netproxy",
                message: format!("invalid --ingress-bind '{ingress_bind}'"),
            })?;
        boxlet::proxy_main(boxlet::ProxyArgs {
            port,
            policy,
            bind_ip,
            egress_log,
            ingress_log,
            guest_ip,
            ingress_bind,
            netns,
            container_id,
        })?;
        return Ok(ExitCode::SUCCESS);
    }

    let backend = boxlet::LinuxBackend::new(root.clone(), cgroup_parent);
    let engine = boxlet::Engine::new(backend)
        .with_optional_audit_logger(audit_logger)
        .with_receipt_dir(root.join("receipts"));

    match command {
        Commands::Create { bundle, id } => {
            engine.create(&id, &bundle)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Start { id } => {
            engine.start(&id)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::State { id } => {
            let state = engine.state(&id)?;
            let json = serde_json::to_string_pretty(&state)?;
            println!("{json}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Kill { id, signal } => {
            let sig = parse_signal(&signal)?;
            engine.kill(&id, sig)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Delete { force, id } => {
            engine.delete(&id, force)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::List { json } => {
            let states = engine.list()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&states)?);
            } else if states.is_empty() {
                println!("(no containers)");
            } else {
                for st in &states {
                    println!(
                        "id={} status={} pid={:?} bundle={}",
                        st.id,
                        st.status,
                        st.pid,
                        st.bundle.display()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Prune { force, json } => {
            let report = engine.prune(force)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "pruned removed={} skipped={}",
                    report.removed_containers.len(),
                    report.skipped_active_containers.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run {
            id,
            memory,
            cpus,
            pids,
            io_max,
            nofile,
            mounts,
            tmpfs_mounts,
            cmd,
            envs,
            cwd,
            seccomp_profile,
            network,
            allow_domains,
            allow_endpoints,
            egress_policy,
            timeout,
            max_output_bytes,
            json,
            template,
            bundle,
        } => {
            let container_id = id.unwrap_or_else(generate_container_id);
            let mut policy = build_execution_policy(
                memory.as_deref(),
                cpus,
                pids,
                &io_max,
                nofile,
                &mounts,
                &tmpfs_mounts,
                cmd,
                envs,
                cwd,
                seccomp_profile.as_deref(),
                network.as_deref(),
                &allow_domains,
                &allow_endpoints,
                egress_policy.as_deref(),
                timeout,
                max_output_bytes,
            )?;

            if let Some(template_path) = template {
                let tpl = boxlet::template::read_template(&template_path)?;
                let report = boxlet::template::verify_template(&tpl, Some(&bundle), None);
                if !report.valid {
                    let failures: Vec<String> = report
                        .checks
                        .iter()
                        .filter(|(_, ok, _)| !ok)
                        .map(|(name, _, detail)| format!("{name}: {detail}"))
                        .collect();
                    return Err(BoxletError::InvalidPolicy {
                        reason: format!(
                            "template '{}' failed verification: {}",
                            template_path.display(),
                            failures.join("; ")
                        ),
                    });
                }
                if tpl.signature.is_none() {
                    eprintln!(
                        "warning: template '{}' is unsigned — integrity unverified",
                        template_path.display()
                    );
                }
                if let Some(tpl_policy) = tpl.policy {
                    policy = merge_template_policy(policy, tpl_policy);
                    policy.validate()?;
                }
            }

            let result = engine.run(&container_id, &bundle, &policy)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                let _ = std::io::stdout().write_all(&result.stdout);
                let _ = std::io::stderr().write_all(&result.stderr);
            }

            if let Some(code) = result.exit_code {
                Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
            } else if let Some(sig) = result.violations.termination_signal {
                let exit_val = u8::try_from(128 + sig).unwrap_or(137);
                Ok(ExitCode::from(exit_val))
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::Replay {
            receipt,
            id,
            memory,
            cpus,
            pids,
            io_max,
            nofile,
            mounts,
            tmpfs_mounts,
            cmd,
            envs,
            cwd,
            seccomp_profile,
            network,
            allow_domains,
            allow_endpoints,
            egress_policy,
            timeout,
            max_output_bytes,
            template,
            bundle,
            stdout_file,
            stderr_file,
            semantic,
            duration_tolerance_ms,
            json,
        } => {
            let receipt_doc = boxlet::receipt::read_receipt(&receipt)?;
            let container_id = id.unwrap_or_else(generate_container_id);
            let mut policy = build_execution_policy(
                memory.as_deref(),
                cpus,
                pids,
                &io_max,
                nofile,
                &mounts,
                &tmpfs_mounts,
                cmd,
                envs,
                cwd,
                seccomp_profile.as_deref(),
                network.as_deref(),
                &allow_domains,
                &allow_endpoints,
                egress_policy.as_deref(),
                timeout,
                max_output_bytes,
            )?;

            if let Some(template_path) = template {
                let tpl = boxlet::template::read_template(&template_path)?;
                let report = boxlet::template::verify_template(&tpl, Some(&bundle), None);
                if !report.valid {
                    let failures: Vec<String> = report
                        .checks
                        .iter()
                        .filter(|(_, ok, _)| !ok)
                        .map(|(name, _, detail)| format!("{name}: {detail}"))
                        .collect();
                    return Err(BoxletError::InvalidPolicy {
                        reason: format!(
                            "template '{}' failed verification: {}",
                            template_path.display(),
                            failures.join("; ")
                        ),
                    });
                }
                if tpl.signature.is_none() {
                    eprintln!(
                        "warning: template '{}' is unsigned — integrity unverified",
                        template_path.display()
                    );
                }
                if let Some(tpl_policy) = tpl.policy {
                    policy = merge_template_policy(policy, tpl_policy);
                    policy.validate()?;
                }
            }

            let result = engine.run(&container_id, &bundle, &policy)?;
            let base_spec = boxlet::oci::load_bundle_spec(&bundle)?;
            let resolved = boxlet::policy::merge_policy_with_spec(&base_spec, &policy)?;

            let read_optional = |path: &Option<PathBuf>| -> Result<Option<Vec<u8>>> {
                path.as_ref()
                    .map(|p| {
                        std::fs::read(p).map_err(|source| BoxletError::StateStore {
                            path: p.clone(),
                            source,
                        })
                    })
                    .transpose()
            };
            let original_stdout = read_optional(&stdout_file)?;
            let original_stderr = read_optional(&stderr_file)?;

            let tolerance = boxlet::ReplayTolerance {
                normalize_line_endings: semantic,
                trim_trailing_whitespace: semantic,
                duration_tolerance_ms,
            };
            let report = boxlet::build_replay_report(boxlet::ReplayInputs {
                receipt: &receipt_doc,
                bundle: &bundle,
                resolved: &resolved,
                policy: &policy,
                result: &result,
                backend: engine.backend_name(),
                original_stdout: original_stdout.as_deref(),
                original_stderr: original_stderr.as_deref(),
                tolerance,
            })?;

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", boxlet::explain_replay_report(&report));
            }

            match report.verdict {
                boxlet::ReplayVerdict::ByteExact | boxlet::ReplayVerdict::SemanticMatch => {
                    Ok(ExitCode::SUCCESS)
                }
                boxlet::ReplayVerdict::Diverged => Ok(ExitCode::FAILURE),
                boxlet::ReplayVerdict::Inconclusive => Ok(ExitCode::from(2)),
            }
        }
        Commands::BranchRun {
            cmds,
            memory,
            cpus,
            pids,
            io_max,
            nofile,
            mounts,
            tmpfs_mounts,
            envs,
            cwd,
            seccomp_profile,
            network,
            timeout,
            max_output_bytes,
            max_concurrency,
            promote_winner,
            json,
            bundle,
        } => {
            let mut policy = build_execution_policy(
                memory.as_deref(),
                cpus,
                pids,
                &io_max,
                nofile,
                &mounts,
                &tmpfs_mounts,
                None,
                envs,
                cwd,
                seccomp_profile.as_deref(),
                network.as_deref(),
                &[],
                &[],
                None,
                timeout,
                max_output_bytes,
            )?;
            policy.max_concurrency = max_concurrency;
            policy.validate()?;
            let prefix = generate_container_id();
            let specs: Vec<BranchSpec> = cmds
                .into_iter()
                .enumerate()
                .map(|(idx, cmd)| {
                    BranchSpec::new(format!("{prefix}-branch-{}", idx + 1)).with_args(vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        cmd,
                    ])
                })
                .collect();

            if promote_winner {
                let report = engine.run_branches_with_promotion(&bundle, &specs, &policy, true)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    for item in &report.branches {
                        println!(
                            "branch={} exit={:?} added={} modified={} deleted={}",
                            item.branch_id,
                            item.execution.exit_code,
                            item.fs_diff.added.len(),
                            item.fs_diff.modified.len(),
                            item.fs_diff.deleted.len(),
                        );
                    }
                    println!("promoted_branch_id={:?}", report.promoted_branch_id);
                }
                if report.promoted_branch_id.is_some() {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::FAILURE)
                }
            } else {
                let results = engine.run_branches(&bundle, &specs, &policy)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&results)?);
                } else {
                    for item in &results {
                        println!(
                            "branch={} exit={:?} added={} modified={} deleted={}",
                            item.branch_id,
                            item.execution.exit_code,
                            item.fs_diff.added.len(),
                            item.fs_diff.modified.len(),
                            item.fs_diff.deleted.len(),
                        );
                    }
                }

                let all_ok = results.iter().all(|r| {
                    r.execution.exit_code == Some(0)
                        && !r.execution.violations.timed_out
                        && !r.execution.violations.oom_killed
                });
                if all_ok {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Commands::Demo {
            candidates,
            marker,
            memory,
            cpus,
            pids,
            timeout,
            max_output_bytes,
            max_concurrency,
            json,
            bundle,
        } => {
            let mut policy = build_execution_policy(
                memory.as_deref(),
                cpus,
                pids,
                &[],
                None,
                &[],
                &[],
                None,
                Vec::new(),
                None,
                None,
                None,
                &[],
                &[],
                None,
                timeout,
                max_output_bytes,
            )?;
            policy.max_concurrency = max_concurrency;
            policy.validate()?;

            let specs = if candidates.is_empty() {
                boxlet::default_demo_candidates(&marker)
            } else {
                candidates
                    .into_iter()
                    .map(|command| boxlet::DemoCandidateSpec {
                        command,
                        expected_marker: None,
                    })
                    .collect()
            };

            let report = boxlet::run_demo(&engine, &bundle, &specs, &marker, &policy)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for cand in &report.candidates {
                    println!(
                        "candidate={} exit={:?} changes={} passed={}",
                        cand.branch_id, cand.exit_code, cand.changes, cand.passed
                    );
                }
                println!(
                    "promoted_branch_id={:?} verify.ok={} marker={} content={:?} diff_match={}",
                    report.promoted_branch_id,
                    report.verify.ok,
                    report.verify.winner_marker_present,
                    report.verify.marker_content_matches,
                    report.verify.post_promote_diff_matches
                );
            }
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Commands::Eval {
            spec,
            max_concurrency,
            promote_winner,
            json,
            bundle,
        } => {
            let mut eval_spec = boxlet::EvalSpec::load(&spec)?;
            if let Some(mc) = max_concurrency {
                eval_spec.policy.max_concurrency = Some(mc);
            }
            if promote_winner {
                eval_spec.promote_winner = true;
            }
            let report = engine.run_eval(&bundle, &eval_spec)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for verdict in &report.verdicts {
                    println!(
                        "candidate={} passed={} score={} violations={}",
                        verdict.branch_id,
                        verdict.passed_rubric,
                        verdict.score,
                        verdict.rubric_violations.len()
                    );
                }
                println!(
                    "winning_branch_id={:?} promoted={}",
                    report.winning_branch_id, report.promoted
                );
            }
            if report.winning_branch_id.is_some() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::Bench {
            iterations,
            warmup,
            branches,
            markdown,
            json,
            bundle,
        } => {
            let cfg = boxlet::BenchmarkConfig {
                iterations,
                warmup,
                branches_per_iter: branches,
                policy: ExecutionPolicy::default(),
            };
            let report = engine.run_benchmark(&bundle, &cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if markdown {
                print!("{}", report.to_markdown_table());
            } else {
                println!(
                    "iterations={} run_p50_us={} branch_p50_us={} snap_p50_us={} throughput_rps={:.2}",
                    report.iterations,
                    report.run_latency_us.p50_us,
                    report.branch_batch_latency_us.p50_us,
                    report.snapshot_diff_latency_us.p50_us,
                    report.throughput_runs_per_sec
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Security {
            repro,
            json,
            markdown,
            bundle,
        } => {
            let cfg = boxlet::IsolationConfig {
                repro_iterations: repro,
            };
            let report = engine.run_isolation_suite(&bundle, &cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if markdown {
                print!("{}", report.to_markdown_table());
            } else {
                for p in &report.probes {
                    println!(
                        "{} {:<28} {} ({})",
                        match p.status {
                            boxlet::ProbeStatus::Pass => "PASS",
                            boxlet::ProbeStatus::Fail => "FAIL",
                            boxlet::ProbeStatus::Skip => "SKIP",
                        },
                        p.name,
                        p.description,
                        p.detail
                    );
                }
                if let Some(r) = &report.reproducibility {
                    println!(
                        "REPRO {} runs identical={} sha256={}",
                        r.iterations,
                        r.identical,
                        r.stdout_sha256.as_deref().unwrap_or("n/a")
                    );
                }
                println!(
                    "result: {} passed, {} failed, {} skipped (backend {})",
                    report.passed, report.failed, report.skipped, report.backend
                );
            }
            Ok(if report.ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        #[cfg(feature = "pull")]
        Commands::Pull { .. } => Ok(ExitCode::SUCCESS),
        #[cfg(unix)]
        Commands::Checkpoint { command } => dispatch_checkpoint(command),
        Commands::Snapshot { .. }
        | Commands::SnapshotGc { .. }
        | Commands::SnapshotLog { .. }
        | Commands::Diff { .. }
        | Commands::Restore { .. }
        | Commands::InitBundle { .. }
        | Commands::ImageExport { .. }
        | Commands::ImageImport { .. }
        | Commands::ImagePack { .. }
        | Commands::ImageUnpack { .. }
        | Commands::MicrovmConfig { .. }
        | Commands::SeccompExport { .. }
        | Commands::Audit { .. }
        | Commands::Attest { .. }
        | Commands::Verify { .. }
        | Commands::Cost { .. }
        | Commands::Doctor { .. }
        | Commands::Serve { .. }
        | Commands::InternalInit { .. }
        | Commands::InternalProxy { .. }
        | Commands::TemplatePack { .. }
        | Commands::TemplateSign { .. }
        | Commands::TemplateVerify { .. }
        | Commands::TemplateCompose { .. }
        | Commands::TemplateIndex { .. }
        // `session` is dispatched in `dispatch()` (portable store ops);
        // `run`/`resume` re-enter through `dispatch_session_engine`.
        | Commands::Session { .. } => Ok(ExitCode::SUCCESS),
    }
}

#[cfg(not(target_os = "linux"))]
fn dispatch_platform(
    _root: PathBuf,
    _cgroup_parent: PathBuf,
    _audit_logger: Option<JsonlAuditLogger>,
    _command: Commands,
) -> Result<ExitCode> {
    Err(BoxletError::UnsupportedPlatform {
        feature: "Linux OCI container execution",
    })
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn build_execution_policy(
    memory: Option<&str>,
    cpus: Option<f64>,
    pids: Option<i64>,
    io_max_raw: &[String],
    nofile: Option<u64>,
    mounts_raw: &[String],
    tmpfs_raw: &[String],
    cmd: Option<String>,
    envs: Vec<String>,
    cwd: Option<String>,
    seccomp_profile: Option<&Path>,
    network: Option<&str>,
    allow_domains: &[String],
    allow_endpoints: &[String],
    egress_policy: Option<&Path>,
    timeout: Option<u64>,
    max_output_bytes: Option<usize>,
) -> Result<ExecutionPolicy> {
    let memory_bytes = memory.map(parse_byte_size).transpose()?;
    let network_mode = network.map(|m| m.parse::<NetworkMode>()).transpose()?;
    let egress = build_egress_policy(network_mode, allow_domains, allow_endpoints, egress_policy)?;
    let mut rules = Vec::with_capacity(io_max_raw.len());
    for raw in io_max_raw {
        rules.push(raw.parse::<IoMaxRule>()?);
    }
    let mut parsed_mounts = Vec::with_capacity(mounts_raw.len());
    for raw in mounts_raw {
        parsed_mounts.push(raw.parse::<boxlet::BindMountSpec>()?);
    }
    let mut parsed_tmpfs = Vec::with_capacity(tmpfs_raw.len());
    for raw in tmpfs_raw {
        parsed_tmpfs.push(raw.parse::<boxlet::TmpfsMountSpec>()?);
    }
    let mut policy = ExecutionPolicy {
        memory_bytes,
        cpus,
        pids_limit: pids,
        io_max: if rules.is_empty() { None } else { Some(rules) },
        nofile_limit: nofile,
        bind_mounts: if parsed_mounts.is_empty() {
            None
        } else {
            Some(parsed_mounts)
        },
        tmpfs_mounts: if parsed_tmpfs.is_empty() {
            None
        } else {
            Some(parsed_tmpfs)
        },
        args_override: cmd
            .map(|shell_cmd| vec!["/bin/sh".to_string(), "-c".to_string(), shell_cmd]),
        env_overrides: if envs.is_empty() { None } else { Some(envs) },
        cwd_override: cwd,
        network: network_mode,
        egress,
        timeout: timeout.map(Duration::from_secs),
        max_output_bytes,
        ..ExecutionPolicy::default()
    };
    if let Some(path) = seccomp_profile {
        let prof = boxlet::load_seccomp_profile(path)?;
        policy.seccomp = Some(boxlet::policy::SeccompPolicy::Custom(Box::new(prof)));
    }
    policy.validate()?;
    Ok(policy)
}

/// Merges a template-embedded policy under CLI-built overrides: every `Some`
/// field on `cli` wins; `None` fields inherit from the template (ADR-020).
#[cfg(target_os = "linux")]
fn merge_template_policy(cli: ExecutionPolicy, template: ExecutionPolicy) -> ExecutionPolicy {
    merge_policies(cli, template)
}

/// Builds the `EgressPolicy` for `--network mediated` runs (ADR-018).
/// `--egress-policy <file>` supplies a full policy JSON; otherwise the
/// repeatable `--allow-domain`/`--allow-endpoint` flags are used. Egress
/// flags without mediated networking are rejected.
#[cfg(any(target_os = "linux", test))]
fn build_egress_policy(
    network: Option<boxlet::policy::NetworkMode>,
    allow_domains: &[String],
    allow_endpoints: &[String],
    egress_policy: Option<&Path>,
) -> Result<Option<boxlet::EgressPolicy>> {
    let has_flags =
        !allow_domains.is_empty() || !allow_endpoints.is_empty() || egress_policy.is_some();
    if network != Some(boxlet::policy::NetworkMode::Mediated) {
        if has_flags {
            return Err(BoxletError::InvalidPolicy {
                reason: "egress flags require --network mediated".to_string(),
            });
        }
        return Ok(None);
    }
    if let Some(path) = egress_policy {
        let text = std::fs::read_to_string(path).map_err(|e| BoxletError::InvalidPolicy {
            reason: format!("cannot read egress policy '{}': {e}", path.display()),
        })?;
        let policy: boxlet::EgressPolicy =
            serde_json::from_str(&text).map_err(|e| BoxletError::InvalidPolicy {
                reason: format!("invalid egress policy JSON: {e}"),
            })?;
        policy.validate()?;
        if !policy.ingress.is_empty() {
            return Err(BoxletError::InvalidPolicy {
                reason: "ingress rules are only honored via `boxlet serve` (ADR-018 §6)"
                    .to_string(),
            });
        }
        return Ok(Some(policy));
    }
    let mut endpoints = Vec::with_capacity(allow_endpoints.len());
    for raw in allow_endpoints {
        endpoints.push(parse_egress_endpoint(raw)?);
    }
    Ok(Some(boxlet::EgressPolicy {
        allow_domains: allow_domains.to_vec(),
        allow_endpoints: endpoints,
        ..boxlet::EgressPolicy::default()
    }))
}

/// Parses `IP:port[:tcp|udp|both]` into an [`EgressEndpoint`].
#[cfg(any(target_os = "linux", test))]
fn parse_egress_endpoint(raw: &str) -> Result<boxlet::EgressEndpoint> {
    let parts: Vec<&str> = raw.rsplitn(3, ':').collect();
    let (proto_str, port_str, addr_str) = match parts.as_slice() {
        [proto, port, addr]
            if proto.eq_ignore_ascii_case("tcp")
                || proto.eq_ignore_ascii_case("udp")
                || proto.eq_ignore_ascii_case("both") =>
        {
            (*proto, *port, *addr)
        }
        [port, addr] => ("both", *port, *addr),
        _ => {
            return Err(BoxletError::InvalidPolicy {
                reason: format!("invalid endpoint '{raw}' (expected IP:port[:tcp|udp|both])"),
            })
        }
    };
    let port: u16 = port_str.parse().map_err(|_| BoxletError::InvalidPolicy {
        reason: format!("invalid endpoint port in '{raw}'"),
    })?;
    if port == 0 {
        return Err(BoxletError::InvalidPolicy {
            reason: "endpoint port must be greater than 0".to_string(),
        });
    }
    addr_str
        .parse::<std::net::IpAddr>()
        .map_err(|_| BoxletError::InvalidPolicy {
            reason: format!("endpoint address '{addr_str}' must be a literal IP"),
        })?;
    let proto = match proto_str.to_ascii_lowercase().as_str() {
        "tcp" => boxlet::EgressProto::Tcp,
        "udp" => boxlet::EgressProto::Udp,
        _ => boxlet::EgressProto::Both,
    };
    Ok(boxlet::EgressEndpoint {
        addr: addr_str.to_string(),
        port,
        proto,
    })
}

/// Parses human-readable byte sizes (`128m`, `1g`, `512k`, or raw bytes).
#[cfg(any(target_os = "linux", test))]
fn parse_byte_size(input: &str) -> Result<u64> {
    let trimmed = input.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(BoxletError::InvalidPolicy {
            reason: "memory size must not be empty".to_string(),
        });
    }

    let (num_part, multiplier) = if let Some(v) = trimmed.strip_suffix("gb") {
        (v, 1024u64 * 1024 * 1024)
    } else if let Some(v) = trimmed.strip_suffix('g') {
        (v, 1024u64 * 1024 * 1024)
    } else if let Some(v) = trimmed.strip_suffix("mb") {
        (v, 1024u64 * 1024)
    } else if let Some(v) = trimmed.strip_suffix('m') {
        (v, 1024u64 * 1024)
    } else if let Some(v) = trimmed.strip_suffix("kb") {
        (v, 1024u64)
    } else if let Some(v) = trimmed.strip_suffix('k') {
        (v, 1024u64)
    } else if let Some(v) = trimmed.strip_suffix('b') {
        (v, 1u64)
    } else {
        (trimmed.as_str(), 1u64)
    };

    let base = num_part
        .trim()
        .parse::<u64>()
        .map_err(|_| BoxletError::InvalidPolicy {
            reason: format!("invalid memory size '{input}'"),
        })?;

    base.checked_mul(multiplier)
        .ok_or_else(|| BoxletError::InvalidPolicy {
            reason: format!("memory size '{input}' overflows u64"),
        })
}

/// Parses signal names (`SIGKILL`, `TERM`, `INT`) or positive integers.
#[cfg(any(target_os = "linux", test))]
fn parse_signal(input: &str) -> Result<i32> {
    let norm = input.trim().to_ascii_uppercase();
    if let Ok(num) = norm.parse::<i32>() {
        if num > 0 {
            return Ok(num);
        }
    }
    let stripped = norm.strip_prefix("SIG").unwrap_or(&norm);
    match stripped {
        "HUP" => Ok(1),
        "INT" => Ok(2),
        "QUIT" => Ok(3),
        "KILL" => Ok(9),
        "USR1" => Ok(10),
        "USR2" => Ok(12),
        "TERM" => Ok(15),
        _ => Err(BoxletError::InvalidPolicy {
            reason: format!("unsupported signal '{input}'"),
        }),
    }
}

#[cfg(target_os = "linux")]
fn generate_container_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("boxlet-{}-{nanos}", std::process::id())
}

/// Default VM snapshot store: `$BOXLET_HOME/vm-snapshots` (or `--snapshot-dir`).
#[cfg(unix)]
fn vm_snapshot_dir(flag: Option<PathBuf>) -> PathBuf {
    flag.unwrap_or_else(|| boxlet_home().join("vm-snapshots"))
}

/// Reads `vcpu_count`/`mem_size_mib`/`cpu_template` from the VMM's
/// `GET /machine-config`, returning `None` fields on any failure so callers
/// can fall back to explicit flags.
#[cfg(unix)]
fn machine_config_resources(
    client: &FirecrackerApiClient,
) -> (Option<u64>, Option<u8>, Option<String>) {
    let Ok(body) = client.get("/machine-config") else {
        return (None, None, None);
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
        return (None, None, None);
    };
    let mem = v.get("mem_size_mib").and_then(|x| x.as_u64());
    let vcpu = v
        .get("vcpu_count")
        .and_then(|x| x.as_u64())
        .map(|n| n as u8);
    let cpu = v
        .get("cpu_template")
        .and_then(|x| x.as_str())
        .map(str::to_string);
    (mem, vcpu, cpu)
}

/// Fails closed when the target VMM's reported CPU template differs from the
/// snapshot manifest's compatibility pin — cross-template restores are
/// invalid (ADR-022). An unknown VMM template passes; the pin stays recorded
/// for audit either way.
fn check_cpu_template_compat(manifest_template: &str, vmm_template: Option<&str>) -> Result<()> {
    match vmm_template {
        Some(vmm) if vmm != manifest_template => Err(BoxletError::InvalidPolicy {
            reason: format!(
                "cpu template mismatch: snapshot pinned '{manifest_template}' but VMM reports '{vmm}'; cross-template restore is invalid"
            ),
        }),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `boxlet checkpoint` dispatch (V11-M3, ADR-022).
#[cfg(unix)]
fn session_store_dir(store: Option<PathBuf>) -> PathBuf {
    store.unwrap_or_else(SessionStore::default_dir)
}

/// Checkpoints the session bundle rootfs into `<store>/snapshots` and records
/// a step whose resume class is honestly `fs_snapshot_restart`.
fn session_checkpoint_step(
    store_dir: &Path,
    session_id: &str,
    label: Option<String>,
    json: bool,
) -> Result<ExitCode> {
    let store = SessionStore::new(store_dir);
    let session = store.load(session_id)?;
    let next_seq = session.steps.len() as u64;
    let snap_id = format!("{session_id}-s{next_seq}");
    let snapshot = WorkspaceSnapshot::create(
        &snap_id,
        &session.bundle.join("rootfs"),
        &store_dir.join("snapshots"),
    )?;
    let step = store.append_step(
        session_id,
        label.as_deref(),
        None,
        None,
        Some(snapshot.id.clone()),
        None,
        ResumeClass::FsSnapshotRestart,
        StepStatus::Recorded,
    )?;
    if json {
        println!("{}", serde_json::to_string_pretty(&step)?);
    } else {
        println!(
            "session={} step={} label=\"{}\" fs_snapshot={} resume_class={}",
            session_id,
            step.seq,
            step.label,
            snapshot.id,
            step.resume_class.as_str()
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_session(
    command: SessionCommand,
    root: PathBuf,
    cgroup_parent: PathBuf,
    audit_logger: Option<JsonlAuditLogger>,
) -> Result<ExitCode> {
    match command {
        SessionCommand::Create {
            id,
            name,
            bundle,
            backend,
            store,
            json,
        } => {
            let store_dir = session_store_dir(store);
            let store = SessionStore::new(&store_dir);
            let session = store.create(&id, name.as_deref().unwrap_or(&id), &backend, &bundle)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&session)?);
            } else {
                println!(
                    "session={} name=\"{}\" backend={} bundle={} store={}",
                    session.session_id,
                    session.name,
                    session.backend,
                    session.bundle.display(),
                    store_dir.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        SessionCommand::List { store, json } => {
            let store_dir = session_store_dir(store);
            let store = SessionStore::new(&store_dir);
            let sessions = store.list()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sessions)?);
            } else if sessions.is_empty() {
                println!("(no sessions)");
            } else {
                for s in &sessions {
                    println!(
                        "session={} name=\"{}\" steps={} backend={} bundle={}",
                        s.session_id,
                        s.name,
                        s.steps.len(),
                        s.backend,
                        s.bundle.display()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        SessionCommand::Show { id, store, json } => {
            let store_dir = session_store_dir(store);
            let store = SessionStore::new(&store_dir);
            let session = store.load(&id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&session)?);
            } else {
                println!(
                    "session={} name=\"{}\" backend={} bundle={}",
                    session.session_id,
                    session.name,
                    session.backend,
                    session.bundle.display()
                );
                if session.steps.is_empty() {
                    println!("  (no steps)");
                }
                for step in &session.steps {
                    let cmd = step
                        .command
                        .as_ref()
                        .map(|c| c.join(" "))
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "  step {} label=\"{}\" status={} resume={} cmd=[{}] fs={} vm={} receipt={}",
                        step.seq,
                        step.label,
                        step.status.as_str(),
                        step.resume_class.as_str(),
                        cmd,
                        step.fs_snapshot_id.as_deref().unwrap_or("-"),
                        step.vm_snapshot_id.as_deref().unwrap_or("-"),
                        step.receipt_id.as_deref().unwrap_or("-")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        SessionCommand::Checkpoint {
            id,
            label,
            store,
            json,
        } => session_checkpoint_step(&session_store_dir(store), &id, label, json),
        SessionCommand::Run {
            id,
            label,
            cmd,
            policy,
            store,
            json,
        } => session_run(
            root,
            cgroup_parent,
            audit_logger,
            &id,
            label,
            cmd,
            policy,
            store,
            json,
        ),
        SessionCommand::Resume {
            id,
            step,
            label,
            policy,
            store,
            json,
        } => session_resume(
            root,
            cgroup_parent,
            audit_logger,
            &id,
            step,
            label,
            policy,
            store,
            json,
        ),
    }
}

/// Builds the execution policy for `session run`/`session resume`: CLI flags
/// form the primary policy, an optional `--policy` JSON file is the fallback
/// (same merge semantics as `run --template`, ADR-020).
#[cfg(target_os = "linux")]
fn session_policy(args: &SessionPolicyArgs) -> Result<ExecutionPolicy> {
    let mut policy = build_execution_policy(
        args.memory.as_deref(),
        args.cpus,
        args.pids,
        &[],
        None,
        &[],
        &[],
        None,
        args.envs.clone(),
        args.cwd.clone(),
        None,
        args.network.as_deref(),
        &[],
        &[],
        None,
        args.timeout,
        args.max_output_bytes,
    )?;
    if let Some(path) = &args.policy {
        let text = std::fs::read_to_string(path).map_err(|e| BoxletError::InvalidPolicy {
            reason: format!("cannot read policy file '{}': {e}", path.display()),
        })?;
        let file_policy: ExecutionPolicy =
            serde_json::from_str(&text).map_err(|e| BoxletError::InvalidPolicy {
                reason: format!("invalid ExecutionPolicy JSON in '{}': {e}", path.display()),
            })?;
        file_policy.validate()?;
        policy = merge_policies(policy, file_policy);
    }
    policy.validate()?;
    Ok(policy)
}

/// Shared tail of `session run`/`session resume`: executes `policy` against
/// the session bundle, checkpoints the resulting rootfs, appends a step with
/// an honest `fs_snapshot_restart` resume class, and prints the outcome.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn session_execute_and_record(
    root: PathBuf,
    cgroup_parent: PathBuf,
    audit_logger: Option<JsonlAuditLogger>,
    store_dir: &Path,
    session_id: &str,
    bundle: &Path,
    policy: ExecutionPolicy,
    argv: Vec<String>,
    label: Option<String>,
    resume_report: Option<&ResumeReport>,
    json: bool,
) -> Result<ExitCode> {
    let store = SessionStore::new(store_dir);
    let container_id = generate_container_id();
    let backend = boxlet::LinuxBackend::new(root.clone(), cgroup_parent);
    let engine = boxlet::Engine::new(backend)
        .with_optional_audit_logger(audit_logger)
        .with_receipt_dir(root.join("receipts"));
    let (result, receipt) = engine.run_with_receipt(&container_id, bundle, &policy)?;

    {
        let mut session = store.load(session_id)?;
        session.backend = engine.backend_name().to_string();
        store.save(&session)?;
    }

    let next_seq = store.load(session_id)?.steps.len() as u64;
    let snap_id = format!("{session_id}-s{next_seq}");
    let snapshot = WorkspaceSnapshot::create(
        &snap_id,
        &bundle.join("rootfs"),
        &store_dir.join("snapshots"),
    )?;
    let status = if result.exit_code == Some(0) {
        StepStatus::Succeeded
    } else {
        StepStatus::Failed
    };
    let step = store.append_step(
        session_id,
        label.as_deref(),
        Some(argv),
        receipt.map(|r| r.receipt_id),
        Some(snapshot.id.clone()),
        None,
        ResumeClass::FsSnapshotRestart,
        status,
    )?;

    let exit = if let Some(code) = result.exit_code {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    } else if let Some(sig) = result.violations.termination_signal {
        ExitCode::from(u8::try_from(128 + sig).unwrap_or(137))
    } else {
        ExitCode::FAILURE
    };

    if json {
        let mut out = serde_json::json!({ "result": result, "step": step });
        if let Some(report) = resume_report {
            out["resume"] = serde_json::to_value(report)?;
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let _ = std::io::stdout().write_all(&result.stdout);
        let _ = std::io::stderr().write_all(&result.stderr);
        if let Some(report) = resume_report {
            let changes = report
                .applied_diff
                .as_ref()
                .map(|d| {
                    format!(
                        "+{} ~{} -{}",
                        d.added.len(),
                        d.modified.len(),
                        d.deleted.len()
                    )
                })
                .unwrap_or_else(|| "none".to_string());
            println!(
                "resume session={} from_step={} class={} fs_changes={} restart=[{}]",
                report.session_id,
                report.step_seq,
                report.resume_class.as_str(),
                changes,
                report.restart_command.as_deref().unwrap_or(&[]).join(" ")
            );
        }
        println!(
            "session={} step={} status={} resume_class={} fs_snapshot={}",
            session_id,
            step.seq,
            step.status.as_str(),
            step.resume_class.as_str(),
            snapshot.id
        );
    }
    Ok(exit)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn session_run(
    root: PathBuf,
    cgroup_parent: PathBuf,
    audit_logger: Option<JsonlAuditLogger>,
    session_id: &str,
    label: Option<String>,
    cmd: String,
    policy_args: SessionPolicyArgs,
    store: Option<PathBuf>,
    json: bool,
) -> Result<ExitCode> {
    let store_dir = session_store_dir(store);
    let session_store = SessionStore::new(&store_dir);
    let session = session_store.load(session_id)?;
    let argv = vec!["/bin/sh".to_string(), "-c".to_string(), cmd];
    let mut policy = session_policy(&policy_args)?;
    policy.args_override = Some(argv.clone());
    policy.validate()?;
    session_execute_and_record(
        root,
        cgroup_parent,
        audit_logger,
        &store_dir,
        session_id,
        &session.bundle,
        policy,
        argv,
        label,
        None,
        json,
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn session_resume(
    root: PathBuf,
    cgroup_parent: PathBuf,
    audit_logger: Option<JsonlAuditLogger>,
    session_id: &str,
    step_sel: Option<u64>,
    label: Option<String>,
    policy_args: SessionPolicyArgs,
    store: Option<PathBuf>,
    json: bool,
) -> Result<ExitCode> {
    let store_dir = session_store_dir(store);
    let session_store = SessionStore::new(&store_dir);
    let session = session_store.load(session_id)?;
    if session.steps.is_empty() {
        return Err(BoxletError::InvalidPolicy {
            reason: format!("session '{session_id}' has no steps to resume"),
        });
    }
    let step_idx = match step_sel {
        Some(seq) => usize::try_from(seq)
            .ok()
            .filter(|i| *i < session.steps.len())
            .ok_or_else(|| BoxletError::InvalidPolicy {
                reason: format!("session '{session_id}' has no step {seq}"),
            })?,
        None => session.steps.len() - 1,
    };
    let source = session.steps[step_idx].clone();
    let restart_command = source
        .command
        .clone()
        .ok_or_else(|| BoxletError::InvalidPolicy {
            reason: format!(
                "step {} of session '{session_id}' recorded no command to restart",
                source.seq
            ),
        })?;

    // Restore workspace state according to the recorded resume class. The
    // report never claims a stronger class than the checkpoint provides.
    let mut applied_diff = None;
    match source.resume_class {
        ResumeClass::VmStateRestore => {
            return Err(BoxletError::InvalidPolicy {
                reason: "step was recorded with vm_state_restore; live VM resume is \
                         not yet wired through the session CLI — restore the VM \
                         snapshot via `boxlet checkpoint restore` instead"
                    .to_string(),
            });
        }
        ResumeClass::FsSnapshotRestart => {
            if let Some(ref snap_id) = source.fs_snapshot_id {
                let snap_dir = store_dir.join("snapshots").join(snap_id);
                applied_diff = Some(WorkspaceSnapshot::restore_from_dir(
                    &snap_dir,
                    &session.bundle.join("rootfs"),
                )?);
            }
        }
        ResumeClass::FreshStart => {}
    }

    let report = ResumeReport {
        session_id: session_id.to_string(),
        step_seq: source.seq,
        resume_class: source.resume_class,
        applied_diff,
        restart_command: Some(restart_command.clone()),
    };

    let mut policy = session_policy(&policy_args)?;
    policy.args_override = Some(restart_command);
    policy.validate()?;
    session_execute_and_record(
        root,
        cgroup_parent,
        audit_logger,
        &store_dir,
        session_id,
        &session.bundle,
        policy,
        report.restart_command.clone().unwrap_or_default(),
        label,
        Some(&report),
        json,
    )
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn session_run(
    _root: PathBuf,
    _cgroup_parent: PathBuf,
    _audit_logger: Option<JsonlAuditLogger>,
    _session_id: &str,
    _label: Option<String>,
    _cmd: String,
    _policy_args: SessionPolicyArgs,
    _store: Option<PathBuf>,
    _json: bool,
) -> Result<ExitCode> {
    Err(BoxletError::UnsupportedPlatform {
        feature: "agent session run",
    })
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn session_resume(
    _root: PathBuf,
    _cgroup_parent: PathBuf,
    _audit_logger: Option<JsonlAuditLogger>,
    _session_id: &str,
    _step: Option<u64>,
    _label: Option<String>,
    _policy_args: SessionPolicyArgs,
    _store: Option<PathBuf>,
    _json: bool,
) -> Result<ExitCode> {
    Err(BoxletError::UnsupportedPlatform {
        feature: "agent session resume",
    })
}

fn dispatch_checkpoint(cmd: CheckpointCommand) -> Result<ExitCode> {
    match cmd {
        CheckpointCommand::Create {
            api_sock,
            id,
            snapshot_type,
            snapshot_dir,
            session,
            class,
            mem_mib,
            vcpu_count,
            cpu_template,
            kernel_release,
            snapshot_format,
            json,
        } => {
            let client = FirecrackerApiClient::connect(&api_sock)?;
            let (mc_mem, mc_vcpu, mc_cpu) = machine_config_resources(&client);
            let mem_mib = mem_mib
                .or(mc_mem)
                .ok_or_else(|| BoxletError::InvalidPolicy {
                    reason: "cannot determine guest memory; pass --mem-mib".to_string(),
                })?;
            let vcpu_count = vcpu_count
                .or(mc_vcpu)
                .ok_or_else(|| BoxletError::InvalidPolicy {
                    reason: "cannot determine guest vcpus; pass --vcpu-count".to_string(),
                })?;
            let cpu_template = if cpu_template == "host" {
                mc_cpu.unwrap_or(cpu_template)
            } else {
                cpu_template
            };
            let stype = match snapshot_type.as_str() {
                "full" => SnapshotType::Full,
                "diff" => SnapshotType::Diff,
                other => {
                    return Err(BoxletError::InvalidPolicy {
                        reason: format!("unknown snapshot type '{other}'"),
                    })
                }
            };
            let store = VmSnapshotStore::new(vm_snapshot_dir(snapshot_dir))?;
            let dir = store.snapshot_dir(&id)?;
            std::fs::create_dir_all(&dir).map_err(|source| BoxletError::StateStore {
                path: dir.clone(),
                source,
            })?;
            // VMM writes payload first; only then register the manifest so a
            // failed create never leaves a manifest claiming missing payload.
            client.create_snapshot(stype, &dir)?;
            let manifest = VmSnapshotManifest {
                manifest_version: boxlet::VM_SNAPSHOT_MANIFEST_VERSION,
                snapshot_format_version: snapshot_format,
                id: id.clone(),
                parent_id: None,
                payload_source: id.clone(),
                cpu_template,
                kernel_release,
                mem_mib,
                vcpu_count,
                mem_file: Some(boxlet::MEM_FILE_NAME.to_string()),
                vmstate_file: Some(boxlet::VMSTATE_FILE_NAME.to_string()),
                snapshot_file: Some(boxlet::SNAP_FILE_NAME.to_string()),
                rootfs_digest: None,
                tap_device: None,
                block_file: None,
                vsock_socket: None,
                session,
                class,
                created_at_unix: now_unix_secs(),
            };
            store.register(&manifest)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "checkpoint={} dir={} type={}",
                    manifest.id,
                    dir.display(),
                    snapshot_type
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        CheckpointCommand::Fork {
            api_sock,
            from,
            new_id,
            no_resume,
            snapshot_dir,
            json,
        } => {
            let store = VmSnapshotStore::new(vm_snapshot_dir(snapshot_dir))?;
            let manifest = store.load(&from)?;
            let (mem, vmstate, snap) = store.resolve_payload(&from)?;
            let client = FirecrackerApiClient::connect(&api_sock)?;
            let (_, _, mc_cpu) = machine_config_resources(&client);
            check_cpu_template_compat(&manifest.cpu_template, mc_cpu.as_deref())?;
            client.load_snapshot(&snap, &mem, &vmstate, !no_resume)?;
            let child = store.fork(&from, &new_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&child)?);
            } else {
                println!(
                    "fork={} from={} payload_source={} shared={}",
                    child.id,
                    from,
                    child.payload_source,
                    child.shares_payload()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        CheckpointCommand::Restore {
            api_sock,
            id,
            as_new,
            no_resume,
            snapshot_dir,
            json,
        } => {
            let store = VmSnapshotStore::new(vm_snapshot_dir(snapshot_dir))?;
            let manifest = store.load(&id)?;
            let (mem, vmstate, snap) = store.resolve_payload(&id)?;
            let client = FirecrackerApiClient::connect(&api_sock)?;
            let (_, _, mc_cpu) = machine_config_resources(&client);
            check_cpu_template_compat(&manifest.cpu_template, mc_cpu.as_deref())?;
            client.load_snapshot(&snap, &mem, &vmstate, !no_resume)?;
            let mut registered = None;
            if let Some(new_id) = as_new {
                registered = Some(store.fork(&id, &new_id)?);
            }
            if json {
                let out = serde_json::json!({
                    "restored": id,
                    "registered_fork": registered,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                match &registered {
                    Some(m) => println!("restored={} registered_fork={}", id, m.id),
                    None => println!("restored={id}"),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        CheckpointCommand::List { snapshot_dir, json } => {
            let store = VmSnapshotStore::new(vm_snapshot_dir(snapshot_dir))?;
            let entries = store.list()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                for e in &entries {
                    let m = &e.manifest;
                    println!(
                        "{} parent={} payload={} size_bytes={} session={} class={}",
                        m.id,
                        m.parent_id.as_deref().unwrap_or("-"),
                        m.payload_source,
                        e.size_bytes,
                        m.session.as_deref().unwrap_or("-"),
                        m.class.as_deref().unwrap_or("-"),
                    );
                }
                if entries.is_empty() {
                    println!("(no vm snapshots)");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        CheckpointCommand::Gc {
            snapshot_dir,
            older_than,
            max_count,
            max_bytes,
            keep,
            class_ttl,
            orphan_grace_secs,
            dry_run,
            json,
        } => {
            let mut class_ttl_secs = std::collections::BTreeMap::new();
            for raw in &class_ttl {
                let (class, secs) =
                    raw.split_once('=')
                        .ok_or_else(|| BoxletError::InvalidPolicy {
                            reason: format!("invalid --class-ttl '{raw}' (expected CLASS=SECS)"),
                        })?;
                let secs: u64 = secs.parse().map_err(|_| BoxletError::InvalidPolicy {
                    reason: format!("invalid --class-ttl seconds '{secs}' in '{raw}'"),
                })?;
                class_ttl_secs.insert(class.to_string(), secs);
            }
            let store = VmSnapshotStore::new(vm_snapshot_dir(snapshot_dir))?;
            let report = store.gc(&VmGcOptions {
                older_than_secs: older_than,
                class_ttl_secs,
                max_count,
                max_bytes,
                keep,
                orphan_grace_secs,
                dry_run,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for id in &report.removed {
                    println!("- {id}");
                }
                for id in &report.protected {
                    println!("= {id} (protected: referenced by forks)");
                }
                for id in &report.orphans {
                    println!("o {id} (orphan payload dir)");
                }
                for id in &report.suspect {
                    println!("? {id} (suspect: unreadable manifest, kept)");
                }
                println!(
                    "gc scanned={} removed={} orphans={} protected={} suspect={} freed_bytes={} dry_run={}",
                    report.scanned,
                    report.removed.len(),
                    report.orphans.len(),
                    report.protected.len(),
                    report.suspect.len(),
                    report.freed_bytes,
                    report.dry_run
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        CheckpointCommand::Stats { snapshot_dir, json } => {
            let store = VmSnapshotStore::new(vm_snapshot_dir(snapshot_dir))?;
            let stats = store.stats()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "snapshots={} total_bytes={} shared_payload_snapshots={} shared_payload_owners={} orphan_dirs={} suspect_dirs={}",
                    stats.snapshots,
                    stats.total_bytes,
                    stats.shared_payload_snapshots,
                    stats.shared_payload_owners,
                    stats.orphan_dirs,
                    stats.suspect_dirs,
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_byte_size_handles_units_and_rejects_invalid() -> Result<()> {
        assert_eq!(parse_byte_size("128m")?, 128 * 1024 * 1024);
        assert_eq!(parse_byte_size("1G")?, 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("512kb")?, 512 * 1024);
        assert_eq!(parse_byte_size("4096")?, 4096);
        assert!(parse_byte_size("abc").is_err());
        assert!(parse_byte_size("").is_err());
        Ok(())
    }

    #[test]
    fn cpu_template_compat_fails_closed_on_mismatch() -> Result<()> {
        // Matching templates and unknown VMM templates pass.
        check_cpu_template_compat("T2", Some("T2"))?;
        check_cpu_template_compat("host", None)?;
        // A reported mismatch is a hard error — never a silent restore.
        assert!(check_cpu_template_compat("T2", Some("C3")).is_err());
        assert!(check_cpu_template_compat("host", Some("T2")).is_err());
        Ok(())
    }

    #[test]
    fn parse_egress_endpoint_handles_proto_and_rejects_invalid() -> Result<()> {
        let ep = parse_egress_endpoint("1.2.3.4:443")?;
        assert_eq!(ep.addr, "1.2.3.4");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.proto, boxlet::EgressProto::Both);

        let ep = parse_egress_endpoint("10.0.0.1:53:udp")?;
        assert_eq!(ep.proto, boxlet::EgressProto::Udp);

        let ep = parse_egress_endpoint("2001:db8::1:443:tcp")?;
        assert_eq!(ep.addr, "2001:db8::1");
        assert_eq!(ep.proto, boxlet::EgressProto::Tcp);

        assert!(parse_egress_endpoint("not-an-ip:80").is_err());
        assert!(parse_egress_endpoint("1.2.3.4:0").is_err());
        assert!(parse_egress_endpoint("1.2.3.4:notaport").is_err());
        Ok(())
    }

    #[test]
    fn egress_flags_require_mediated_network() {
        assert!(build_egress_policy(
            Some(boxlet::policy::NetworkMode::Host),
            &["example.com".to_string()],
            &[],
            None,
        )
        .is_err());
        assert!(build_egress_policy(
            Some(boxlet::policy::NetworkMode::None),
            &[],
            &["1.2.3.4:443".to_string()],
            None,
        )
        .is_err());
        // No flags + non-mediated → None.
        assert!(
            build_egress_policy(Some(boxlet::policy::NetworkMode::Host), &[], &[], None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn egress_flags_build_policy_for_mediated() -> Result<()> {
        let policy = build_egress_policy(
            Some(boxlet::policy::NetworkMode::Mediated),
            &["api.example.com".to_string(), ".pypi.org".to_string()],
            &["1.2.3.4:443:tcp".to_string()],
            None,
        )?
        .unwrap();
        assert!(policy.domain_allowed("api.example.com"));
        assert!(policy.domain_allowed("pypi.org"));
        assert!(policy.domain_allowed("files.pypi.org"));
        assert!(!policy.domain_allowed("files.pythonhosted.org"));
        assert!(!policy.domain_allowed("evilpypi.org"));
        assert_eq!(policy.allow_endpoints.len(), 1);
        // Mediated with no flags → empty (deny-all) policy.
        let empty =
            build_egress_policy(Some(boxlet::policy::NetworkMode::Mediated), &[], &[], None)?
                .unwrap();
        assert!(!empty.domain_allowed("anything.example.com"));
        Ok(())
    }

    #[test]
    fn parse_signal_handles_names_and_numbers() -> Result<()> {
        assert_eq!(parse_signal("SIGTERM")?, 15);
        assert_eq!(parse_signal("kill")?, 9);
        assert_eq!(parse_signal("9")?, 9);
        assert!(parse_signal("NOTASIG").is_err());
        Ok(())
    }

    #[test]
    fn cli_snapshot_and_diff_parse_and_execute_portably() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let rootfs_a = tmp.path().join("rootfs-a");
        let rootfs_b = tmp.path().join("rootfs-b");
        let out_dir = tmp.path().join("snapshots");

        std::fs::create_dir_all(&rootfs_a).map_err(|source| BoxletError::StateStore {
            path: rootfs_a.clone(),
            source,
        })?;
        std::fs::write(rootfs_a.join("file.txt"), b"v1\n").map_err(|source| {
            BoxletError::StateStore {
                path: rootfs_a.join("file.txt"),
                source,
            }
        })?;

        std::fs::create_dir_all(&rootfs_b).map_err(|source| BoxletError::StateStore {
            path: rootfs_b.clone(),
            source,
        })?;
        std::fs::write(rootfs_b.join("file.txt"), b"v2\n").map_err(|source| {
            BoxletError::StateStore {
                path: rootfs_b.join("file.txt"),
                source,
            }
        })?;
        std::fs::write(rootfs_b.join("added.txt"), b"new\n").map_err(|source| {
            BoxletError::StateStore {
                path: rootfs_b.join("added.txt"),
                source,
            }
        })?;

        let snap_cli = Cli::try_parse_from([
            "boxlet",
            "snapshot",
            "--rootfs",
            rootfs_a.to_str().unwrap_or_default(),
            "--out",
            out_dir.to_str().unwrap_or_default(),
            "--json",
            "snap-cli-1",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(snap_cli)?, ExitCode::SUCCESS);

        let diff_cli = Cli::try_parse_from([
            "boxlet",
            "diff",
            "--before",
            rootfs_a.to_str().unwrap_or_default(),
            "--after",
            rootfs_b.to_str().unwrap_or_default(),
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(diff_cli)?, ExitCode::SUCCESS);

        let snap_dir = out_dir.join("snap-cli-1");
        let restore_cli = Cli::try_parse_from([
            "boxlet",
            "restore",
            "--snapshot",
            snap_dir.to_str().unwrap_or_default(),
            "--target",
            rootfs_b.to_str().unwrap_or_default(),
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(restore_cli)?, ExitCode::SUCCESS);
        assert!(!rootfs_b.join("added.txt").exists());
        let restored_bytes =
            std::fs::read(rootfs_b.join("file.txt")).map_err(|source| BoxletError::StateStore {
                path: rootfs_b.join("file.txt"),
                source,
            })?;
        assert_eq!(restored_bytes, b"v1\n");
        Ok(())
    }

    #[test]
    fn cli_session_create_checkpoint_show_list_portably() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let bundle_dir = tmp.path().join("bundle");
        let rootfs = bundle_dir.join("rootfs");
        let store_dir = tmp.path().join("sessions");
        std::fs::create_dir_all(&rootfs).map_err(|source| BoxletError::StateStore {
            path: rootfs.clone(),
            source,
        })?;
        std::fs::write(rootfs.join("work.txt"), b"v1\n").map_err(|source| {
            BoxletError::StateStore {
                path: rootfs.join("work.txt"),
                source,
            }
        })?;

        let store_arg = store_dir.to_str().unwrap_or_default();
        let bundle_arg = bundle_dir.to_str().unwrap_or_default();

        let create_cli = Cli::try_parse_from([
            "boxlet",
            "session",
            "create",
            "agent-test",
            bundle_arg,
            "--name",
            "tester",
            "--store",
            store_arg,
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(create_cli)?, ExitCode::SUCCESS);
        assert!(store_dir.join("agent-test.json").exists());

        std::fs::write(rootfs.join("work.txt"), b"v2\n").map_err(|source| {
            BoxletError::StateStore {
                path: rootfs.join("work.txt"),
                source,
            }
        })?;
        let checkpoint_cli = Cli::try_parse_from([
            "boxlet",
            "session",
            "checkpoint",
            "agent-test",
            "--label",
            "baseline",
            "--store",
            store_arg,
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(checkpoint_cli)?, ExitCode::SUCCESS);
        assert!(store_dir.join("snapshots").join("agent-test-s0").is_dir());

        for args in [
            vec![
                "boxlet",
                "session",
                "show",
                "agent-test",
                "--store",
                store_arg,
            ],
            vec!["boxlet", "session", "list", "--store", store_arg],
            vec![
                "boxlet",
                "session",
                "show",
                "agent-test",
                "--store",
                store_arg,
                "--json",
            ],
        ] {
            let cli = Cli::try_parse_from(args).map_err(|err| BoxletError::InvalidPolicy {
                reason: err.to_string(),
            })?;
            assert_eq!(dispatch(cli)?, ExitCode::SUCCESS);
        }

        // Duplicate session ids are rejected.
        let dup_cli = Cli::try_parse_from([
            "boxlet",
            "session",
            "create",
            "agent-test",
            bundle_arg,
            "--store",
            store_arg,
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert!(dispatch(dup_cli).is_err());
        Ok(())
    }

    #[test]
    fn cli_init_bundle_parses_and_executes_portably() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let bundle_dir = tmp.path().join("demo-bundle");

        let init_cli = Cli::try_parse_from([
            "boxlet",
            "init-bundle",
            "--cmd",
            "echo hi",
            "--rootless",
            "--json",
            bundle_dir.to_str().unwrap_or_default(),
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;

        assert_eq!(dispatch(init_cli)?, ExitCode::SUCCESS);
        assert!(bundle_dir.join("config.json").exists());
        assert!(bundle_dir.join("rootfs").is_dir());
        let loaded_spec = boxlet::oci::load_bundle_spec(&bundle_dir)?;
        assert!(loaded_spec
            .linux()
            .as_ref()
            .and_then(|l| l.uid_mappings().as_ref())
            .is_some());
        Ok(())
    }

    #[test]
    fn cli_audit_parses_and_executes_portably() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let audit_path = tmp.path().join("audit.jsonl");
        let logger = JsonlAuditLogger::new(&audit_path);

        logger.record(boxlet::AuditEvent::ContainerCreated {
            container_id: "box-audit-1".to_string(),
            bundle: PathBuf::from("/tmp/bundle"),
        })?;
        logger.record(boxlet::AuditEvent::BranchBatchCompleted {
            branch_count: 2,
            succeeded_count: 1,
            promoted_branch_id: Some("branch-1".to_string()),
            promoted_changes: Some(3),
        })?;

        let audit_cli = Cli::try_parse_from([
            "boxlet",
            "audit",
            "--file",
            audit_path.to_str().unwrap_or_default(),
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;

        assert_eq!(dispatch(audit_cli)?, ExitCode::SUCCESS);

        let prom_cli = Cli::try_parse_from([
            "boxlet",
            "audit",
            "--file",
            audit_path.to_str().unwrap_or_default(),
            "--prometheus",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(prom_cli)?, ExitCode::SUCCESS);

        let summary = logger.summarize()?;
        assert_eq!(summary.total_records, 2);
        assert_eq!(summary.branch_batches_completed, 1);
        assert_eq!(summary.promoted_winners, vec!["branch-1".to_string()]);
        assert!(summary.chronological_valid);
        Ok(())
    }

    #[test]
    fn cli_doctor_json_parses_and_executes_portably() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let state_root = tmp.path().join("state");
        let cgroup_parent = tmp.path().join("cgroup");

        let doctor_cli = Cli::try_parse_from([
            "boxlet",
            "--root",
            state_root.to_str().unwrap_or_default(),
            "--cgroup-parent",
            cgroup_parent.to_str().unwrap_or_default(),
            "doctor",
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;

        let expected_report = run_doctor(&state_root, &cgroup_parent);
        let expected_code = if expected_report.overall_ready {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };

        assert_eq!(dispatch(doctor_cli)?, expected_code);
        assert!(!expected_report.checks.is_empty());
        Ok(())
    }

    #[test]
    fn cli_image_export_import_and_microvm_config_execute_portably() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let bundle_dir = tmp.path().join("vm-bundle");
        BundleBuilder::new()
            .with_shell_command("echo vm-ready")
            .build(&bundle_dir)?;

        let rootfs_src = bundle_dir.join("rootfs");
        std::fs::write(rootfs_src.join("etc/agent.conf"), b"mode=microvm\n").map_err(|source| {
            BoxletError::StateStore {
                path: rootfs_src.join("etc/agent.conf"),
                source,
            }
        })?;

        let tar_path = tmp.path().join("rootfs.tar");
        let export_cli = Cli::try_parse_from([
            "boxlet",
            "image-export",
            "--rootfs",
            rootfs_src.to_str().unwrap_or_default(),
            "--out",
            tar_path.to_str().unwrap_or_default(),
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(export_cli)?, ExitCode::SUCCESS);
        assert!(tar_path.is_file());

        let imported_rootfs = tmp.path().join("imported-rootfs");
        let import_cli = Cli::try_parse_from([
            "boxlet",
            "image-import",
            "--archive",
            tar_path.to_str().unwrap_or_default(),
            "--out",
            imported_rootfs.to_str().unwrap_or_default(),
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(import_cli)?, ExitCode::SUCCESS);
        let imported_conf = std::fs::read_to_string(imported_rootfs.join("etc/agent.conf"))
            .map_err(|source| BoxletError::StateStore {
                path: imported_rootfs.join("etc/agent.conf"),
                source,
            })?;
        assert_eq!(imported_conf, "mode=microvm\n");

        let fc_out = tmp.path().join("firecracker.json");
        let fc_cli = Cli::try_parse_from([
            "boxlet",
            "microvm-config",
            "--driver",
            "firecracker",
            "--id",
            "vm-test-1",
            "--mem-mib",
            "256",
            "--vcpus",
            "2",
            "--out",
            fc_out.to_str().unwrap_or_default(),
            bundle_dir.to_str().unwrap_or_default(),
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(fc_cli)?, ExitCode::SUCCESS);
        assert!(fc_out.is_file());

        let lk_out = tmp.path().join("libkrun.json");
        let lk_cli = Cli::try_parse_from([
            "boxlet",
            "microvm-config",
            "--driver",
            "libkrun",
            "--id",
            "vm-test-2",
            "--out",
            lk_out.to_str().unwrap_or_default(),
            bundle_dir.to_str().unwrap_or_default(),
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(lk_cli)?, ExitCode::SUCCESS);
        assert!(lk_out.is_file());

        let layer_upper = tmp.path().join("upper-layer");
        std::fs::create_dir_all(layer_upper.join("etc")).map_err(|source| {
            BoxletError::StateStore {
                path: layer_upper.join("etc"),
                source,
            }
        })?;
        std::fs::write(layer_upper.join("etc/upper.conf"), b"upper=1\n").map_err(|source| {
            BoxletError::StateStore {
                path: layer_upper.join("etc/upper.conf"),
                source,
            }
        })?;

        let oci_layout_dir = tmp.path().join("oci-layout-out");
        let pack_cli = Cli::try_parse_from([
            "boxlet",
            "image-pack",
            "--rootfs",
            rootfs_src.to_str().unwrap_or_default(),
            "--layer",
            layer_upper.to_str().unwrap_or_default(),
            "--out",
            oci_layout_dir.to_str().unwrap_or_default(),
            "--tag",
            "v7-test",
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(pack_cli)?, ExitCode::SUCCESS);
        assert!(oci_layout_dir.join("oci-layout").is_file());
        assert!(oci_layout_dir.join("index.json").is_file());

        let unpacked_rootfs = tmp.path().join("unpacked-rootfs");
        let unpack_cli = Cli::try_parse_from([
            "boxlet",
            "image-unpack",
            "--layout",
            oci_layout_dir.to_str().unwrap_or_default(),
            "--out",
            unpacked_rootfs.to_str().unwrap_or_default(),
            "--json",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(unpack_cli)?, ExitCode::SUCCESS);
        assert!(unpacked_rootfs.join("etc/agent.conf").is_file());
        assert!(unpacked_rootfs.join("etc/upper.conf").is_file());

        let run_parse = Cli::try_parse_from([
            "boxlet",
            "run",
            "--io-max",
            "8:0 rbps=10485760 wbps=5242880",
            "--io-max",
            "259:0 wiops=1000",
            "--nofile",
            "2048",
            bundle_dir.to_str().unwrap_or_default(),
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert!(
            matches!(run_parse.command, Commands::Run { io_max, nofile: Some(2048), .. } if io_max.len() == 2)
        );

        let bench_parse = Cli::try_parse_from([
            "boxlet",
            "bench",
            "--iterations",
            "4",
            "--warmup",
            "1",
            "--branches",
            "3",
            "--markdown",
            bundle_dir.to_str().unwrap_or_default(),
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert!(matches!(
            bench_parse.command,
            Commands::Bench {
                iterations: 4,
                warmup: 1,
                branches: 3,
                markdown: true,
                json: false,
                ..
            }
        ));

        Ok(())
    }

    #[test]
    fn cli_seccomp_export_writes_valid_oci_seccomp_profile() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let seccomp_path = tmp.path().join("nested/seccomp.json");

        let export_cli = Cli::try_parse_from([
            "boxlet",
            "seccomp-export",
            "--out",
            seccomp_path.to_str().unwrap_or_default(),
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert_eq!(dispatch(export_cli)?, ExitCode::SUCCESS);
        assert!(seccomp_path.is_file());

        let loaded = boxlet::load_seccomp_profile(&seccomp_path)?;
        assert!(loaded.syscalls().as_ref().is_some_and(|s| !s.is_empty()));

        let run_cli = Cli::try_parse_from([
            "boxlet",
            "run",
            "--mount",
            "/host/data:/workspace/data:ro",
            "--mount",
            "/host/cache:/workspace/cache:rw",
            "--seccomp-profile",
            seccomp_path.to_str().unwrap_or_default(),
            tmp.path().to_str().unwrap_or_default(),
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert!(matches!(
            run_cli.command,
            Commands::Run {
                mounts,
                seccomp_profile: Some(_),
                ..
            } if mounts.len() == 2
        ));

        Ok(())
    }

    #[test]
    fn cli_run_parses_template_flag() -> Result<()> {
        let run_cli = Cli::try_parse_from([
            "boxlet",
            "run",
            "--template",
            "/tmp/my-template.json",
            "/tmp/bundle",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;
        assert!(matches!(
            run_cli.command,
            Commands::Run {
                template: Some(_),
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn cli_run_and_branch_run_parse_tmpfs_and_process_overrides() -> Result<()> {
        let run_cli = Cli::try_parse_from([
            "boxlet",
            "run",
            "--tmpfs",
            "/tmp:size=16m",
            "-e",
            "AGENT_MODE=verify",
            "--cwd",
            "/tmp",
            "--cmd",
            "echo ok",
            "/tmp/bundle",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;

        match run_cli.command {
            Commands::Run {
                tmpfs_mounts,
                cmd,
                envs,
                cwd,
                bundle,
                ..
            } => {
                assert_eq!(tmpfs_mounts, vec!["/tmp:size=16m".to_string()]);
                assert_eq!(cmd.as_deref(), Some("echo ok"));
                assert_eq!(envs, vec!["AGENT_MODE=verify".to_string()]);
                assert_eq!(cwd.as_deref(), Some("/tmp"));
                assert_eq!(bundle, PathBuf::from("/tmp/bundle"));
                let parsed_tmpfs: boxlet::TmpfsMountSpec = tmpfs_mounts[0].parse()?;
                assert_eq!(parsed_tmpfs.destination, PathBuf::from("/tmp"));
                assert_eq!(parsed_tmpfs.size_bytes, 16 * 1024 * 1024);
                assert_eq!(parsed_tmpfs.mode, 0o1777);
                assert!(parsed_tmpfs.noexec);
            }
            other => {
                return Err(BoxletError::InvalidPolicy {
                    reason: format!("expected Commands::Run, got {other:?}"),
                });
            }
        }

        let branch_cli = Cli::try_parse_from([
            "boxlet",
            "branch-run",
            "--cmd",
            "echo branch-1",
            "--tmpfs",
            "/run:size=8m,mode=0755,exec",
            "--env",
            "BRANCH_ENV=1",
            "--cwd",
            "/workspace",
            "/tmp/bundle",
        ])
        .map_err(|err| BoxletError::InvalidPolicy {
            reason: err.to_string(),
        })?;

        match branch_cli.command {
            Commands::BranchRun {
                cmds,
                tmpfs_mounts,
                envs,
                cwd,
                ..
            } => {
                assert_eq!(cmds, vec!["echo branch-1".to_string()]);
                assert_eq!(
                    tmpfs_mounts,
                    vec!["/run:size=8m,mode=0755,exec".to_string()]
                );
                assert_eq!(envs, vec!["BRANCH_ENV=1".to_string()]);
                assert_eq!(cwd.as_deref(), Some("/workspace"));
                let parsed_tmpfs: boxlet::TmpfsMountSpec = tmpfs_mounts[0].parse()?;
                assert_eq!(parsed_tmpfs.destination, PathBuf::from("/run"));
                assert_eq!(parsed_tmpfs.size_bytes, 8 * 1024 * 1024);
                assert_eq!(parsed_tmpfs.mode, 0o755);
                assert!(!parsed_tmpfs.noexec);
            }
            other => {
                return Err(BoxletError::InvalidPolicy {
                    reason: format!("expected Commands::BranchRun, got {other:?}"),
                });
            }
        }

        Ok(())
    }
}
