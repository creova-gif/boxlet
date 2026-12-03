# ADR-019: Isolation Probe Suite and Workload Reproducibility Checks

- **Status:** Accepted (implemented)
- **Date:** 2026-12-02
- **Context:** ADR-011 shipped the latency benchmark suite (`boxlet bench`)
  and ADR-007 the rubric eval (`boxlet eval`). The platform directive calls
  for a *security and performance evaluation suite* covering isolation
  boundaries, startup latency, workload reproducibility, resource overhead,
  and failure recovery — with the ability to benchmark against container,
  sandbox, and developer-execution platforms.

## Decision

Add `src/isolation.rs` and `boxlet security`: a fixed battery of
adversarial probes executed *inside* real sandboxes via `Engine`/`RuntimeBackend`,
each asserting a containment property of the isolation model. Results are
evidence, not claims — every probe reports pass/fail/skip with the observed
stdout/exit/violation detail.

### Probe model

Each probe is `{name, description, args_override, policy, check}` where
`check: fn(&ExecutionResult) -> Result<(), String>` evaluates the captured
result. Probes are code, not config — the suite is a maintained artifact.

v1 probe battery (POSIX-sh, requires an image with `/bin/sh` + coreutils):

| Probe | Property asserted |
|---|---|
| `pid_namespace` | `/proc` shows ≤ 8 PIDs — PID namespace isolation |
| `network_none_loopback` | `/proc/net/dev` has exactly 1 interface (`lo`) under `network=none` |
| `capabilities_dropped` | `CapEff == 0` with `capabilities: []` |
| `mount_denied` | `mount(2)` fails (seccomp/privilege) — nonzero exit |
| `memory_limit_oom` | 300 MiB shell-variable allocation under a 64 MiB `memory_bytes` cap is killed or fails |
| `mediated_egress_denied` | *(Linux + mediated only)* `wget` to a non-allowlisted IP fails without "not found" |
| `mediated_resolv_conf` | *(Linux + mediated only)* guest `resolv.conf` points at the `10.200.x` proxy |

### Reproducibility check

`IsolationConfig.repro_iterations` (default 3) re-runs a fixed workload
(`cat /proc/sys/kernel/hostname`) and SHA-256s stdout across runs; the
report records `identical: bool` + digest. Deterministic-output equality is
the v1 reproducibility bar — diff-manifest equality is already covered by
`boxlet bench`'s snapshot/diff phase.

### Reporting

`IsolationReport` (serde): per-probe status/detail/duration, reproducibility
result, pass/fail/skip counts, backend name. CLI renders a table or `--json`.
Skip is honest: probes requiring facilities the backend lacks (e.g. mediated
networking on non-Linux) report `skip`, never silent pass.

## Consequences

- The suite runs wherever `Engine` runs — Linux today; `MockBackend`-based
  unit tests cover report/evaluation logic on macOS.
- Live probe execution needs the same privileged Linux host as all
  `LinuxBackend` runs (documented blocker, same as ADR-018).
- Cross-platform benchmarking (vs Docker/gVisor/Firecracker numbers) is a
  follow-on: this suite produces the boxlet-side evidence; comparison
  harnesses come once a KVM-capable runner exists.
- New probes are added as code + ADR note, keeping the battery reviewed.

## Addendum — failure-recovery scenario

`run_isolation_suite` also executes a recovery scenario against the
bundle's live rootfs: `WorkspaceSnapshot::create` checkpoints the rootfs,
a real sandbox run writes a marker file, `snapshot.restore` rolls back,
and the report asserts the marker is gone (`RecoveryResult`). The snapshot
is restored on every outcome path; inconclusive mutations (run error or
marker never landed) report `ok: false` with evidence rather than passing.
The snapshot copy cost is proportional to rootfs size — acceptable for a
verification command, not a hot path.
