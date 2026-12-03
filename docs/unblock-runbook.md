# Unblock Runbook — KVM/Linux-Gated Work

Everything in this document is **blocked on a single external dependency**:
a KVM-capable Linux runner for `creova-gif/boxlet`. All code below compiles,
passes clippy/tests on macOS, and is unit-tested where testable — but has
**never executed** against a real kernel, netns, nftables, or `/dev/kvm`.

## Step 0 — Prerequisite (manual, not code)

Connect **Ubicloud GitHub Runners** to the `creova-gif/boxlet` repository
(Ubicloud console → GitHub Runners → authorize org/repo). This is a
console/billing action, not a code change. `firecracker-spike` in
`.github/workflows/ci.yml` is already queued on `runs-on: ubicloud-standard-8`.

Verify: `gh run list --workflow ci.yml` shows `firecracker-spike` moving off
`queued` once the runner registers.

## Step 1 — Drain `firecracker-spike` (ADR-014 validation)

First real `/dev/kvm` execution. The job self-skips if `/dev/kvm` is absent;
a pass means the Firecracker API smoke test and `fc_e2e` guest-agent run
succeeded.

- Check: `gh run view --log` for the `Firecracker end-to-end run() test` step.
- On failure, the likely culprits are the Kata `vmlinux` member path in the
  tarball and `vhost_vsock` module availability — both are CI-environment
  issues, not runtime bugs.
- If the kernel member check fails: `tar --zstd -tf` the kata-static tarball
  locally and adjust the `KERNEL_MEMBER` grep in `ci.yml`.

## Step 2 — `linux-integration` live validation (ADR-018 M2a/M2b/M2d)

`linux-integration` runs `scripts/demo-v1.sh` on `ubuntu-latest` — the first
privileged execution of the OCI backend (`CLONE_NEW*` namespaces, cgroups v2,
seccomp) **and** the mediated-networking path (`boxlet0` proxy netns,
per-sandbox veth/nftables tproxy, transparent TCP proxy, UDP relay, DNS
bridge, credential broker).

- Requires on the runner: `iproute2`, `nftables`, `nsenter` — verify with
  `boxlet doctor` (the `mediated_networking` check added for exactly this).
- On failure, debug order: `ip netns list` → `nft list ruleset` inside the
  sandbox netns → `boxlet __proxy` stderr → `AuditEvent::EgressDenied` records.
- `tproxy.rs`/`netmediated.rs` have never run; expect at least one round of
  real-kernel fixes (SO_ORIGINAL_DST recovery, nft tproxy syntax, vsock
  assumptions).

## Step 3 — M2c: MicroVmBackend tap wiring (ADR-018 §8)

Firecracker VMs need a per-VM tap device on a dedicated subnet plus the
vsock metadata/credential channel. Design is pinned in ADR-018; implementation
is Linux+KVM-only by definition.

- Scope: tap creation per VM, subnet allocation, guest IP config via vsock
  metadata, port-forward path mirroring the M2d serve-ingress model.
- Depends on Step 1 (working `MicroVmBackend` run path).

## Step 4 — Rootless mediated networking (ADR-018 addendum)

The privileged path needs `CAP_NET_ADMIN`/`CAP_SYS_ADMIN` on the **init
netns** (`ip netns`, `ip link`, `sysctl`, `nsenter`) — userspace-only
unprivileged netns creation is impossible. The design (pinned in ADR-018):
supervisor userns `U_b` → descendant guest userns → unchanged per-sandbox
machinery → pasta/slirp4netns uplink → ingress fail-closed.

- Validate the userns nesting assumptions on a real kernel first —
  `unshare -Urm` semantics differ subtly across kernel versions.
- Testable only on Linux; unit tests can cover policy/decision logic but
  not the namespace plumbing.

## Step 5 — Real benchmark + eval numbers (directive #6)

`boxlet bench` (startup latency p50/p95/p99) and `boxlet security` (7-probe
isolation suite + recovery scenario) now run meaningfully on Linux:

- `bench` on `ubuntu-latest` or the KVM runner → first real cross-platform
  numbers; record in README milestone table.
- `security` on a privileged host → first live probe results; the suite
  honestly reports `skip`/`inconclusive` rather than false passes.
- Cost model (`boxlet cost`) can then be sanity-checked against measured
  peak memory.

## Step 6 — Snapshot GC follow-ons (TODOS.md)

`gc_snapshots` shipped with TTL/count/bytes passes. Remaining, all
Linux-relevant:

- **FC fork refcounting** — snapshot forks shared by live VMs must not be
  collected (needs MicroVmBackend liveness signal from Step 3).
- **Per-class retention** — different TTL/count policies per snapshot class.
- **Store-size metrics** — expose total bytes/snapshot count for dashboards.

## Step 7 — CRIU spike (snapshot fidelity)

Evaluate CRIU for memory-inclusive snapshots vs. the current
workspace-snapshot model. Research spike only; decision goes in a new ADR.

## Order rationale

Steps 1–2 are pure validation of already-merged code — do them first and
expect fixes. Step 3 unblocks Step 4's design assumptions and Step 6's
refcounting. Step 5 can happen any time after Step 2. Nothing here changes
the public API surface; SDKs and CLI are stable.
