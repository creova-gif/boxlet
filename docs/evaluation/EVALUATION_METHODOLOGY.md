# boxlet — Competitive Benchmarking & Evaluation Methodology

**Repository:** `boxlet`

## 1. Comparison Baselines

Every claim is benchmarked where applicable against:

1. **runc / youki plain containers** — the local baseline for boot time, density, and isolation probes.
2. **Cloud sandbox APIs** (E2B, Modal, Fly Machines, provider sandbox SKUs) — for cold-start and per-run cost; clearly labeled as network-dependent comparisons.
3. **gVisor / Kata Containers** — for isolation-strength comparisons on the probe suite.
4. **Previous boxlet versions** — regression gating on every release.

## 2. Core Metrics

- **Isolation probe pass rate** — fraction of the versioned probe corpus (`src/isolation.rs`, ADR-019) that fails to escape; the headline security metric.
- **Cold boot / warm boot / snapshot-restore latency** — p50/p95 on identical KVM hardware, via `src/bench.rs`.
- **Concurrent density** — max simultaneous microVMs per host at acceptable latency.
- **Egress mediation coverage** — fraction of probe network paths (TCP/UDP/ICMP/DNS) provably mediated; zero unmediated bypass.
- **Receipt verifiability** — 100% of runs produce a receipt that verifies offline; audit chain tamper detection demonstrated.
- **Cost per isolated run** — infra amortization + operator time, for unit-economics modeling.

## 3. Environment Tiers (mandatory tagging)

All results MUST be tagged: `synthetic` | `laboratory` | `pilot` | `production`.

- `synthetic` — stubbed/mock engine runs (current state on macOS dev machines).
- `laboratory` — real KVM hardware, controlled workloads.
- `pilot` — design-partner workloads.
- `production` — paying customer traffic.

Never present a lower tier as evidence for a higher one. Current published-state: everything is `synthetic` until the KVM CI runner lands.

## 4. Reporting Rules

- Benchmarks live in `src/bench.rs` / `src/eval.rs` outputs and are versioned with the code that produced them.
- Every published number links to the exact commit, hardware spec, and kernel version.
- Negative results are recorded, not hidden — the probe corpus grows from failures.
