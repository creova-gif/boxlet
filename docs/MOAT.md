# Moat & Defensibility Blueprint — boxlet

boxlet is an OCI-compatible sandbox runtime: it runs untrusted container
workloads inside Firecracker microVMs with digest-pinned images, signed
execution templates, mediated egress, snapshot/restore, tamper-evident
execution receipts, and Python/TypeScript SDKs.

## 1. Primary Structural Moat

**Verifiable, isolated execution for untrusted code.** The defensible core is
the combination of microVM isolation + deterministic policy enforcement +
cryptographic audit receipts — not any single component (Firecracker, OCI,
nftables are all commoditized). A competitor can clone the CLI in a week;
reproducing the *verified* isolation guarantees, the receipt/audit chain, the
signed-template supply chain, and the isolation probe suite is a multi-month
effort, and matching their correctness under adversarial workloads is harder
still.

## 2. Why This Is Not a Thin Wrapper

- Execution is mediated end-to-end: OCI digest resolution (`sha256:` scheme,
  ADR-016), policy checks (`src/policy.rs`), guest-agent contract (ADR-014),
  mediated networking with egress proxy/ingress (ADR-018), and signed
  templates (ADR-020) — each an ADR-documented decision, not glue code.
- Every run produces a verifiable execution receipt chained into an audit log
  (ADR-017). Generic sandbox wrappers (plain containers, `nsjail`, cloud
  sandboxes) do not emit tamper-evident per-run evidence.
- The isolation probe suite (ADR-019) is a versioned, reproducible security
  test corpus — the kind of asset that compounds as real-world escapes and
  edge cases are added.

## 3. Compounding Assets (honest status)

| Asset | Status | Compounds via |
| :--- | :--- | :--- |
| Isolation probe suite (`src/isolation.rs`, ADR-019) | Implemented, unit-tested; live-VM runs KVM-gated | Each discovered escape/edge case becomes a permanent regression probe |
| Execution receipts + audit chain (ADR-017) | Implemented | Longer chains → stronger tamper-evidence story for regulated buyers |
| Signed execution templates (ADR-020) | Implemented (sign/verify) | Template ecosystem → switching cost + network effects |
| SDKs (Python + TS) | Implemented incl. compose/index/gc helpers | Developer adoption → integration lock-in |
| Benchmark/eval harness (`src/bench.rs`, `src/eval.rs`) | Implemented | Reproducible numbers are the brand-trust moat |

## 4. Open-Core vs. Commercial Boundary

License: Apache-2.0 core. Candidate commercial surface (not yet built, do not
claim): managed template registry/hosting, hosted `boxlet serve` control plane,
enterprise policy packs, SLA-backed audit anchoring. The OSS core must remain
fully functional standalone — no telemetry phone-home, no crippled features.

## 5. Milestones (aligned to `docs/unblock-runbook.md`)

- **Now → KVM unblocked:** connect CI runner, run `firecracker-spike` +
  `linux-integration` + isolation probes on real hardware → this is the M2→M3
  gate for process power and brand trust.
- **Next:** rootless mediated networking on Linux, M2c hardening, snapshot GC,
  benchmark suite producing published numbers.
- **Later:** template registry, design partners, commercial packaging.
  No customer-facing claims until real benchmarks exist.

## Seven-Moat Evaluation & Maturity Audit (M0–M6)

| Moat Category | Role | Current Gate | Defensibility Hypothesis & Evidence Required to Advance |
| :--- | :--- | :--- | :--- |
| **1. Process Power** | Primary | `M2` | End-to-end mediated execution (digest-pinned OCI → policy → microVM → receipts) with deterministic failure semantics. Advance to `M3` by running the isolation probe suite + benchmarks on KVM Linux CI. |
| **2. Proprietary Resources** | Secondary | `M1` | Isolation probe corpus, signed template formats, and receipt schemas are original, versioned assets. Advance via probe-suite growth from real deployments and a template corpus with provenance. |
| **3. Switching Costs** | Secondary | `M1` | Earned via template libraries, snapshot workflows, audit history, SDK integrations — with full portability (OCI-standard images, exportable receipts). Never data hostage. |
| **4. Counter-Positioning** | Supporting | `M1` | Local-first, self-hostable, Apache-2.0 runtime vs. cloud-only sandbox APIs and seat-priced dev tools. Incumbents (E2B, Modal, cloud sandbox offerings) cannot go fully local/Sovereign without breaking their hosted economics. Validate with design partners. |
| **5. Brand Trust** | Primary | `M2` | `docs/THREAT_MODEL.md`, ADR-documented security boundaries, verifiable receipts, honest benchmark reporting. Advance via independent review + published probe results. |
| **6. Network Effects** | Conditional | `M0` | Only activates if a signed-template ecosystem or shared probe corpus becomes multi-party. Do not build marketplace features prematurely. |
| **7. Scale Economies** | Supporting | `M1` | MicroVM density, snapshot/restore speed, digest-layer caching → lower cost per isolated run. Needs real measurements on KVM hardware first. |

Machine-readable detail: `docs/strategy/moat_register.yaml`.
