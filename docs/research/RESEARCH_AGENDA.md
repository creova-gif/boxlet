# boxlet — Research Agenda & IP Provenance

**Repository:** `boxlet`
**Focus:** Verifiable, local-first isolation for untrusted OCI workloads — Firecracker microVMs, mediated networking, signed execution templates, and tamper-evident execution receipts.

## 1. Core Research Questions

1. **Isolation verification:** How do we prove — reproducibly, not by assertion — that boxlet's mediated execution path (policy → microVM → egress proxy → receipts) resists known VM-escape and container-breakout classes? What does the probe suite need to cover that published CVE suites miss?
2. **Snapshot/restore determinism:** Under what workloads do Firecracker snapshots produce bit-identical or semantically identical resumes? Where do memory-dirty page tracking and vsock state introduce nondeterminism that breaks audit replay?
3. **Mediated networking completeness:** Can rootless egress mediation (nftables + proxy) cover UDP, ICMP, and DNS tunneling without kernel bypass? What covert channels remain between guest and host?
4. **Receipt integrity at scale:** What anchoring (hash chain → external transparency log / signed checkpoints) makes the audit chain practically tamper-evident for a hostile host operator?
5. **Cost per isolated run:** What is the minimum overhead (boot, snapshot restore, image pull with digest caching) vs. runc and vs. cloud sandbox APIs, measured on identical KVM hardware?

## 2. Experimental Discipline

- Review prior art (Firecracker docs, gVisor, Kata, cloud-hypervisor, published VM-escape research) before claiming novelty — never reinvent standard cryptography or VMM protocols.
- Record every hypothesis, baseline, dataset version, and negative finding before drawing conclusions.
- Clearly separate `synthetic`, `laboratory`, `pilot`, and `production` measurement tiers — synthetic numbers never get presented as production proof.
- All live-VM experiments are gated on the KVM/Linux CI runner tracked in `docs/unblock-runbook.md`; until then, results are stub-verified only and must be labeled as such.

## 3. IP & Data Rights Provenance

- All dependencies are Apache-2.0/MIT-licensed Rust crates; run `cargo audit` per release (see AGENTS.md).
- The isolation probe corpus, signed-template spec, and receipt schema are original work product of this repo.
- No customer data is collected by the runtime itself; any future telemetry or template submissions require explicit opt-in and documented data rights.
- Open-core boundary: core runtime stays Apache-2.0 and fully functional; commercial extensions (if any) must be additive, never crippling the OSS path.
