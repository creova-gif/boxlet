# boxlet — Defensibility Roadmap

Phases follow `docs/unblock-runbook.md` — KVM/Linux verification gates nearly
everything below. Do not skip ahead: unverified claims violate the moat policy.

## Phase 0 — Unblock verification (current blocker)

- Connect KVM-capable CI runner (org runner-group/billing issue, not just Ubicloud).
- Run `firecracker-spike`, `linux-integration`, isolation probes, and `bench`
  on real hardware.
- **Moat effect:** process-power M2→M3, brand-trust M2→M3, scale-economies M1→M2.

## Phase 1 — Verified core (post-KVM)

- Rootless mediated networking on Linux; M2c hardening; snapshot GC.
- Publish first benchmark numbers (boot, restore, density, probe pass rate).
- **Moat effect:** first honest M3 evidence; replication challenge becomes
  meaningful because claims are measured, not asserted.

## Phase 2 — Ecosystem seeds

- Public template set + signing/rotation policy; community probe contributions.
- Python/TS SDK polish; `boxlet serve` multi-tenant hardening.
- **Moat effect:** proprietary-resources M1→M2, switching-costs M1→M2.

## Phase 3 — Commercial validation

- Sovereign/self-hosted deployment guide; design-partner interviews
  (regulated pipelines, CI sandboxing, untrusted-code execution).
- Open-core boundary decision: managed registry, hosted control plane,
  enterprise policy packs — only after demand is demonstrated.
- **Moat effect:** counter-positioning and brand-trust toward M4.

## Phase 4 — Compounding (M5+)

- Template/audit ecosystem metrics; probe corpus growth from field escapes.
- Transparency anchoring for receipts; potential registry network effects.
- **Explicitly deferred:** marketplace/community features until demand exists.
