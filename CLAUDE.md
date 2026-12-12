# CLAUDE.md — Agent Operating Rules (`boxlet`)

This repository follows the permanent **Moat-Driven Product Engineering Directive** documented in `AGENTS.md`.

## Required Reading Before Editing
1. `AGENTS.md` — Repo invariants, boundaries, and verification commands.
2. `docs/MOAT.md` & `docs/strategy/moat_register.yaml` — Active competitive moats and honest `M0–M6` maturity gates.
3. `docs/THREAT_MODEL.md` & `SECURITY.md` — Security, privacy, and data-portability constraints.
4. `TODOS.md` & `docs/unblock-runbook.md` — Current scope, phased checklist, and KVM/Linux-gated work.

## Non-Negotiable Rules
- Build product functionality and competitive defensibility simultaneously.
- Never inflate moat maturity gates (`M0–M6`) without reproducible verification evidence.
- Preserve standalone architectural independence and data portability.
- Never silently weaken tests, skip verification gates, or leak secrets/PII.
- Update `docs/strategy/moat_register.yaml` and `TODOS.md` when milestones advance.
