# ADR-020: Signed Execution Templates

- **Status:** Accepted (implemented)
- **Date:** 2026-12-02
- **Context:** The platform directive calls for a reusable ecosystem of
  **signed execution templates** — reproducible sandbox environments that
  can be shared, verified, and run identically across machines. ADR-017
  already provides ed25519 keys (`boxlet attest keygen`), canonical-JSON
  signing, and `key_id = ed25519:<sha256-fingerprint>`; OCI digest
  canonicalization exists in `image.rs`/`registry.rs` (ADR-016).

## Decision

A **template** is a `boxlet-template/v1` JSON document binding:

- `bundle.config_sha256` — SHA-256 of the bundle `config.json` bytes;
- `bundle.rootfs_manifest_sha256` — SHA-256 over the sorted
  `(relative_path, file_sha256)` manifest of every regular file in
  `rootfs/` (deterministic, content-addressed; symlinks record their
  target string);
- optional `policy` — an `ExecutionPolicy` applied at run time;
- `signature` — ed25519 over the canonical template bytes (same
  canonicalization discipline as `boxlet-receipt/v1`).

Templates are *descriptors*, not payloads: the template proves what a
bundle **must** contain; `template verify --bundle <dir>` re-hashes the
local bundle and fails on any drift. Distribution of the rootfs itself
uses the existing OCI layout (`boxlet image pack` / `boxlet pull`,
ADR-016) — templates compose with, not replace, image transport.

### Commands

- `boxlet template pack <bundle> --name <n> [-o file] [--policy file.json]`
  — emits an unsigned template JSON.
- `boxlet template sign <template.json>` — signs in place using the local
  `BoxletKey` (`$BOXLET_HOME/keys`); errors actionably when no key exists.
- `boxlet template verify <template.json> [--bundle <dir>] [--key-fingerprint <id>]`
  — verifies signature, canonical digest, and (with `--bundle`) recomputes
  the bundle manifest. Reports per-check pass/fail like `verify --explain`.

### Trust model

Same as receipts: the signature covers canonical bytes; `key_id` pins the
signer fingerprint; verification without `--bundle` proves integrity of
the *declaration*, with `--bundle` proving the *content*. No key = no
signature = verify reports `signature.missing` (unsigned templates are
valid artifacts, just unverified — matching OCI's unsigned-manifest model).

## Consequences

- Templates are small, diffable, and CI-friendly; rootfs payloads stay in
  OCI layouts where dedup/layering already exists.
- `rootfs_manifest_sha256` hashing is O(files) — fine for verification,
  not a hot path; large images should verify once at pull/admission.
- `boxlet run --template <file> <bundle>` (implemented): verifies the
  template signature and live bundle binding before executing; failed
  verification aborts the run (`policy_invalid`). The template's embedded
  policy is the base and explicit CLI flags override it field-wise;
  unsigned templates run with a stderr warning (OCI unsigned-manifest
  model). `boxlet template-compose --base <b> --delta <d> -o <out>`
  (implemented) layers a delta template over a base: the delta supplies
  name/bundle binding, `policy` merges field-wise via `merge_policies`
  (delta wins per-field, base fills unset), annotations merge (delta
  wins), and the output records `boxlet.base_template_sha256` provenance.
  Both inputs are signature-verified before composing — a tampered signed
  input aborts — and the composed artifact is unsigned pending
  `template-sign`. `boxlet template-index <dir> [-o index.json]`
  (implemented) emits a `boxlet-template-index/v1` manifest over a
  template directory — per-file sha256, parse/verify status, `key_id`,
  and failed check names — completing the registry/distribution story:
  publish a directory + index, consumers verify entries before use.
