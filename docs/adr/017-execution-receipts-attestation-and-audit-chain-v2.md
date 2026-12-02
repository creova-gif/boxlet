# ADR-017: Execution Receipts, ed25519 Attestation, and Audit Chain v2

- **Status:** Accepted
- **Owner:** Justin Mafie
- **Depends on:** ADR-005/009 (audit trail + hash chaining), ADR-015 (serve contract), ADR-016 (sha256 digests), design doc `docs/designs/boxlet-v11-platform.md` (M1 receipts)

## Context

M1 requires a provenance artifact that any consumer (SmallCloud Go daemon,
Keelway Python client, CI) can verify **offline** — no boxlet state, no
network, no PKI. The design doc fixes the shape: `boxlet-receipt/v1`, an
in-toto-wrapped, ed25519-signed, self-contained receipt binding image digest,
input digest, resolved policy, backend identity, usage, output/diff digests,
eval result, and promotion decision; plus periodic external chain
checkpoints for anti-rollback. This ADR pins the schema, signing, key
management, and the audit-chain v2 upgrade.

## Decisions

### 1. Receipt schema — `boxlet-receipt/v1`

A receipt is a single JSON document:

```json
{
  "schema": "boxlet-receipt/v1",
  "receipt_id": "rcpt_<unix_ms_hex>-<seq_hex>",
  "issued_at_unix_ms": 1735689600000,
  "bindings": {
    "container_id": "cell-01J...",
    "backend": "linux-cgroup-v2",
    "image_digest": "sha256:<hex>|null",
    "input_digest": "sha256:<hex>",
    "policy_digest": "sha256:<hex>",
    "spec_digest": "sha256:<hex>",
    "stdout_digest": "sha256:<hex>",
    "stderr_digest": "sha256:<hex>",
    "stdout_truncated": false,
    "stderr_truncated": false,
    "diff_manifest_digest": "sha256:<hex>|null"
  },
  "result": {
    "exit_code": 0,
    "duration_ms": 1234,
    "memory_peak_bytes": null,
    "cpu_usage_usec": null,
    "violations": { "...": "..." },
    "cleanup": "..."
  },
  "eval": null,
  "audit": {
    "ledger_head_sha256": "<hex>|null",
    "ledger_seq": 42,
    "checkpoint": { "...signed checkpoint...": "..." }
  },
  "signature": {
    "alg": "ed25519",
    "key_id": "ed25519:<fp16>",
    "public_key": "<hex>",
    "sig": "<hex>"
  }
}
```

- **Digests** are `sha256:` + lowercase hex per ADR-016. `input_digest` covers
  the canonical `{args, env, cwd}` process tuple from the resolved spec;
  `policy_digest` covers canonical `ExecutionPolicy` JSON; `spec_digest`
  covers the resolved `ResolvedRunSpec` canonical JSON; `image_digest` is the
  bundle `config.json` sha256 (or the OCI manifest digest when the bundle was
  produced by `boxlet pull --unpack`). `null` is honest absence, never a
  fabricated value.
- **Canonical bytes** for signing: `serde_json::to_vec` of the receipt with
  `signature` set to `null`. JSON object key order is struct-declaration
  order (serde), so canonicalization is deterministic without a JCS
  implementation. Signing covers everything except the signature block.
- **`signature` is optional on disk**: `Engine::run` writes an *unsigned*
  receipt body (signature `null`) to `<state_root>/receipts/`; `boxlet attest`
  produces the signed artifact. Unsigned receipts are evidence, not proof.

### 2. Signing — ed25519, no PKI

- `boxlet attest keygen` generates an ed25519 keypair under
  `$BOXLET_HOME/keys/` (`BOXLET_HOME` default `~/.boxlet`): `signing.key`
  (32-byte seed, mode `0600`, no symlink) and `signing.pub` (hex public key).
- `key_id` = `ed25519:` + first 16 hex chars of `SHA-256(public_key_bytes)`.
  Consumers pin trusted `key_id`/fingerprints; verification never fetches
  keys. Signature = ed25519 over canonical receipt bytes, hex-encoded.
- `boxlet verify <receipt>` checks: schema tag, canonical re-serialization
  stability, ed25519 signature against the embedded public key (or a
  `--key-fingerprint`-pinned key from the local keystore), and audit-head
  consistency when `--ledger`/`--checkpoint` is supplied.

### 3. Audit chain v2 — dual-hash records

`AuditRecord` gains optional fields (serde-defaulted, so v1 ledgers parse
unchanged):

- `chain_version: u8` — absent ⇒ 1 (FNV-1a only); new records write `2`.
- `prev_hash_sha256: Option<String>`, `record_hash_sha256: Option<String>`.

v2 `record_hash_sha256` = `SHA-256(seq_le || prev_hash_sha256_bytes ||
timestamp_le || canonical_event_json)`. The **bridge rule**: the first v2
record appended to a ledger whose tail is a v1 record sets
`prev_hash_sha256 = SHA-256(canonical_json(prev_record))` — the previous
record's full serialized form. Thereafter v2 records chain
`record_hash_sha256 → prev_hash_sha256` directly.

v2 records **also** continue the FNV-1a fields, so a ledger containing v2
records remains verifiable under legacy v1 rules; v1 verification simply
ignores the sha256 fields. No retroactive migration: existing ledgers are
untouched, and the first `record()` call after upgrade appends v2.

### 4. External chain checkpoints — `boxlet-checkpoint/v1`

Anti-rollback needs a checkpoint *outside* the ledger it protects (review
finding R1-4). A checkpoint is a small signed document:

```json
{
  "schema": "boxlet-checkpoint/v1",
  "ledger": "<audit log filename or sha256>",
  "chain_head_sha256": "<hex>",
  "chain_head_fnv1a64": 12345,
  "seq": 42,
  "issued_at_unix_ms": 1735689600000,
  "signer": { "alg": "ed25519", "key_id": "...", "public_key": "<hex>", "sig": "<hex>" }
}
```

`boxlet attest checkpoint --ledger <audit.jsonl>` emits it (signed with the
local key). Consumers/operators retain checkpoint files; `boxlet verify
--checkpoint <file>` compares `chain_head_sha256`/`seq` against the ledger's
current head — a recomputed-chain rollback that truncates and re-appends
records produces a different head and is detected. Checkpoint cadence is
operational (export after batches/deploys), not automatic in v1.

### 5. `boxlet cost` — usage events, not dollars

`boxlet cost --ledger <audit.jsonl>` emits one JSONL
`boxlet-cost-event/v1` per `container_run_completed` record
(`container_id`, `duration_ms`, `memory_peak_bytes`, `cpu_usage_usec`,
psi stalls, violations) plus `--prometheus` rendering the existing
`AuditSummary` exposition. Metered billing is explicitly out of scope.

## Consequences

- Receipt emission is best-effort at `Engine::run` completion: a receipt
  write failure is logged to stderr but does not fail the run (the audit
  record remains authoritative). Signing is always a separate `attest` step.
- `serve` run records embed the unsigned receipt body in
  `RunRecord.result.receipt` when a receipt dir is configured — giving
  `GET /runs/{id}` consumers the same provenance the CLI path produces.
- ed25519-dalek is the only new dependency (pure Rust, `rand_core` for
  keygen). No TLS, no PKI, no network.
- v1 limitations (documented, not hidden): receipts cover `Engine::run`
  executions only — `branch-run`/`eval` batches emit per-run receipts for
  each spawned spec where the engine path permits, and `diff_manifest_digest`
  is populated only when a diff manifest exists. Checkpoint verification is
  opt-in via `--checkpoint`; automatic checkpoint scheduling is deferred.
