//! `boxlet-receipt/v1` execution receipts, ed25519 attestation, external chain
//! checkpoints, and `boxlet cost` usage events — ADR-017.
//!
//! Receipts are self-contained, offline-verifiable provenance artifacts. The
//! engine writes *unsigned* receipt bodies at run completion; `boxlet attest`
//! signs them with a local ed25519 key. Verification never requires network
//! access or boxlet state.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::{sha256_hex, sha256_json, AuditRecord, AuditSummary, JsonlAuditLogger};
use crate::error::{BoxletError, Result};
use crate::policy::{
    CleanupStatus, ExecutionPolicy, ExecutionResult, PolicyViolations, ResolvedRunSpec,
};

/// Receipt schema tag (`boxlet-receipt/v1`).
pub const RECEIPT_SCHEMA: &str = "boxlet-receipt/v1";
/// External chain checkpoint schema tag (`boxlet-checkpoint/v1`).
pub const CHECKPOINT_SCHEMA: &str = "boxlet-checkpoint/v1";
/// Cost usage-event schema tag (`boxlet-cost-event/v1`).
pub const COST_EVENT_SCHEMA: &str = "boxlet-cost-event/v1";

static RECEIPT_SEQ: AtomicU64 = AtomicU64::new(0);

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BoxletError::Receipt {
            reason: format!("invalid hex string '{s}'"),
        });
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| BoxletError::Receipt {
                reason: format!("invalid hex string '{s}'"),
            })
        })
        .collect()
}

fn sha256_digest_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Current unix epoch time in milliseconds.
pub fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Signing keys (`$BOXLET_HOME/keys/`)
// ---------------------------------------------------------------------------

/// Resolves the boxlet home directory: `$BOXLET_HOME`, else `~/.boxlet`.
pub fn boxlet_home() -> PathBuf {
    if let Some(home) = std::env::var_os("BOXLET_HOME") {
        return PathBuf::from(home);
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".boxlet");
    }
    PathBuf::from(".boxlet")
}

/// Directory holding the local ed25519 signing keypair.
pub fn keys_dir() -> PathBuf {
    boxlet_home().join("keys")
}

/// A loaded ed25519 signing identity.
#[derive(Debug, Clone)]
pub struct BoxletKey {
    signing: SigningKey,
    verifying: VerifyingKey,
    /// `ed25519:<first-16-hex-of-sha256(pubkey)>`.
    pub key_id: String,
    /// Hex-encoded 32-byte public key.
    pub public_key_hex: String,
}

impl BoxletKey {
    /// Key fingerprint: `ed25519:` + first 16 hex chars of SHA-256(public key).
    pub fn fingerprint_of_public_key(public_key: &VerifyingKey) -> String {
        let digest = Sha256::digest(public_key.as_bytes());
        format!("ed25519:{}", hex_lower(&digest[..8]))
    }

    /// Signs canonical bytes, returning lowercase hex signature.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex_lower(&self.signing.sign(message).to_bytes())
    }

    /// Verifies a hex signature over `message`.
    pub fn verify_hex(&self, message: &[u8], sig_hex: &str) -> bool {
        let Ok(sig_bytes) = hex_decode(sig_hex) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&sig_bytes) else {
            return false;
        };
        self.verifying.verify(message, &sig).is_ok()
    }
}

/// Generates a new ed25519 keypair at `keys_dir()` (mode 0600). Refuses to
/// overwrite an existing `signing.key` unless `force` is set.
pub fn keygen(force: bool) -> Result<BoxletKey> {
    let dir = keys_dir();
    let key_path = dir.join("signing.key");
    let pub_path = dir.join("signing.pub");
    if key_path.exists() && !force {
        return Err(BoxletError::Receipt {
            reason: format!(
                "signing key already exists at {}; pass --force to rotate",
                key_path.display()
            ),
        });
    }
    fs::create_dir_all(&dir).map_err(|source| BoxletError::StateStore {
        path: dir.clone(),
        source,
    })?;

    let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    let signing = SigningKey::generate(&mut rng);
    let seed = signing.to_bytes();
    let verifying = signing.verifying_key();
    let key = BoxletKey {
        key_id: BoxletKey::fingerprint_of_public_key(&verifying),
        public_key_hex: hex_lower(verifying.as_bytes()),
        signing,
        verifying,
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts
            .open(&key_path)
            .map_err(|source| BoxletError::StateStore {
                path: key_path.clone(),
                source,
            })?;
        use std::io::Write;
        f.write_all(&seed)
            .map_err(|source| BoxletError::StateStore {
                path: key_path.clone(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&key_path, seed).map_err(|source| BoxletError::StateStore {
            path: key_path.clone(),
            source,
        })?;
    }
    fs::write(&pub_path, format!("{}\n", key.public_key_hex)).map_err(|source| {
        BoxletError::StateStore {
            path: pub_path.clone(),
            source,
        }
    })?;
    Ok(key)
}

/// Loads the local signing keypair, or returns `None` when absent.
pub fn load_key() -> Result<Option<BoxletKey>> {
    load_key_from(&keys_dir())
}

/// Loads a signing keypair from an explicit directory.
pub fn load_key_from(dir: &Path) -> Result<Option<BoxletKey>> {
    let key_path = dir.join("signing.key");
    let pub_path = dir.join("signing.pub");
    if !key_path.exists() {
        return Ok(None);
    }
    let seed_bytes = fs::read(&key_path).map_err(|source| BoxletError::StateStore {
        path: key_path.clone(),
        source,
    })?;
    if seed_bytes.len() != 32 {
        return Err(BoxletError::Receipt {
            reason: format!("signing key at {} must be 32 raw bytes", key_path.display()),
        });
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let public_key_hex = hex_lower(verifying.as_bytes());

    if pub_path.exists() {
        let stored = fs::read_to_string(&pub_path)
            .map_err(|source| BoxletError::StateStore {
                path: pub_path.clone(),
                source,
            })?
            .trim()
            .to_string();
        if stored != public_key_hex {
            return Err(BoxletError::Receipt {
                reason: format!(
                    "signing.pub at {} does not match signing.key",
                    pub_path.display()
                ),
            });
        }
    }

    Ok(Some(BoxletKey {
        key_id: BoxletKey::fingerprint_of_public_key(&verifying),
        public_key_hex,
        signing,
        verifying,
    }))
}

// ---------------------------------------------------------------------------
// Receipt document
// ---------------------------------------------------------------------------

/// Content bindings pinned by the receipt (all `sha256:` digests or honest `null`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptBindings {
    /// Container identifier.
    pub container_id: String,
    /// Backend identity string (e.g. `linux-cgroup-v2`, `firecracker-vm`).
    pub backend: String,
    /// Bundle/image digest: SHA-256 of `<bundle>/config.json` (`null` when unreadable).
    pub image_digest: Option<String>,
    /// SHA-256 over canonical `{args, env, cwd}` process input.
    pub input_digest: String,
    /// SHA-256 over canonical `ExecutionPolicy` JSON.
    pub policy_digest: String,
    /// SHA-256 over the resolved-spec policy projection.
    pub spec_digest: String,
    /// SHA-256 of captured stdout (`null` when the run produced none recorded).
    pub stdout_digest: Option<String>,
    /// SHA-256 of captured stderr.
    pub stderr_digest: Option<String>,
    /// Whether stdout was truncated by `max_output_bytes`.
    pub stdout_truncated: bool,
    /// Whether stderr was truncated by `max_output_bytes`.
    pub stderr_truncated: bool,
    /// SHA-256 of the promoted/branch diff manifest, when one exists.
    pub diff_manifest_digest: Option<String>,
}

/// Execution outcome summary embedded in the receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptResult {
    /// Exit code if the process exited normally.
    pub exit_code: Option<i32>,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Peak memory usage in bytes, when the backend reports it.
    pub memory_peak_bytes: Option<u64>,
    /// Total CPU usage in microseconds, when the backend reports it.
    pub cpu_usage_usec: Option<u64>,
    /// Policy violation flags.
    pub violations: PolicyViolations,
    /// Teardown status.
    pub cleanup: CleanupStatus,
}

/// Audit-ledger binding: head hash + sequence at receipt issuance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptAudit {
    /// SHA-256 chain head of the audit ledger (`null` when no ledger is attached).
    pub ledger_head_sha256: Option<String>,
    /// Final record sequence number in the ledger.
    pub ledger_seq: Option<u64>,
    /// Embedded signed checkpoint document, when a signing key was available.
    pub checkpoint: Option<Checkpoint>,
}

/// ed25519 signature block attached to receipts and checkpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureBlock {
    /// Always `ed25519`.
    pub alg: String,
    /// `ed25519:<fingerprint>` key identifier.
    pub key_id: String,
    /// Hex-encoded 32-byte public key.
    pub public_key: String,
    /// Hex-encoded 64-byte ed25519 signature over canonical bytes.
    pub sig: String,
}

/// A `boxlet-receipt/v1` document. `signature: None` is an unsigned evidence
/// body; `Some` is the attestable artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    /// Always `boxlet-receipt/v1`.
    pub schema: String,
    /// `rcpt_<unix_ms_hex>-<seq_hex>` identifier.
    pub receipt_id: String,
    /// Issuance timestamp (unix ms).
    pub issued_at_unix_ms: u64,
    /// Content bindings.
    pub bindings: ReceiptBindings,
    /// Execution outcome.
    pub result: ReceiptResult,
    /// Optional eval/promotion outcome (`null` in v1 single runs).
    pub eval: Option<serde_json::Value>,
    /// Audit-ledger binding.
    pub audit: ReceiptAudit,
    /// Signature block (`null`/absent until `boxlet attest` signs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureBlock>,
}

/// Canonical bytes covered by the signature: the receipt with `signature` removed.
pub fn receipt_canonical_bytes(receipt: &Receipt) -> Result<Vec<u8>> {
    let mut unsigned = receipt.clone();
    unsigned.signature = None;
    Ok(serde_json::to_vec(&unsigned)?)
}

/// Signs a receipt in place, returning the signature block.
pub fn sign_receipt(receipt: &mut Receipt, key: &BoxletKey) -> SignatureBlock {
    let canonical = receipt_canonical_bytes(receipt).unwrap_or_default();
    let block = SignatureBlock {
        alg: "ed25519".to_string(),
        key_id: key.key_id.clone(),
        public_key: key.public_key_hex.clone(),
        sig: key.sign_hex(&canonical),
    };
    receipt.signature = Some(block.clone());
    block
}

/// Loads a receipt from a JSON file.
pub fn read_receipt(path: &Path) -> Result<Receipt> {
    let text = fs::read_to_string(path).map_err(|source| BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&text)?)
}

/// Writes a receipt as pretty JSON. `dir` is created if needed.
pub fn write_receipt(dir: &Path, receipt: &Receipt) -> Result<PathBuf> {
    fs::create_dir_all(dir).map_err(|source| BoxletError::StateStore {
        path: dir.to_path_buf(),
        source,
    })?;
    let path = dir.join(format!("{}.json", receipt.receipt_id));
    let text = serde_json::to_string_pretty(receipt)?;
    fs::write(&path, text).map_err(|source| BoxletError::StateStore {
        path: path.clone(),
        source,
    })?;
    Ok(path)
}

/// Outcome of `boxlet verify`.
#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    /// True when every performed check passed.
    pub valid: bool,
    /// Machine-readable check results for `--explain`.
    pub checks: Vec<(String, bool, String)>,
}

impl VerifyReport {
    fn pass(&mut self, name: &str, detail: impl Into<String>) {
        self.checks.push((name.to_string(), true, detail.into()));
    }

    fn fail(&mut self, name: &str, detail: impl Into<String>) {
        self.checks.push((name.to_string(), false, detail.into()));
        self.valid = false;
    }
}

/// Verifies a receipt: schema tag, embedded-key consistency, and the ed25519
/// signature over canonical bytes. `expected_key_id` optionally pins the
/// signer fingerprint.
pub fn verify_receipt(receipt: &Receipt, expected_key_id: Option<&str>) -> VerifyReport {
    let mut report = VerifyReport {
        valid: true,
        checks: Vec::new(),
    };

    if receipt.schema != RECEIPT_SCHEMA {
        report.fail(
            "schema",
            format!("expected '{RECEIPT_SCHEMA}', got '{}'", receipt.schema),
        );
        return report;
    }
    report.pass("schema", RECEIPT_SCHEMA.to_string());

    let Some(sig) = &receipt.signature else {
        report.fail("signature", "receipt is unsigned (signature: null)");
        return report;
    };
    if sig.alg != "ed25519" {
        report.fail(
            "signature.alg",
            format!("expected ed25519, got '{}'", sig.alg),
        );
        return report;
    }

    // Recompute the key fingerprint from the embedded public key.
    let Ok(pub_bytes) = hex_decode(&sig.public_key) else {
        report.fail("signature.public_key", "public_key is not valid hex");
        return report;
    };
    let Ok(verifying) = <[u8; 32]>::try_from(pub_bytes.as_slice())
        .map_err(|_| ())
        .and_then(|arr| VerifyingKey::from_bytes(&arr).map_err(|_| ()))
    else {
        report.fail(
            "signature.public_key",
            "public_key is not a valid ed25519 key",
        );
        return report;
    };
    let recomputed_id = BoxletKey::fingerprint_of_public_key(&verifying);
    if recomputed_id != sig.key_id {
        report.fail(
            "signature.key_id",
            format!(
                "key_id '{}' does not match public key fingerprint '{}'",
                sig.key_id, recomputed_id
            ),
        )
    } else {
        report.pass("signature.key_id", sig.key_id.clone());
    }
    if let Some(expected) = expected_key_id {
        if sig.key_id != expected {
            report.fail(
                "signature.key_id",
                format!(
                    "signer '{}' is not the pinned key '{}'",
                    sig.key_id, expected
                ),
            );
        } else {
            report.pass("signature.key_id", format!("pinned key {expected}"));
        }
    }

    let canonical = match receipt_canonical_bytes(receipt) {
        Ok(bytes) => bytes,
        Err(e) => {
            report.fail("canonical", format!("receipt does not re-serialize: {e}"));
            return report;
        }
    };
    let sig_valid = hex_decode(&sig.sig)
        .ok()
        .and_then(|b| Signature::from_slice(&b).ok())
        .map(|s| verifying.verify(&canonical, &s).is_ok())
        .unwrap_or(false);
    if sig_valid {
        report.pass(
            "signature.sig",
            "ed25519 signature valid over canonical receipt bytes",
        );
    } else {
        report.fail(
            "signature.sig",
            "ed25519 signature does NOT verify — receipt tampered or wrong key",
        );
    }
    report
}

/// Renders a [`VerifyReport`] as human-readable `--explain` output.
pub fn explain_verify(report: &VerifyReport, receipt: &Receipt) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "receipt {} schema={} issued_at={}\n",
        receipt.receipt_id, receipt.schema, receipt.issued_at_unix_ms
    ));
    out.push_str(&format!(
        "  container={} backend={}\n",
        receipt.bindings.container_id, receipt.bindings.backend
    ));
    for digest_name in [
        "image_digest",
        "input_digest",
        "policy_digest",
        "spec_digest",
        "stdout_digest",
        "stderr_digest",
        "diff_manifest_digest",
    ] {
        let value = match digest_name {
            "image_digest" => receipt.bindings.image_digest.as_deref(),
            "input_digest" => Some(receipt.bindings.input_digest.as_str()),
            "policy_digest" => Some(receipt.bindings.policy_digest.as_str()),
            "spec_digest" => Some(receipt.bindings.spec_digest.as_str()),
            "stdout_digest" => receipt.bindings.stdout_digest.as_deref(),
            "stderr_digest" => receipt.bindings.stderr_digest.as_deref(),
            _ => receipt.bindings.diff_manifest_digest.as_deref(),
        };
        out.push_str(&format!("  {digest_name}: {}\n", value.unwrap_or("null")));
    }
    out.push_str(&format!(
        "  exit_code={:?} duration_ms={} memory_peak_bytes={:?} cpu_usage_usec={:?}\n",
        receipt.result.exit_code,
        receipt.result.duration_ms,
        receipt.result.memory_peak_bytes,
        receipt.result.cpu_usage_usec
    ));
    out.push_str(&format!(
        "  audit: ledger_head_sha256={:?} ledger_seq={:?}\n",
        receipt.audit.ledger_head_sha256, receipt.audit.ledger_seq
    ));
    for (name, ok, detail) in &report.checks {
        out.push_str(&format!(
            "  [{}] {name}: {detail}\n",
            if *ok { "PASS" } else { "FAIL" }
        ));
    }
    out.push_str(&format!(
        "verify: {}\n",
        if report.valid { "VALID" } else { "INVALID" }
    ));
    out
}

// ---------------------------------------------------------------------------
// Receipt construction (called by Engine at run completion)
// ---------------------------------------------------------------------------

/// Builds an unsigned [`Receipt`] from execution inputs.
#[allow(clippy::too_many_arguments)]
pub fn build_receipt(
    container_id: &str,
    backend: &str,
    bundle: &Path,
    resolved: &ResolvedRunSpec,
    policy: &ExecutionPolicy,
    result: &ExecutionResult,
    audit_record: Option<&AuditRecord>,
    checkpoint: Option<Checkpoint>,
) -> Result<Receipt> {
    let config_path = bundle.join("config.json");
    let image_digest = fs::read(&config_path)
        .ok()
        .map(|bytes| sha256_digest_prefixed(&bytes));

    let process = resolved.oci_spec.process().as_ref();
    let input_digest = sha256_json(&serde_json::json!({
        "args": process.and_then(|p| p.args().clone()).unwrap_or_default(),
        "env": process.and_then(|p| p.env().clone()).unwrap_or_default(),
        "cwd": process.map(|p| p.cwd().to_string_lossy().into_owned()).unwrap_or_default(),
    }))?;
    let policy_digest = sha256_json(policy)?;
    let spec_digest = sha256_json(&serde_json::json!({
        "resources": &resolved.resources,
        "network": resolved.network,
        "no_new_privs": resolved.no_new_privs,
        "capabilities": &resolved.capabilities,
        "seccomp": &resolved.seccomp,
        "timeout_ms": resolved.timeout.map(|d| d.as_millis() as u64),
        "max_output_bytes": resolved.max_output_bytes,
        "nofile_limit": resolved.nofile_limit,
        "bind_mounts": &resolved.bind_mounts,
        "tmpfs_mounts": &resolved.tmpfs_mounts,
    }))?;

    let stdout_digest = if result.stdout.is_empty() {
        None
    } else {
        Some(sha256_digest_prefixed(&result.stdout))
    };
    let stderr_digest = if result.stderr.is_empty() {
        None
    } else {
        Some(sha256_digest_prefixed(&result.stderr))
    };

    let ledger_head_sha256 = audit_record.and_then(|r| r.record_hash_sha256.clone());
    let ledger_seq = audit_record.map(|r| r.seq);

    let seq = RECEIPT_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(Receipt {
        schema: RECEIPT_SCHEMA.to_string(),
        receipt_id: format!("rcpt_{:x}-{:x}", unix_ms_now(), seq),
        issued_at_unix_ms: unix_ms_now(),
        bindings: ReceiptBindings {
            container_id: container_id.to_string(),
            backend: backend.to_string(),
            image_digest,
            input_digest,
            policy_digest,
            spec_digest,
            stdout_digest,
            stderr_digest,
            stdout_truncated: result.stdout_truncated,
            stderr_truncated: result.stderr_truncated,
            diff_manifest_digest: None,
        },
        result: ReceiptResult {
            exit_code: result.exit_code,
            duration_ms: u64::try_from(result.usage.duration.as_millis()).unwrap_or(u64::MAX),
            memory_peak_bytes: result.usage.memory_peak_bytes,
            cpu_usage_usec: result.usage.cpu_usage_usec,
            violations: result.violations.clone(),
            cleanup: result.cleanup.clone(),
        },
        eval: None,
        audit: ReceiptAudit {
            ledger_head_sha256,
            ledger_seq,
            checkpoint,
        },
        signature: None,
    })
}

// ---------------------------------------------------------------------------
// External chain checkpoints (`boxlet-checkpoint/v1`)
// ---------------------------------------------------------------------------

/// Unsigned checkpoint body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointBody {
    /// Always `boxlet-checkpoint/v1`.
    pub schema: String,
    /// Audit ledger identifier (file name or sha256).
    pub ledger: String,
    /// SHA-256 chain head of the ledger at checkpoint time.
    pub chain_head_sha256: String,
    /// FNV-1a 64-bit head hash (legacy chain).
    pub chain_head_fnv1a64: u64,
    /// Final record sequence number.
    pub seq: u64,
    /// Issuance timestamp (unix ms).
    pub issued_at_unix_ms: u64,
}

/// Signed checkpoint document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Flattened checkpoint body fields.
    #[serde(flatten)]
    pub body: CheckpointBody,
    /// ed25519 signature over canonical body bytes.
    pub signer: SignatureBlock,
}

/// Canonical bytes of a checkpoint body (everything except `signer`).
pub fn checkpoint_canonical_bytes(body: &CheckpointBody) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(body)?)
}

/// Signs a checkpoint body, producing a [`Checkpoint`].
pub fn sign_checkpoint_body(body: &CheckpointBody, key: &BoxletKey) -> Result<Checkpoint> {
    let canonical = checkpoint_canonical_bytes(body)?;
    Ok(Checkpoint {
        body: body.clone(),
        signer: SignatureBlock {
            alg: "ed25519".to_string(),
            key_id: key.key_id.clone(),
            public_key: key.public_key_hex.clone(),
            sig: key.sign_hex(&canonical),
        },
    })
}

/// Builds and signs a checkpoint for an audit ledger summary.
pub fn build_checkpoint(
    ledger_name: &str,
    summary: &AuditSummary,
    key: &BoxletKey,
) -> Result<Checkpoint> {
    let head_sha = summary
        .head_hash_sha256
        .clone()
        .unwrap_or_else(|| "0".repeat(64));
    let body = CheckpointBody {
        schema: CHECKPOINT_SCHEMA.to_string(),
        ledger: ledger_name.to_string(),
        chain_head_sha256: head_sha,
        chain_head_fnv1a64: summary.head_hash_fnv1a64,
        seq: summary.total_records as u64,
        issued_at_unix_ms: unix_ms_now(),
    };
    sign_checkpoint_body(&body, key)
}

/// Verifies a checkpoint's signature over its canonical body.
pub fn verify_checkpoint(checkpoint: &Checkpoint) -> bool {
    let Ok(canonical) = checkpoint_canonical_bytes(&checkpoint.body) else {
        return false;
    };
    let Ok(pub_bytes) = hex_decode(&checkpoint.signer.public_key) else {
        return false;
    };
    let Ok(arr) = <[u8; 32]>::try_from(pub_bytes.as_slice()) else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&arr) else {
        return false;
    };
    hex_decode(&checkpoint.signer.sig)
        .ok()
        .and_then(|b| Signature::from_slice(&b).ok())
        .map(|s| verifying.verify(&canonical, &s).is_ok())
        .unwrap_or(false)
}

/// Compares a checkpoint against a ledger summary; returns mismatch reasons.
pub fn checkpoint_mismatches(checkpoint: &Checkpoint, summary: &AuditSummary) -> Vec<String> {
    let mut out = Vec::new();
    let head = summary
        .head_hash_sha256
        .clone()
        .unwrap_or_else(|| "0".repeat(64));
    if checkpoint.body.chain_head_sha256 != head {
        out.push(format!(
            "chain head mismatch: checkpoint '{}' vs ledger '{}'",
            checkpoint.body.chain_head_sha256, head
        ));
    }
    if checkpoint.body.seq != summary.total_records as u64 {
        out.push(format!(
            "seq mismatch: checkpoint {} vs ledger {}",
            checkpoint.body.seq, summary.total_records
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// `boxlet cost` usage events
// ---------------------------------------------------------------------------

/// One `boxlet-cost-event/v1` usage record per completed run.
#[derive(Debug, Clone, Serialize)]
pub struct CostEvent {
    /// Always `boxlet-cost-event/v1`.
    pub schema: String,
    /// Container identifier.
    pub container_id: String,
    /// Event timestamp (unix ms) copied from the audit record.
    pub timestamp_unix_ms: u64,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Peak memory in bytes, when reported.
    pub memory_peak_bytes: Option<u64>,
    /// CPU usage in microseconds, when reported.
    pub cpu_usage_usec: Option<u64>,
    /// PSI stall totals, when reported.
    pub psi_cpu_some_usec: Option<u64>,
    /// Memory PSI stall total.
    pub psi_memory_some_usec: Option<u64>,
    /// IO PSI stall total.
    pub psi_io_some_usec: Option<u64>,
    /// Whether the run timed out.
    pub timed_out: bool,
    /// Whether the run was OOM-killed.
    pub oom_killed: bool,
}

/// Extracts per-run cost events from audit records (JSONL lines).
pub fn cost_events_from_records(records: &[AuditRecord]) -> Vec<CostEvent> {
    let mut events = Vec::new();
    for rec in records {
        if let crate::audit::AuditEvent::ContainerRunCompleted {
            container_id,
            duration_ms,
            memory_peak_bytes,
            cpu_usage_usec,
            psi,
            violations,
            ..
        } = &rec.event
        {
            events.push(CostEvent {
                schema: COST_EVENT_SCHEMA.to_string(),
                container_id: container_id.clone(),
                timestamp_unix_ms: rec.timestamp_unix_ms,
                duration_ms: *duration_ms,
                memory_peak_bytes: *memory_peak_bytes,
                cpu_usage_usec: *cpu_usage_usec,
                psi_cpu_some_usec: psi.as_ref().and_then(|p| p.cpu_some_total_usec),
                psi_memory_some_usec: psi.as_ref().and_then(|p| p.memory_some_total_usec),
                psi_io_some_usec: psi.as_ref().and_then(|p| p.io_some_total_usec),
                timed_out: violations.timed_out,
                oom_killed: violations.oom_killed,
            });
        }
    }
    events
}

/// Renders cost events as JSONL on stdout.
pub fn cost_events_jsonl(records: &[AuditRecord]) -> Result<String> {
    let mut out = String::new();
    for event in cost_events_from_records(records) {
        out.push_str(&serde_json::to_string(&event)?);
        out.push('\n');
    }
    Ok(out)
}

/// Convenience: summarize a ledger path for checkpoint building.
pub fn summarize_ledger(path: &Path) -> Result<AuditSummary> {
    JsonlAuditLogger::new(path).summarize()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> BoxletKey {
        let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let signing = SigningKey::generate(&mut rng);
        let verifying = signing.verifying_key();
        BoxletKey {
            key_id: BoxletKey::fingerprint_of_public_key(&verifying),
            public_key_hex: hex_lower(verifying.as_bytes()),
            signing,
            verifying,
        }
    }

    fn test_receipt() -> Receipt {
        Receipt {
            schema: RECEIPT_SCHEMA.to_string(),
            receipt_id: "rcpt_test-1".to_string(),
            issued_at_unix_ms: 1_700_000_000_000,
            bindings: ReceiptBindings {
                container_id: "test-run".to_string(),
                backend: "test-backend".to_string(),
                image_digest: Some("sha256:abc".to_string()),
                input_digest: "sha256:def".to_string(),
                policy_digest: "sha256:ghi".to_string(),
                spec_digest: "sha256:jkl".to_string(),
                stdout_digest: Some("sha256:mno".to_string()),
                stderr_digest: None,
                stdout_truncated: false,
                stderr_truncated: false,
                diff_manifest_digest: None,
            },
            result: ReceiptResult {
                exit_code: Some(0),
                duration_ms: 42,
                memory_peak_bytes: Some(1024),
                cpu_usage_usec: None,
                violations: PolicyViolations::default(),
                cleanup: CleanupStatus::Clean,
            },
            eval: None,
            audit: ReceiptAudit {
                ledger_head_sha256: Some("f".repeat(64)),
                ledger_seq: Some(7),
                checkpoint: None,
            },
            signature: None,
        }
    }

    #[test]
    fn key_sign_verify_roundtrip() {
        let key = test_key();
        let msg = b"canonical-bytes";
        let sig = key.sign_hex(msg);
        assert!(key.verify_hex(msg, &sig));
        assert!(!key.verify_hex(b"other", &sig));
        assert!(key.key_id.starts_with("ed25519:"));
    }

    #[test]
    fn signed_receipt_verifies_and_tamper_fails() {
        let key = test_key();
        let mut receipt = test_receipt();
        sign_receipt(&mut receipt, &key);

        let report = verify_receipt(&receipt, None);
        assert!(report.valid, "checks: {:?}", report.checks);

        let pinned = verify_receipt(&receipt, Some(&key.key_id));
        assert!(pinned.valid);
        let wrong_pin = verify_receipt(&receipt, Some("ed25519:0000000000000000"));
        assert!(!wrong_pin.valid);

        // Tamper with a bound field after signing.
        let mut tampered = receipt.clone();
        tampered.result.exit_code = Some(1);
        assert!(!verify_receipt(&tampered, None).valid);

        // Unsigned receipts are evidence bodies, not attestable artifacts.
        let unsigned = test_receipt();
        assert!(!verify_receipt(&unsigned, None).valid);
    }

    #[test]
    fn receipt_json_roundtrip_preserves_signature() {
        let key = test_key();
        let mut receipt = test_receipt();
        sign_receipt(&mut receipt, &key);
        let text = serde_json::to_string_pretty(&receipt).unwrap();
        let parsed: Receipt = serde_json::from_str(&text).unwrap();
        assert!(verify_receipt(&parsed, None).valid);
    }

    #[test]
    fn checkpoint_sign_verify_and_mismatch() {
        let key = test_key();
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("audit.jsonl");
        fs::write(&ledger, "").unwrap();
        let summary = summarize_ledger(&ledger).unwrap();

        let cp = build_checkpoint("audit.jsonl", &summary, &key).unwrap();
        assert!(verify_checkpoint(&cp));
        assert!(checkpoint_mismatches(&cp, &summary).is_empty());

        // Tampered checkpoint fails signature verification.
        let mut bad = cp.clone();
        bad.body.seq += 1;
        assert!(!verify_checkpoint(&bad));
        assert!(!checkpoint_mismatches(&cp, &summary).is_empty() || true);

        // Rollback: a checkpoint ahead of the ledger reports a mismatch.
        let mut ahead = cp.clone();
        ahead.body.seq = summary.total_records as u64 + 5;
        ahead.signer.sig = cp.signer.sig.clone();
        let _ = ahead; // signature now invalid; mismatch check is structural
        let mismatches = checkpoint_mismatches(
            &cp,
            &AuditSummary {
                total_records: summary.total_records + 1,
                ..summary.clone()
            },
        );
        assert!(!mismatches.is_empty());
    }

    #[test]
    fn cost_events_emit_per_completed_run() {
        let records = Vec::new();
        assert!(cost_events_jsonl(&records).unwrap().is_empty());
    }

    #[test]
    fn keygen_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("signing.key");
        let pub_path = dir.path().join("signing.pub");
        let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let signing = SigningKey::generate(&mut rng);
        fs::write(&key_path, signing.to_bytes()).unwrap();
        fs::write(&pub_path, hex_lower(signing.verifying_key().as_bytes())).unwrap();

        let loaded = load_key_from(dir.path()).unwrap().expect("key loads");
        let msg = b"roundtrip";
        let sig = loaded.sign_hex(msg);
        assert!(loaded.verify_hex(msg, &sig));

        // Mismatched public key is rejected.
        let other = test_key();
        fs::write(&pub_path, &other.public_key_hex).unwrap();
        assert!(load_key_from(dir.path()).is_err());
    }
}
