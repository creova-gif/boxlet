//! ADR-020: signed execution templates (`boxlet-template/v1`).
//!
//! A template is a small signed *descriptor* binding a bundle's
//! `config.json` digest and a deterministic rootfs manifest digest, plus an
//! optional `ExecutionPolicy`. Payloads stay in OCI layouts (ADR-016);
//! templates prove what a bundle must contain.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{BoxletError, Result};
use crate::policy::ExecutionPolicy;
use crate::receipt::{load_key, unix_ms_now, BoxletKey, SignatureBlock};

const TEMPLATE_SCHEMA: &str = "boxlet-template/v1";

fn runtime_err(msg: impl Into<String>) -> BoxletError {
    BoxletError::Runtime {
        subsystem: "template",
        message: msg.into(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(runtime_err("invalid hex string"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| runtime_err(e.to_string())))
        .collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

/// Content binding for a bundle directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateBundleBinding {
    /// SHA-256 of `config.json` bytes.
    pub config_sha256: String,
    /// SHA-256 over the sorted `(path, sha256)` rootfs manifest.
    pub rootfs_manifest_sha256: String,
    /// Number of regular files hashed in `rootfs/`.
    pub file_count: usize,
    /// Total bytes hashed in `rootfs/`.
    pub total_bytes: u64,
}

/// A `boxlet-template/v1` document. `signature: None` is an unsigned
/// declaration; `Some` is the attestable artifact (ADR-020).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionTemplate {
    /// Always `boxlet-template/v1`.
    pub schema: String,
    /// Human-assigned template name.
    pub name: String,
    /// Issuance timestamp (unix ms).
    pub created_at_unix_ms: u64,
    /// Bundle content binding.
    pub bundle: TemplateBundleBinding,
    /// Optional execution policy applied at run time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<ExecutionPolicy>,
    /// Free-form annotations (provenance, upstream image ref, etc.).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    /// Signature block (`null`/absent until `template sign`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureBlock>,
}

/// Outcome of `boxlet template verify`.
#[derive(Debug, Clone, Default)]
pub struct TemplateVerifyReport {
    /// True when every performed check passed.
    pub valid: bool,
    /// Machine-readable check results for `--explain`-style output.
    pub checks: Vec<(String, bool, String)>,
}

impl TemplateVerifyReport {
    fn pass(&mut self, name: &str, detail: impl Into<String>) {
        self.checks.push((name.to_string(), true, detail.into()));
    }
    fn fail(&mut self, name: &str, detail: impl Into<String>) {
        self.checks.push((name.to_string(), false, detail.into()));
        self.valid = false;
    }
}

/// Computes the deterministic rootfs manifest digest: SHA-256 over sorted
/// `relpath\0sha256\n` lines for every regular file; symlinks contribute
/// their target string.
pub fn rootfs_manifest_digest(rootfs: &Path) -> Result<(String, usize, u64)> {
    if !rootfs.is_dir() {
        return Err(runtime_err(format!(
            "rootfs '{}' is not a directory",
            rootfs.display()
        )));
    }
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut total_bytes = 0u64;
    let mut stack = vec![rootfs.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| runtime_err(format!("read_dir: {e}")))? {
            let entry = entry.map_err(|e| runtime_err(format!("dir entry: {e}")))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|e| runtime_err(format!("file_type: {e}")))?;
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let rel = path
                    .strip_prefix(rootfs)
                    .map_err(|e| runtime_err(format!("strip_prefix: {e}")))?
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path)
                    .map_err(|e| runtime_err(format!("read {}: {e}", path.display())))?;
                total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                entries.push((rel, sha256_hex(&bytes)));
            } else if file_type.is_symlink() {
                let rel = path
                    .strip_prefix(rootfs)
                    .map_err(|e| runtime_err(format!("strip_prefix: {e}")))?
                    .to_string_lossy()
                    .replace('\\', "/");
                let target = fs::read_link(&path)
                    .map(|t| t.to_string_lossy().into_owned())
                    .unwrap_or_default();
                entries.push((rel, format!("symlink:{target}")));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest = String::new();
    for (rel, digest) in &entries {
        manifest.push_str(rel);
        manifest.push('\0');
        manifest.push_str(digest);
        manifest.push('\n');
    }
    Ok((sha256_hex(manifest.as_bytes()), entries.len(), total_bytes))
}

/// Builds an unsigned template from a bundle directory.
pub fn pack_template(
    bundle: &Path,
    name: &str,
    policy: Option<ExecutionPolicy>,
) -> Result<ExecutionTemplate> {
    if name.is_empty() {
        return Err(BoxletError::InvalidPolicy {
            reason: "template name must not be empty".to_string(),
        });
    }
    let config_path = bundle.join("config.json");
    let config_bytes = fs::read(&config_path).map_err(|e| {
        runtime_err(format!(
            "cannot read bundle config.json '{}': {e}",
            config_path.display()
        ))
    })?;
    let rootfs = bundle.join("rootfs");
    let (rootfs_manifest_sha256, file_count, total_bytes) = rootfs_manifest_digest(&rootfs)?;
    Ok(ExecutionTemplate {
        schema: TEMPLATE_SCHEMA.to_string(),
        name: name.to_string(),
        created_at_unix_ms: unix_ms_now(),
        bundle: TemplateBundleBinding {
            config_sha256: sha256_hex(&config_bytes),
            rootfs_manifest_sha256,
            file_count,
            total_bytes,
        },
        policy,
        annotations: BTreeMap::new(),
        signature: None,
    })
}

/// Canonical bytes covered by the signature: the template with `signature` removed.
pub fn template_canonical_bytes(template: &ExecutionTemplate) -> Result<Vec<u8>> {
    let mut unsigned = template.clone();
    unsigned.signature = None;
    Ok(serde_json::to_vec(&unsigned)?)
}

/// Signs a template in place with the local `BoxletKey`.
pub fn sign_template(template: &mut ExecutionTemplate, key: &BoxletKey) -> Result<SignatureBlock> {
    let canonical = template_canonical_bytes(template)?;
    let block = SignatureBlock {
        alg: "ed25519".to_string(),
        key_id: key.key_id.clone(),
        public_key: key.public_key_hex.clone(),
        sig: key.sign_hex(&canonical),
    };
    template.signature = Some(block.clone());
    Ok(block)
}

/// Signs a template file in place using the key at `keys_dir()`.
pub fn sign_template_file(path: &Path) -> Result<ExecutionTemplate> {
    let mut template = read_template(path)?;
    let key = load_key()?.ok_or_else(|| {
        runtime_err("no signing key found — run `boxlet attest keygen` first (ADR-017/020)")
    })?;
    sign_template(&mut template, &key)?;
    write_template(path, &template)?;
    Ok(template)
}

/// Loads a template from a JSON file.
pub fn read_template(path: &Path) -> Result<ExecutionTemplate> {
    let text = fs::read_to_string(path)
        .map_err(|e| runtime_err(format!("cannot read template '{}': {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| runtime_err(format!("invalid template JSON: {e}")))
}

/// Writes a template as pretty JSON.
pub fn write_template(path: &Path, template: &ExecutionTemplate) -> Result<()> {
    let json = serde_json::to_string_pretty(template)?;
    fs::write(path, format!("{json}\n"))
        .map_err(|e| runtime_err(format!("cannot write template '{}': {e}", path.display())))
}

/// Recomputes the bundle binding for `bundle` and compares it to the
/// template's declared binding. Returns `(matches, detail)`.
pub fn check_bundle_binding(template: &ExecutionTemplate, bundle: &Path) -> (bool, String) {
    let config_path = bundle.join("config.json");
    let Ok(config_bytes) = fs::read(&config_path) else {
        return (false, format!("cannot read {}", config_path.display()));
    };
    let Ok((manifest, file_count, total_bytes)) = rootfs_manifest_digest(&bundle.join("rootfs"))
    else {
        return (false, "cannot hash rootfs".to_string());
    };
    let expected = TemplateBundleBinding {
        config_sha256: sha256_hex(&config_bytes),
        rootfs_manifest_sha256: manifest,
        file_count,
        total_bytes,
    };
    if expected == template.bundle {
        (true, "bundle binding matches".to_string())
    } else {
        (
            false,
            format!(
                "bundle drift: declared config={} files={} bytes={}, actual config={} files={} bytes={}",
                &template.bundle.config_sha256[..12.min(template.bundle.config_sha256.len())],
                template.bundle.file_count,
                template.bundle.total_bytes,
                &expected.config_sha256[..12],
                expected.file_count,
                expected.total_bytes
            ),
        )
    }
}

/// Verifies a template: schema tag, signature (when present and a pinned
/// key or embedded pubkey allows it), and optionally the live bundle
/// binding via `--bundle`.
pub fn verify_template(
    template: &ExecutionTemplate,
    bundle: Option<&Path>,
    expected_key_id: Option<&str>,
) -> TemplateVerifyReport {
    let mut report = TemplateVerifyReport {
        valid: true,
        checks: Vec::new(),
    };

    if template.schema != TEMPLATE_SCHEMA {
        report.fail(
            "schema",
            format!("expected '{TEMPLATE_SCHEMA}', got '{}'", template.schema),
        );
        return report;
    }
    report.pass("schema", TEMPLATE_SCHEMA.to_string());

    match &template.signature {
        None => {
            // Unsigned templates are valid artifacts (OCI unsigned-manifest model).
            report.pass("signature", "unsigned template (integrity unverified)");
        }
        Some(sig) => {
            if sig.alg != "ed25519" {
                report.fail(
                    "signature.alg",
                    format!("expected ed25519, got '{}'", sig.alg),
                );
                return report;
            }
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
                );
            } else {
                report.pass("signature.key_id", sig.key_id.clone());
            }
            if let Some(expected) = expected_key_id {
                if sig.key_id != expected {
                    report.fail(
                        "signature.key_id",
                        format!("signer '{}' is not the pinned key '{expected}'", sig.key_id),
                    );
                } else {
                    report.pass("signature.key_id", format!("pinned key {expected}"));
                }
            }
            let canonical = template_canonical_bytes(template).unwrap_or_default();
            let Ok(sig_bytes) = hex_decode(&sig.sig) else {
                report.fail("signature.sig", "sig is not valid hex");
                return report;
            };
            let verified = Signature::from_slice(&sig_bytes)
                .map_err(|_| ())
                .and_then(|s| verifying.verify(&canonical, &s).map_err(|_| ()))
                .is_ok();
            if verified {
                report.pass("signature.sig", "ed25519 signature valid");
            } else {
                report.fail("signature.sig", "ed25519 signature INVALID");
            }
        }
    }

    if let Some(dir) = bundle {
        let (matches, detail) = check_bundle_binding(template, dir);
        if matches {
            report.pass("bundle.binding", detail);
        } else {
            report.fail("bundle.binding", detail);
        }
    }
    report
}

/// Composes a delta template over a base template (ADR-020 base+delta).
///
/// The delta is a complete `boxlet-template/v1` document; the base supplies
/// *defaults* only:
///
/// - `name`, `bundle` binding, and `created_at` come from the delta.
/// - `policy` merges field-wise — every `Some` field in the delta wins,
///   unset fields inherit from the base (`merge_policies` semantics).
/// - `annotations` merge with the delta winning; the composed artifact
///   records `boxlet.base_template_sha256` and
///   `boxlet.delta_template_sha256` — SHA-256 of each input's canonical
///   (unsigned) bytes — for provenance.
/// - `signature` is cleared — the composed artifact is unsigned and must be
///   re-signed (`template sign`) like any packed template.
///
/// Both inputs are verified first: an input whose signature is present but
/// invalid is rejected so composition cannot launder a tampered artifact.
/// Unsigned inputs compose with the same trust level as `template verify`
/// (valid artifact, unverified integrity).
pub fn compose_templates(
    base: &ExecutionTemplate,
    delta: &ExecutionTemplate,
) -> Result<ExecutionTemplate> {
    for (label, tpl) in [("base", base), ("delta", delta)] {
        if tpl.schema != TEMPLATE_SCHEMA {
            return Err(BoxletError::InvalidPolicy {
                reason: format!(
                    "{label} template schema '{}' is not '{TEMPLATE_SCHEMA}'",
                    tpl.schema
                ),
            });
        }
        let report = verify_template(tpl, None, None);
        if !report.valid {
            let failed: Vec<String> = report
                .checks
                .iter()
                .filter(|(_, ok, _)| !ok)
                .map(|(n, _, d)| format!("{n}: {d}"))
                .collect();
            return Err(BoxletError::InvalidPolicy {
                reason: format!(
                    "{label} template failed verification: {}",
                    failed.join("; ")
                ),
            });
        }
    }

    let policy = match (delta.policy.clone(), base.policy.clone()) {
        (Some(d), Some(b)) => Some(crate::policy::merge_policies(d, b)),
        (Some(d), None) => Some(d),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    if let Some(p) = &policy {
        p.validate()?;
    }

    let mut annotations = base.annotations.clone();
    for (k, v) in &delta.annotations {
        annotations.insert(k.clone(), v.clone());
    }
    let base_canonical = template_canonical_bytes(base)?;
    annotations.insert(
        "boxlet.base_template_sha256".to_string(),
        sha256_hex(&base_canonical),
    );
    let delta_canonical = template_canonical_bytes(delta)?;
    annotations.insert(
        "boxlet.delta_template_sha256".to_string(),
        sha256_hex(&delta_canonical),
    );

    Ok(ExecutionTemplate {
        schema: TEMPLATE_SCHEMA.to_string(),
        name: delta.name.clone(),
        created_at_unix_ms: unix_ms_now(),
        bundle: delta.bundle.clone(),
        policy,
        annotations,
        signature: None,
    })
}

/// One entry in a [`TemplateIndex`] — a template file discovered in a
/// registry directory, with its integrity status at index time.
#[derive(Debug, Clone, Serialize)]
pub struct TemplateIndexEntry {
    /// Template name from the document.
    pub name: String,
    /// File name within the scanned directory.
    pub file: String,
    /// SHA-256 of the raw template file bytes.
    pub sha256: String,
    /// True when the file parsed as `boxlet-template/v1`.
    pub parsed: bool,
    /// True when `verify_template` (sans bundle binding) passed.
    pub valid: bool,
    /// `ed25519:<fingerprint>` when signed, else null.
    pub key_id: Option<String>,
    /// Failed check names when `valid` is false.
    pub failed_checks: Vec<String>,
}

/// A `boxlet-template-index/v1` document: the discoverable manifest for a
/// directory of templates (ADR-020 registry-index follow-on).
#[derive(Debug, Clone, Serialize)]
pub struct TemplateIndex {
    /// Always `boxlet-template-index/v1`.
    pub schema: String,
    /// Index generation timestamp (unix ms).
    pub generated_at_unix_ms: u64,
    /// Scanned directory path (as given).
    pub dir: String,
    /// Per-file entries sorted by file name.
    pub templates: Vec<TemplateIndexEntry>,
}

/// Scans `dir` for `*.json` template files and builds a [`TemplateIndex`].
/// Unparseable files are recorded with `parsed: false` — the index is a
/// report, not a gate; consumers decide policy.
pub fn build_template_index(dir: &Path) -> Result<TemplateIndex> {
    if !dir.is_dir() {
        return Err(runtime_err(format!(
            "template directory '{}' is not a directory",
            dir.display()
        )));
    }
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| runtime_err(format!("read_dir: {e}")))? {
        let entry = entry.map_err(|e| runtime_err(format!("dir entry: {e}")))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        files.push((name, path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut entries = Vec::with_capacity(files.len());
    for (file, path) in files {
        let bytes =
            fs::read(&path).map_err(|e| runtime_err(format!("read {}: {e}", path.display())))?;
        let sha256 = sha256_hex(&bytes);
        match read_template(&path) {
            Ok(tpl) => {
                let report = verify_template(&tpl, None, None);
                entries.push(TemplateIndexEntry {
                    name: tpl.name.clone(),
                    file,
                    sha256,
                    parsed: true,
                    valid: report.valid,
                    key_id: tpl.signature.as_ref().map(|s| s.key_id.clone()),
                    failed_checks: report
                        .checks
                        .iter()
                        .filter(|(_, ok, _)| !ok)
                        .map(|(n, _, _)| n.clone())
                        .collect(),
                });
            }
            Err(_) => {
                entries.push(TemplateIndexEntry {
                    name: String::new(),
                    file,
                    sha256,
                    parsed: false,
                    valid: false,
                    key_id: None,
                    failed_checks: vec!["parse".to_string()],
                });
            }
        }
    }

    Ok(TemplateIndex {
        schema: "boxlet-template-index/v1".to_string(),
        generated_at_unix_ms: unix_ms_now(),
        dir: dir.to_string_lossy().into_owned(),
        templates: entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_bundle(dir: &Path) -> std::result::Result<(), Box<dyn std::error::Error>> {
        fs::create_dir_all(dir.join("rootfs/etc"))?;
        fs::write(dir.join("config.json"), br#"{"ociVersion":"1.0.0"}"#)?;
        fs::write(dir.join("rootfs/etc/hostname"), b"test-cell\n")?;
        fs::write(dir.join("rootfs/bin.sh"), b"#!/bin/sh\n")?;
        Ok(())
    }

    #[test]
    fn manifest_digest_is_deterministic() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("boxlet-tpl-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;
        let (d1, n1, b1) = rootfs_manifest_digest(&tmp.join("rootfs"))?;
        let (d2, n2, b2) = rootfs_manifest_digest(&tmp.join("rootfs"))?;
        assert_eq!(d1, d2);
        assert_eq!((n1, b1), (n2, b2));
        assert_eq!(n1, 2);
        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn pack_and_verify_unsigned() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("boxlet-tpl2-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;
        let tpl = pack_template(&tmp, "test-tpl", None)?;
        assert_eq!(tpl.schema, TEMPLATE_SCHEMA);
        assert_eq!(tpl.bundle.file_count, 2);
        let report = verify_template(&tpl, Some(&tmp), None);
        assert!(report.valid, "{:?}", report.checks);
        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn tampered_bundle_fails_binding() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("boxlet-tpl3-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;
        let tpl = pack_template(&tmp, "test-tpl", None)?;
        fs::write(tmp.join("rootfs/etc/hostname"), b"evil\n")?;
        let report = verify_template(&tpl, Some(&tmp), None);
        assert!(!report.valid);
        assert!(report
            .checks
            .iter()
            .any(|(n, ok, _)| n == "bundle.binding" && !ok));
        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn signed_template_verifies_and_detects_tamper(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("boxlet-tpl4-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;

        // Write a throwaway keypair in the exact on-disk format
        // (`signing.key` = 32 raw seed bytes, `signing.pub` = hex pubkey)
        // and load it via `load_key_from` — no BOXLET_HOME mutation.
        let key_dir = tmp.join("keys");
        fs::create_dir_all(&key_dir)?;
        let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let signing = ed25519_dalek::SigningKey::generate(&mut rng);
        let verifying = signing.verifying_key();
        fs::write(key_dir.join("signing.key"), signing.to_bytes())?;
        fs::write(key_dir.join("signing.pub"), hex_lower(verifying.as_bytes()))?;
        let key = crate::receipt::load_key_from(&key_dir)?.expect("key must load");

        let mut tpl = pack_template(&tmp, "signed-tpl", None)?;
        sign_template(&mut tpl, &key)?;
        assert!(tpl.signature.is_some());

        let report = verify_template(&tpl, Some(&tmp), None);
        assert!(report.valid, "{:?}", report.checks);

        // Tampering with a covered field invalidates the signature.
        let mut forged = tpl.clone();
        forged.name = "forged".to_string();
        let report = verify_template(&forged, Some(&tmp), None);
        assert!(!report.valid);
        assert!(report
            .checks
            .iter()
            .any(|(n, ok, _)| n == "signature.sig" && !ok));

        // A pinned foreign key_id is rejected.
        let report = verify_template(&tpl, Some(&tmp), Some("ed25519:deadbeef"));
        assert!(!report.valid);

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    fn policy_with_memory(mb: u64) -> ExecutionPolicy {
        ExecutionPolicy {
            memory_bytes: Some(mb * 1024 * 1024),
            ..ExecutionPolicy::default()
        }
    }

    #[test]
    fn compose_merges_policy_and_annotations() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let tmp = std::env::temp_dir().join(format!("boxlet-tplc-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;

        let mut base = pack_template(&tmp, "base-tpl", Some(policy_with_memory(256)))?;
        base.annotations
            .insert("team".to_string(), "platform".to_string());
        base.annotations
            .insert("env".to_string(), "prod".to_string());

        let mut delta = pack_template(&tmp, "delta-tpl", Some(policy_with_memory(512)))?;
        delta
            .annotations
            .insert("env".to_string(), "staging".to_string());

        let composed = compose_templates(&base, &delta)?;
        assert_eq!(composed.name, "delta-tpl");
        assert!(composed.signature.is_none());
        // Delta policy wins on memory; base fills nothing else here.
        let p = composed.policy.as_ref().expect("policy present");
        assert_eq!(p.memory_bytes, Some(512 * 1024 * 1024));
        // Annotations merge, delta wins on conflict.
        assert_eq!(
            composed.annotations.get("team").map(String::as_str),
            Some("platform")
        );
        assert_eq!(
            composed.annotations.get("env").map(String::as_str),
            Some("staging")
        );
        // Provenance records both input canonical digests.
        let base_digest = sha256_hex(&template_canonical_bytes(&base)?);
        assert_eq!(
            composed.annotations.get("boxlet.base_template_sha256"),
            Some(&base_digest)
        );
        let delta_digest = sha256_hex(&template_canonical_bytes(&delta)?);
        assert_eq!(
            composed.annotations.get("boxlet.delta_template_sha256"),
            Some(&delta_digest)
        );
        // Composed artifact verifies (unsigned → valid).
        assert!(verify_template(&composed, Some(&tmp), None).valid);

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn compose_delta_wins_only_set_fields() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("boxlet-tplc2-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;

        // Base sets memory + timeout; delta sets only cpus.
        let base_policy = ExecutionPolicy {
            memory_bytes: Some(128 * 1024 * 1024),
            timeout: Some(std::time::Duration::from_secs(30)),
            ..ExecutionPolicy::default()
        };
        let delta_policy = ExecutionPolicy {
            cpus: Some(2.0),
            ..ExecutionPolicy::default()
        };
        let base = pack_template(&tmp, "base", Some(base_policy))?;
        let delta = pack_template(&tmp, "delta", Some(delta_policy))?;

        let composed = compose_templates(&base, &delta)?;
        let p = composed.policy.as_ref().expect("policy present");
        assert_eq!(p.memory_bytes, Some(128 * 1024 * 1024)); // inherited
        assert_eq!(p.timeout, Some(std::time::Duration::from_secs(30))); // inherited
        assert_eq!(p.cpus, Some(2.0)); // delta

        // Delta with NO policy inherits the base policy wholesale.
        let delta_nopolicy = pack_template(&tmp, "delta-np", None)?;
        let composed2 = compose_templates(&base, &delta_nopolicy)?;
        assert_eq!(
            composed2.policy.as_ref().and_then(|p| p.memory_bytes),
            Some(128 * 1024 * 1024)
        );

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn compose_rejects_invalid_signed_input() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let tmp = std::env::temp_dir().join(format!("boxlet-tplc3-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;

        let key_dir = tmp.join("keys");
        fs::create_dir_all(&key_dir)?;
        let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let signing = ed25519_dalek::SigningKey::generate(&mut rng);
        let verifying = signing.verifying_key();
        fs::write(key_dir.join("signing.key"), signing.to_bytes())?;
        fs::write(key_dir.join("signing.pub"), hex_lower(verifying.as_bytes()))?;
        let key = crate::receipt::load_key_from(&key_dir)?.expect("key must load");

        let base = pack_template(&tmp, "base", None)?;
        let mut delta = pack_template(&tmp, "delta", None)?;
        sign_template(&mut delta, &key)?;
        // Tamper after signing → signature invalid → compose must refuse.
        delta.name = "forged".to_string();

        assert!(compose_templates(&base, &delta).is_err());

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn template_index_reports_validity() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("boxlet-tpli-{}", unix_ms_now()));
        let _ = fs::remove_dir_all(&tmp);
        make_bundle(&tmp)?;
        let reg = tmp.join("registry");
        fs::create_dir_all(&reg)?;

        let good = pack_template(&tmp, "good-tpl", None)?;
        write_template(&reg.join("a-good.json"), &good)?;
        let mut bad = pack_template(&tmp, "bad-tpl", None)?;
        bad.name = "forged".to_string();
        // Unsigned forged still parses+verifies (no sig to break) — instead
        // write a corrupt-JSON file to exercise the parse-failure path.
        let _ = bad;
        fs::write(reg.join("b-broken.json"), b"{not json")?;
        fs::write(reg.join("c-notes.txt"), b"ignored")?;

        let index = build_template_index(&reg)?;
        assert_eq!(index.schema, "boxlet-template-index/v1");
        assert_eq!(index.templates.len(), 2); // .txt skipped
        let good_entry = index
            .templates
            .iter()
            .find(|e| e.file == "a-good.json")
            .expect("good entry");
        assert!(good_entry.parsed && good_entry.valid);
        assert_eq!(good_entry.name, "good-tpl");
        let bad_entry = index
            .templates
            .iter()
            .find(|e| e.file == "b-broken.json")
            .expect("bad entry");
        assert!(!bad_entry.parsed && !bad_entry.valid);
        assert_eq!(bad_entry.failed_checks, vec!["parse".to_string()]);

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }
}
