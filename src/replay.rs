//! `boxlet replay` — deterministic re-execution and semantic diffing of
//! `boxlet-receipt/v1` runs (V11-M3).
//!
//! A receipt pins content digests (`image`, `input`, `policy`, `spec`,
//! `stdout`, `stderr`) plus the execution outcome. Replay re-runs the same
//! bundle under a caller-supplied [`ExecutionPolicy`], recomputes every
//! digest, and emits a [`ReplayReport`] whose verdict is one of:
//!
//! - [`ReplayVerdict::ByteExact`] — every check passed with no tolerance.
//! - [`ReplayVerdict::SemanticMatch`] — all checks passed, but at least one
//!   output stream only matched under the declared [`ReplayTolerance`]
//!   (original bytes supplied via `--stdout-file`/`--stderr-file`).
//! - [`ReplayVerdict::Inconclusive`] — no hard failure, but at least one
//!   check could not be decided (e.g. an output digest differs and no
//!   original bytes were provided for a semantic diff).
//! - [`ReplayVerdict::Diverged`] — at least one deterministic check failed.
//!
//! The verdict never reports a false pass: digest mismatches without
//! original bytes are `Inconclusive`, not `Pass`.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::audit::{sha256_hex, sha256_json};
use crate::error::{BoxletError, Result};
use crate::policy::{ExecutionPolicy, ExecutionResult, ResolvedRunSpec};
use crate::receipt::{verify_receipt, Receipt, RECEIPT_SCHEMA};

/// Schema tag for replay reports.
pub const REPLAY_SCHEMA: &str = "boxlet-replay/v1";

/// Outcome classification for a replay comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayVerdict {
    /// Every performed check passed byte-for-byte.
    ByteExact,
    /// Every check passed; at least one stream matched only under the
    /// declared tolerance with caller-supplied original bytes.
    SemanticMatch,
    /// No hard failure, but at least one check was undecidable.
    Inconclusive,
    /// At least one deterministic check failed.
    Diverged,
}

/// Status of a single replay check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The check passed.
    Pass,
    /// The check failed — a real divergence.
    Fail,
    /// The check was not applicable (e.g. the receipt recorded `null`).
    Skip,
    /// The check could not be decided from available evidence.
    Inconclusive,
}

/// Declared tolerance policy for non-deterministic aspects of a run.
///
/// All fields default to strict (`false`/`None`): byte digests must match
/// exactly unless the caller explicitly relaxes comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayTolerance {
    /// Normalize `\r\n` and `\r` to `\n` before comparing streams.
    pub normalize_line_endings: bool,
    /// Trim trailing spaces/tabs on each line before comparing streams.
    pub trim_trailing_whitespace: bool,
    /// Allowed absolute difference between recorded and observed
    /// `duration_ms`. `None` skips the duration check entirely.
    pub duration_tolerance_ms: Option<u64>,
}

/// One named check inside a [`ReplayReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayCheck {
    /// Check name (e.g. `image_digest`, `stdout`, `exit_code`).
    pub name: String,
    /// Check outcome.
    pub status: CheckStatus,
    /// Human-readable evidence.
    pub detail: String,
}

/// Digest summary of the re-execution, for audit correlation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunSummary {
    /// Container id used for the re-execution.
    pub container_id: String,
    /// Observed exit code.
    pub exit_code: Option<i32>,
    /// Observed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// `sha256:`-prefixed digest of captured stdout (`None` when empty).
    pub stdout_digest: Option<String>,
    /// `sha256:`-prefixed digest of captured stderr (`None` when empty).
    pub stderr_digest: Option<String>,
}

/// The `boxlet-replay/v1` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// Always [`REPLAY_SCHEMA`].
    pub schema: String,
    /// `receipt_id` of the replayed receipt.
    pub receipt_id: String,
    /// Overall verdict.
    pub verdict: ReplayVerdict,
    /// Tolerance policy applied during comparison.
    pub tolerance: ReplayTolerance,
    /// Per-check results.
    pub checks: Vec<ReplayCheck>,
    /// Summary of the re-execution.
    pub rerun: RerunSummary,
}

/// Inputs required to build a [`ReplayReport`].
#[derive(Debug, Clone)]
pub struct ReplayInputs<'a> {
    /// The receipt being replayed.
    pub receipt: &'a Receipt,
    /// OCI bundle directory used for the re-execution.
    pub bundle: &'a Path,
    /// Resolved run spec produced for the re-execution.
    pub resolved: &'a ResolvedRunSpec,
    /// Execution policy applied to the re-execution.
    pub policy: &'a ExecutionPolicy,
    /// Observed execution result.
    pub result: &'a ExecutionResult,
    /// Backend identity string of the re-executing engine.
    pub backend: &'a str,
    /// Original stdout bytes from the receipted run, when available.
    pub original_stdout: Option<&'a [u8]>,
    /// Original stderr bytes from the receipted run, when available.
    pub original_stderr: Option<&'a [u8]>,
    /// Declared tolerance policy.
    pub tolerance: ReplayTolerance,
}

fn digest_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Recomputes the `image_digest` binding: `sha256:` digest of
/// `<bundle>/config.json` (`None` when unreadable), matching
/// `receipt::build_receipt`.
pub fn image_digest(bundle: &Path) -> Option<String> {
    fs::read(bundle.join("config.json"))
        .ok()
        .map(|bytes| digest_prefixed(&bytes))
}

/// Recomputes the `input_digest` binding: bare-hex SHA-256 over canonical
/// `{args, env, cwd}` of the resolved spec process.
pub fn input_digest(resolved: &ResolvedRunSpec) -> Result<String> {
    let process = resolved.oci_spec.process().as_ref();
    sha256_json(&serde_json::json!({
        "args": process.and_then(|p| p.args().clone()).unwrap_or_default(),
        "env": process.and_then(|p| p.env().clone()).unwrap_or_default(),
        "cwd": process.map(|p| p.cwd().to_string_lossy().into_owned()).unwrap_or_default(),
    }))
}

/// Recomputes the `policy_digest` binding: bare-hex SHA-256 of the
/// canonical `ExecutionPolicy` JSON.
pub fn policy_digest(policy: &ExecutionPolicy) -> Result<String> {
    sha256_json(policy)
}

/// Recomputes the `spec_digest` binding: bare-hex SHA-256 over the resolved
/// spec policy projection, matching `receipt::build_receipt`.
pub fn spec_digest(resolved: &ResolvedRunSpec) -> Result<String> {
    sha256_json(&serde_json::json!({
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
    }))
}

/// Applies the declared stream tolerances to raw output bytes.
pub fn normalize_stream(bytes: &[u8], tolerance: &ReplayTolerance) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if tolerance.normalize_line_endings {
        let mut normalized = Vec::with_capacity(out.len());
        let mut i = 0;
        while i < out.len() {
            if out[i] == b'\r' {
                normalized.push(b'\n');
                if out.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
            } else {
                normalized.push(out[i]);
            }
            i += 1;
        }
        out = normalized;
    }
    if tolerance.trim_trailing_whitespace {
        let mut normalized = Vec::with_capacity(out.len());
        for line in out.split(|b| *b == b'\n') {
            let mut end = line.len();
            while end > 0 && matches!(line[end - 1], b' ' | b'\t') {
                end -= 1;
            }
            normalized.extend_from_slice(&line[..end]);
            normalized.push(b'\n');
        }
        // `split` always yields a final segment; the newline appended after
        // it is spurious.
        normalized.pop();
        out = normalized;
    }
    out
}

fn check(name: &str, status: CheckStatus, detail: impl Into<String>) -> ReplayCheck {
    ReplayCheck {
        name: name.to_string(),
        status,
        detail: detail.into(),
    }
}

fn digest_check(name: &str, expected: &str, actual: Result<String>) -> ReplayCheck {
    match actual {
        Ok(actual) if actual == expected => {
            check(name, CheckStatus::Pass, format!("digest match ({actual})"))
        }
        Ok(actual) => check(
            name,
            CheckStatus::Fail,
            format!("digest mismatch: receipt={expected} rerun={actual}"),
        ),
        Err(e) => check(
            name,
            CheckStatus::Inconclusive,
            format!("could not recompute digest: {e}"),
        ),
    }
}

/// Compares one output stream against its pinned digest.
///
/// Returns the check plus whether the declared tolerance was needed to
/// reach a pass (used to distinguish `SemanticMatch` from `ByteExact`).
fn stream_check(
    name: &str,
    expected_digest: Option<&str>,
    actual: &[u8],
    tolerance: &ReplayTolerance,
    original: Option<&[u8]>,
) -> (ReplayCheck, bool) {
    let Some(expected) = expected_digest else {
        return (
            check(
                name,
                CheckStatus::Skip,
                "receipt recorded no digest (stream was empty)",
            ),
            false,
        );
    };
    let actual_digest = digest_prefixed(actual);
    if actual_digest == expected {
        return (
            check(
                name,
                CheckStatus::Pass,
                format!("digest match ({expected})"),
            ),
            false,
        );
    }
    match original {
        Some(orig) => {
            if normalize_stream(orig, tolerance) == normalize_stream(actual, tolerance) {
                (
                    check(
                        name,
                        CheckStatus::Pass,
                        "semantic match under declared tolerance \
                         (byte digest differs)",
                    ),
                    true,
                )
            } else {
                (
                    check(
                        name,
                        CheckStatus::Fail,
                        format!(
                            "outputs diverge beyond tolerance \
                             (receipt={expected} rerun={actual_digest})"
                        ),
                    ),
                    false,
                )
            }
        }
        None => (
            check(
                name,
                CheckStatus::Inconclusive,
                format!(
                    "digest mismatch (receipt={expected} rerun={actual_digest}); \
                     provide original stream bytes for a semantic diff"
                ),
            ),
            false,
        ),
    }
}

/// Builds a [`ReplayReport`] comparing a fresh [`ExecutionResult`] against
/// the bindings pinned by `receipt`.
///
/// Fails early with [`BoxletError::Receipt`] when the receipt schema is not
/// `boxlet-receipt/v1`.
pub fn build_report(inputs: ReplayInputs<'_>) -> Result<ReplayReport> {
    let ReplayInputs {
        receipt,
        bundle,
        resolved,
        policy,
        result,
        backend,
        original_stdout,
        original_stderr,
        tolerance,
    } = inputs;

    if receipt.schema != RECEIPT_SCHEMA {
        return Err(BoxletError::Receipt {
            reason: format!(
                "expected receipt schema '{RECEIPT_SCHEMA}', got '{}'",
                receipt.schema
            ),
        });
    }

    let mut checks = Vec::new();
    let mut tolerance_applied = false;

    // Attestation: only evaluated when a signature is present. An invalid
    // signature is a hard failure (tampered receipt); an unsigned receipt
    // is skipped — replay compares content, not provenance.
    if receipt.signature.is_some() {
        let report = verify_receipt(receipt, None);
        if report.valid {
            checks.push(check(
                "signature",
                CheckStatus::Pass,
                "embedded ed25519 signature verifies",
            ));
        } else {
            checks.push(check(
                "signature",
                CheckStatus::Fail,
                "embedded signature does NOT verify — receipt may be tampered",
            ));
        }
    } else {
        checks.push(check(
            "signature",
            CheckStatus::Skip,
            "receipt is unsigned; attestation not evaluated",
        ));
    }

    // Content bindings.
    let expected_image = receipt.bindings.image_digest.as_deref();
    let actual_image = image_digest(bundle);
    match (expected_image, actual_image.as_deref()) {
        (None, None) => checks.push(check(
            "image_digest",
            CheckStatus::Skip,
            "no image digest recorded",
        )),
        (Some(exp), Some(act)) if exp == act => checks.push(check(
            "image_digest",
            CheckStatus::Pass,
            format!("digest match ({exp})"),
        )),
        (exp, act) => checks.push(check(
            "image_digest",
            CheckStatus::Fail,
            format!(
                "image digest mismatch: receipt={} rerun={}",
                exp.unwrap_or("null"),
                act.unwrap_or("null")
            ),
        )),
    }

    checks.push(digest_check(
        "input_digest",
        &receipt.bindings.input_digest,
        input_digest(resolved),
    ));
    checks.push(digest_check(
        "policy_digest",
        &receipt.bindings.policy_digest,
        policy_digest(policy),
    ));
    checks.push(digest_check(
        "spec_digest",
        &receipt.bindings.spec_digest,
        spec_digest(resolved),
    ));

    // Output streams.
    let (stdout_check, stdout_semantic) = stream_check(
        "stdout",
        receipt.bindings.stdout_digest.as_deref(),
        &result.stdout,
        &tolerance,
        original_stdout,
    );
    tolerance_applied |= stdout_semantic;
    checks.push(stdout_check);

    let (stderr_check, stderr_semantic) = stream_check(
        "stderr",
        receipt.bindings.stderr_digest.as_deref(),
        &result.stderr,
        &tolerance,
        original_stderr,
    );
    tolerance_applied |= stderr_semantic;
    checks.push(stderr_check);

    // Truncation flags are part of the capture contract.
    let truncation_ok = result.stdout_truncated == receipt.bindings.stdout_truncated
        && result.stderr_truncated == receipt.bindings.stderr_truncated;
    checks.push(if truncation_ok {
        check(
            "output_truncation",
            CheckStatus::Pass,
            format!(
                "stdout_truncated={} stderr_truncated={}",
                result.stdout_truncated, result.stderr_truncated
            ),
        )
    } else {
        check(
            "output_truncation",
            CheckStatus::Fail,
            format!(
                "truncation flags differ: receipt(stdout={},stderr={}) \
                 rerun(stdout={},stderr={})",
                receipt.bindings.stdout_truncated,
                receipt.bindings.stderr_truncated,
                result.stdout_truncated,
                result.stderr_truncated
            ),
        )
    });

    // Execution outcome.
    checks.push(if result.exit_code == receipt.result.exit_code {
        check(
            "exit_code",
            CheckStatus::Pass,
            format!("exit_code={:?}", result.exit_code),
        )
    } else {
        check(
            "exit_code",
            CheckStatus::Fail,
            format!(
                "exit_code mismatch: receipt={:?} rerun={:?}",
                receipt.result.exit_code, result.exit_code
            ),
        )
    });

    checks.push(if result.violations == receipt.result.violations {
        check("violations", CheckStatus::Pass, "violation flags match")
    } else {
        check(
            "violations",
            CheckStatus::Fail,
            format!(
                "violations differ: receipt={:?} rerun={:?}",
                receipt.result.violations, result.violations
            ),
        )
    });

    // Duration is inherently noisy: only decisive inside a declared
    // tolerance; outside it the check is inconclusive rather than failed.
    let rerun_duration_ms = u64::try_from(result.usage.duration.as_millis()).unwrap_or(u64::MAX);
    match tolerance.duration_tolerance_ms {
        Some(max_delta) => {
            let delta = rerun_duration_ms.abs_diff(receipt.result.duration_ms);
            if delta <= max_delta {
                checks.push(check(
                    "duration_ms",
                    CheckStatus::Pass,
                    format!(
                        "duration_ms={} delta={}ms within {}ms tolerance",
                        rerun_duration_ms, delta, max_delta
                    ),
                ));
            } else {
                checks.push(check(
                    "duration_ms",
                    CheckStatus::Inconclusive,
                    format!(
                        "duration_ms={} vs receipt={} (delta={}ms exceeds {}ms tolerance)",
                        rerun_duration_ms, receipt.result.duration_ms, delta, max_delta
                    ),
                ));
            }
        }
        None => checks.push(check(
            "duration_ms",
            CheckStatus::Skip,
            "no --duration-tolerance-ms declared",
        )),
    }

    // Informational: backend and teardown differences are environmental.
    if backend == receipt.bindings.backend {
        checks.push(check(
            "backend",
            CheckStatus::Pass,
            format!("backend={} matches receipt", receipt.bindings.backend),
        ));
    } else {
        checks.push(check(
            "backend",
            CheckStatus::Inconclusive,
            format!(
                "backend differs: receipt={} rerun={} (cross-backend replay)",
                receipt.bindings.backend, backend
            ),
        ));
    }

    if result.cleanup == receipt.result.cleanup {
        checks.push(check(
            "cleanup",
            CheckStatus::Pass,
            format!("cleanup={:?}", result.cleanup),
        ));
    } else {
        checks.push(check(
            "cleanup",
            CheckStatus::Inconclusive,
            format!(
                "cleanup differs: receipt={:?} rerun={:?} (environmental)",
                receipt.result.cleanup, result.cleanup
            ),
        ));
    }

    let verdict = if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        ReplayVerdict::Diverged
    } else if checks.iter().any(|c| c.status == CheckStatus::Inconclusive) {
        ReplayVerdict::Inconclusive
    } else if tolerance_applied {
        ReplayVerdict::SemanticMatch
    } else {
        ReplayVerdict::ByteExact
    };

    Ok(ReplayReport {
        schema: REPLAY_SCHEMA.to_string(),
        receipt_id: receipt.receipt_id.clone(),
        verdict,
        tolerance,
        checks,
        rerun: RerunSummary {
            container_id: result.container_id.clone(),
            exit_code: result.exit_code,
            duration_ms: rerun_duration_ms,
            stdout_digest: (!result.stdout.is_empty()).then(|| digest_prefixed(&result.stdout)),
            stderr_digest: (!result.stderr.is_empty()).then(|| digest_prefixed(&result.stderr)),
        },
    })
}

/// Renders a [`ReplayReport`] as human-readable output.
pub fn explain_report(report: &ReplayReport) -> String {
    let mut out = String::new();
    let verdict = match report.verdict {
        ReplayVerdict::ByteExact => "byte_exact",
        ReplayVerdict::SemanticMatch => "semantic_match",
        ReplayVerdict::Inconclusive => "inconclusive",
        ReplayVerdict::Diverged => "diverged",
    };
    out.push_str(&format!(
        "receipt={} verdict={} rerun_container={} exit_code={:?} duration_ms={}\n",
        report.receipt_id,
        verdict,
        report.rerun.container_id,
        report.rerun.exit_code,
        report.rerun.duration_ms,
    ));
    for c in &report.checks {
        let tag = match c.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skip => "SKIP",
            CheckStatus::Inconclusive => "INCONCLUSIVE",
        };
        out.push_str(&format!("  [{tag}] {}: {}\n", c.name, c.detail));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{merge_policy_with_spec, CleanupStatus, PolicyViolations, ResourceUsage};
    use crate::receipt::build_receipt;
    use oci_spec::runtime::Spec;
    use std::time::Duration;

    fn fixture() -> (
        tempfile::TempDir,
        Receipt,
        ResolvedRunSpec,
        ExecutionPolicy,
        ExecutionResult,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("config.json"), b"{\"ociVersion\":\"1.0\"}").unwrap();

        let policy = ExecutionPolicy::default();
        let resolved = merge_policy_with_spec(&Spec::default(), &policy).unwrap();
        let result = ExecutionResult {
            container_id: "orig-run".to_string(),
            exit_code: Some(0),
            stdout: b"hello\n".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            usage: ResourceUsage {
                duration: Duration::from_millis(42),
                memory_peak_bytes: Some(1024),
                cpu_usage_usec: None,
                psi: None,
            },
            violations: PolicyViolations::default(),
            cleanup: CleanupStatus::Clean,
        };
        let receipt = build_receipt(
            "orig-run",
            "test-backend",
            &bundle,
            &resolved,
            &policy,
            &result,
            None,
            None,
        )
        .unwrap();
        (dir, receipt, resolved, policy, result)
    }

    fn inputs<'a>(
        receipt: &'a Receipt,
        bundle: &'a Path,
        resolved: &'a ResolvedRunSpec,
        policy: &'a ExecutionPolicy,
        result: &'a ExecutionResult,
        tolerance: ReplayTolerance,
    ) -> ReplayInputs<'a> {
        ReplayInputs {
            receipt,
            bundle,
            resolved,
            policy,
            result,
            backend: "test-backend",
            original_stdout: None,
            original_stderr: None,
            tolerance,
        }
    }

    #[test]
    fn byte_exact_replay_passes_all_checks() {
        let (dir, receipt, resolved, policy, result) = fixture();
        let bundle = dir.path().join("bundle");
        let report = build_report(inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance::default(),
        ))
        .unwrap();
        assert_eq!(
            report.verdict,
            ReplayVerdict::ByteExact,
            "{:?}",
            report.checks
        );
        assert!(report.checks.iter().all(|c| c.status != CheckStatus::Fail));
    }

    #[test]
    fn exit_code_divergence_is_diverged() {
        let (dir, receipt, resolved, policy, mut result) = fixture();
        let bundle = dir.path().join("bundle");
        result.exit_code = Some(1);
        let report = build_report(inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance::default(),
        ))
        .unwrap();
        assert_eq!(report.verdict, ReplayVerdict::Diverged);
    }

    #[test]
    fn stdout_digest_mismatch_without_original_is_inconclusive() {
        let (dir, receipt, resolved, policy, mut result) = fixture();
        let bundle = dir.path().join("bundle");
        result.stdout = b"different\n".to_vec();
        let report = build_report(inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance::default(),
        ))
        .unwrap();
        assert_eq!(report.verdict, ReplayVerdict::Inconclusive);
        let stdout = report.checks.iter().find(|c| c.name == "stdout").unwrap();
        assert_eq!(stdout.status, CheckStatus::Inconclusive);
    }

    #[test]
    fn semantic_match_with_original_bytes_and_tolerance() {
        let (dir, receipt, resolved, policy, mut result) = fixture();
        let bundle = dir.path().join("bundle");
        // Rerun output differs only in trailing whitespace per line.
        result.stdout = b"hello   \n".to_vec();
        let mut inp = inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance {
                normalize_line_endings: true,
                trim_trailing_whitespace: true,
                duration_tolerance_ms: None,
            },
        );
        inp.original_stdout = Some(b"hello\n");
        let report = build_report(inp).unwrap();
        assert_eq!(
            report.verdict,
            ReplayVerdict::SemanticMatch,
            "{:?}",
            report.checks
        );
    }

    #[test]
    fn semantic_mismatch_stays_diverged() {
        let (dir, receipt, resolved, policy, mut result) = fixture();
        let bundle = dir.path().join("bundle");
        result.stdout = b"goodbye\n".to_vec();
        let mut inp = inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance {
                trim_trailing_whitespace: true,
                ..ReplayTolerance::default()
            },
        );
        inp.original_stdout = Some(b"hello\n");
        let report = build_report(inp).unwrap();
        assert_eq!(report.verdict, ReplayVerdict::Diverged);
    }

    #[test]
    fn duration_outside_tolerance_is_inconclusive_not_failed() {
        let (dir, receipt, resolved, policy, mut result) = fixture();
        let bundle = dir.path().join("bundle");
        result.usage.duration = Duration::from_millis(10_000);
        let report = build_report(inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance {
                duration_tolerance_ms: Some(100),
                ..ReplayTolerance::default()
            },
        ))
        .unwrap();
        assert_eq!(report.verdict, ReplayVerdict::Inconclusive);
        let dur = report
            .checks
            .iter()
            .find(|c| c.name == "duration_ms")
            .unwrap();
        assert_eq!(dur.status, CheckStatus::Inconclusive);
    }

    #[test]
    fn wrong_receipt_schema_is_rejected() {
        let (dir, mut receipt, resolved, policy, result) = fixture();
        let bundle = dir.path().join("bundle");
        receipt.schema = "other/v9".to_string();
        assert!(build_report(inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance::default(),
        ))
        .is_err());
    }

    #[test]
    fn normalize_stream_line_endings_and_trailing_ws() {
        let tol = ReplayTolerance {
            normalize_line_endings: true,
            trim_trailing_whitespace: true,
            duration_tolerance_ms: None,
        };
        assert_eq!(
            normalize_stream(b"a\r\nb\r\nc  \n", &tol),
            b"a\nb\nc\n".to_vec()
        );
        let strict = ReplayTolerance::default();
        assert_eq!(normalize_stream(b"a\r\nb", &strict), b"a\r\nb".to_vec());
    }

    #[test]
    fn report_roundtrips_through_json() {
        let (dir, receipt, resolved, policy, result) = fixture();
        let bundle = dir.path().join("bundle");
        let report = build_report(inputs(
            &receipt,
            &bundle,
            &resolved,
            &policy,
            &result,
            ReplayTolerance::default(),
        ))
        .unwrap();
        let text = serde_json::to_string_pretty(&report).unwrap();
        let parsed: ReplayReport = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, report);
        assert_eq!(parsed.schema, REPLAY_SCHEMA);
    }
}
