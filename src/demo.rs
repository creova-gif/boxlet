//! `boxlet demo` — one-command cinematic acceptance arc (V11-M3).
//!
//! Orchestrates the namespace-backend story end to end through the shared
//! [`Engine`]: snapshot the bundle workspace → race N candidate branches in
//! isolation → diff each candidate → promote the winner → verify the promoted
//! state. Emits a `boxlet-demo/v1` [`DemoReport`]; the arc is honest — a
//! failed candidate is reported as failed, and `ok` is only true when every
//! verification check passes.
//!
//! VM-backend arcs (serve → checkpoint → fork) are deliberately out of scope
//! here; they remain KVM-gated (ADR-022, `firecracker-spike` CI).

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::audit::{sha256_hex, sha256_json};
use crate::engine::{BranchSpec, Engine};
use crate::error::{BoxletError, Result};
use crate::oci::load_bundle_spec;
use crate::policy::ExecutionPolicy;
use crate::snapshot::{FsDiff, TreeManifest};
use crate::traits::RuntimeBackend;

/// Schema tag for demo reports.
pub const DEMO_SCHEMA: &str = "boxlet-demo/v1";

/// Default marker path (inside the container rootfs) candidates write to.
pub const DEFAULT_MARKER: &str = "/demo-result.txt";

/// A candidate branch in the demo race.
#[derive(Debug, Clone)]
pub struct DemoCandidateSpec {
    /// Shell command (`sh -c <CMD>`) run in the isolated branch.
    pub command: String,
    /// Expected marker file content after a successful run (`None` when the
    /// candidate is expected to fail or content cannot be verified).
    pub expected_marker: Option<String>,
}

/// The built-in three-candidate arc: one clean winner, one failing candidate,
/// one alternate passer that must not win (first-passing promotion order).
pub fn default_demo_candidates(marker: &str) -> Vec<DemoCandidateSpec> {
    vec![
        DemoCandidateSpec {
            command: format!("echo alpha > {marker} && echo candidate-a"),
            expected_marker: Some("alpha\n".to_string()),
        },
        DemoCandidateSpec {
            command: format!("echo bravo > {marker} && exit 1"),
            expected_marker: None,
        },
        DemoCandidateSpec {
            command: format!("echo charlie > {marker} && echo candidate-c"),
            expected_marker: Some("charlie\n".to_string()),
        },
    ]
}

/// Per-candidate outcome recorded in the report.
#[derive(Debug, Clone, Serialize)]
pub struct DemoCandidate {
    /// Branch identifier used for the isolated run.
    pub branch_id: String,
    /// Shell command that was executed.
    pub command: String,
    /// Process exit code (`None` when the run produced no exit status).
    pub exit_code: Option<i32>,
    /// SHA-256 of captured stdout.
    pub stdout_sha256: String,
    /// Number of filesystem changes the candidate produced vs. the base.
    pub changes: usize,
    /// Whether the candidate passed (exit 0, no timeout/OOM violations).
    pub passed: bool,
}

/// Post-promotion verification results.
#[derive(Debug, Clone, Serialize)]
pub struct DemoVerify {
    /// A winner branch was promoted back onto the bundle rootfs.
    pub promoted: bool,
    /// The winner's marker file exists in the bundle rootfs after promotion.
    pub winner_marker_present: bool,
    /// Marker content matches the winner candidate's expected payload
    /// (`None` when no expectation was recorded — unverifiable, not a failure).
    pub marker_content_matches: Option<bool>,
    /// Post-promotion `base → rootfs` diff equals the promoted diff.
    pub post_promote_diff_matches: bool,
    /// All applicable checks passed.
    pub ok: bool,
}

/// `boxlet-demo/v1` report.
#[derive(Debug, Clone, Serialize)]
pub struct DemoReport {
    /// Always [`DEMO_SCHEMA`].
    pub schema: String,
    /// Backend identity string (e.g. `linux-cgroup-v2`).
    pub backend: String,
    /// Bundle directory the demo ran against.
    pub bundle: PathBuf,
    /// SHA-256 over the canonical base [`TreeManifest`] JSON.
    pub base_manifest_sha256: String,
    /// Number of entries in the base manifest.
    pub base_entries: usize,
    /// Marker path (container-absolute) candidates wrote to.
    pub marker: String,
    /// Per-candidate race outcomes, in input order.
    pub candidates: Vec<DemoCandidate>,
    /// Identifier of the promoted winner branch, when one passed.
    pub promoted_branch_id: Option<String>,
    /// Filesystem diff applied to the bundle rootfs by promotion.
    pub promoted_diff: Option<FsDiff>,
    /// Post-promotion verification.
    pub verify: DemoVerify,
    /// True when promotion happened and every applicable check passed.
    pub ok: bool,
}

/// Resolves the bundle's rootfs directory the same way `run_branches` does.
fn resolve_rootfs(bundle: &Path) -> Result<PathBuf> {
    let spec = load_bundle_spec(bundle)?;
    let configured = spec
        .root()
        .as_ref()
        .map(|r| r.path().clone())
        .unwrap_or_else(|| PathBuf::from("rootfs"));
    Ok(if configured.is_absolute() {
        configured
    } else {
        bundle.join(configured)
    })
}

/// Runs the demo arc against `bundle` and returns the report.
///
/// `policy` supplies resource limits/concurrency; per-branch argv overrides
/// come from `candidates`. The first candidate with `exit_code == 0` and no
/// timeout/OOM violations is promoted (engine semantics).
pub fn run_demo<B: RuntimeBackend>(
    engine: &Engine<B>,
    bundle: &Path,
    candidates: &[DemoCandidateSpec],
    marker: &str,
    policy: &ExecutionPolicy,
) -> Result<DemoReport> {
    if candidates.is_empty() {
        return Err(BoxletError::InvalidPolicy {
            reason: "demo requires at least one candidate".to_string(),
        });
    }
    let marker_rel = marker.trim_start_matches('/');
    if marker_rel.is_empty()
        || Path::new(marker_rel)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || !marker_rel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(BoxletError::InvalidPolicy {
            reason: format!("invalid demo marker path '{marker}'"),
        });
    }
    policy.validate()?;

    let rootfs = resolve_rootfs(bundle)?;
    let base_manifest = TreeManifest::capture(&rootfs)?;
    let base_manifest_sha256 = sha256_json(&base_manifest)?;

    let specs: Vec<BranchSpec> = candidates
        .iter()
        .enumerate()
        .map(|(idx, cand)| {
            BranchSpec::new(format!("demo-candidate-{}", idx + 1)).with_args(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                cand.command.clone(),
            ])
        })
        .collect();

    let batch = engine.run_branches_with_promotion(bundle, &specs, policy, true)?;

    let candidate_results: Vec<DemoCandidate> = batch
        .branches
        .iter()
        .zip(candidates.iter())
        .map(|(res, cand)| DemoCandidate {
            branch_id: res.branch_id.clone(),
            command: cand.command.clone(),
            exit_code: res.execution.exit_code,
            stdout_sha256: sha256_hex(&res.execution.stdout),
            changes: res.fs_diff.total_changes(),
            passed: res.execution.exit_code == Some(0)
                && !res.execution.violations.timed_out
                && !res.execution.violations.oom_killed,
        })
        .collect();

    // ---- verify ---------------------------------------------------------
    let promoted = batch.promoted_branch_id.is_some();
    let marker_host = rootfs.join(marker_rel);
    let marker_bytes = std::fs::read(&marker_host).ok();
    let winner_idx = batch
        .promoted_branch_id
        .as_ref()
        .and_then(|id| batch.branches.iter().position(|b| &b.branch_id == id));
    let expected_marker = winner_idx
        .and_then(|i| candidates.get(i))
        .and_then(|c| c.expected_marker.as_ref().map(|s| s.as_bytes().to_vec()));
    let marker_content_matches =
        expected_marker.map(|expected| marker_bytes.as_deref() == Some(expected.as_slice()));

    let post_manifest = TreeManifest::capture(&rootfs)?;
    let post_diff = base_manifest.diff(&post_manifest);
    let post_promote_diff_matches = match &batch.promoted_diff {
        Some(expected) => *expected == post_diff,
        None => post_diff.is_empty(),
    };

    let verify = DemoVerify {
        promoted,
        winner_marker_present: marker_bytes.is_some(),
        marker_content_matches,
        post_promote_diff_matches,
        ok: promoted
            && marker_bytes.is_some()
            && marker_content_matches != Some(false)
            && post_promote_diff_matches,
    };

    let verify_ok = verify.ok;
    Ok(DemoReport {
        schema: DEMO_SCHEMA.to_string(),
        backend: engine.backend_name().to_string(),
        bundle: bundle.to_path_buf(),
        base_manifest_sha256,
        base_entries: base_manifest.entries.len(),
        marker: marker.to_string(),
        candidates: candidate_results,
        promoted_branch_id: batch.promoted_branch_id,
        promoted_diff: batch.promoted_diff,
        verify,
        ok: verify_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_candidates_have_one_failure_and_distinct_payloads() {
        let cands = default_demo_candidates(DEFAULT_MARKER);
        assert_eq!(cands.len(), 3);
        assert!(cands[0].command.contains("alpha"));
        assert!(cands[1].command.contains("exit 1"));
        assert_eq!(cands[0].expected_marker.as_deref(), Some("alpha\n"));
        assert_eq!(cands[2].expected_marker.as_deref(), Some("charlie\n"));
    }

    #[test]
    fn demo_schema_and_marker_defaults_are_stable() {
        assert_eq!(DEMO_SCHEMA, "boxlet-demo/v1");
        assert_eq!(DEFAULT_MARKER, "/demo-result.txt");
    }
}
