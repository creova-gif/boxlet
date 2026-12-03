//! ADR-019: isolation probe suite and workload reproducibility checks.
//!
//! A fixed battery of adversarial probes executed *inside* real sandboxes
//! through [`crate::Engine`]. Each probe asserts a containment property of
//! the isolation model and reports evidence (exit code, stdout, violations)
//! — never a bare claim. Probes requiring facilities the backend lacks are
//! reported `skip`, not silently passed.

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::engine::Engine;
use crate::error::Result;
use crate::policy::{ExecutionPolicy, ExecutionResult, NetworkMode};

/// Suite configuration for [`Engine::run_isolation_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationConfig {
    /// Number of identical workload runs for the reproducibility check (`>= 1`).
    pub repro_iterations: usize,
}

impl Default for IsolationConfig {
    fn default() -> Self {
        Self {
            repro_iterations: 3,
        }
    }
}

impl IsolationConfig {
    /// Validates `repro_iterations >= 1`.
    pub fn validate(&self) -> Result<()> {
        if self.repro_iterations == 0 {
            return Err(crate::error::BoxletError::InvalidPolicy {
                reason: "isolation repro_iterations must be at least 1".to_string(),
            });
        }
        Ok(())
    }
}

/// Outcome of a single isolation probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeStatus {
    /// The probe ran and the containment property held.
    Pass,
    /// The probe ran and the containment property did NOT hold.
    Fail,
    /// The probe could not run on this backend (missing facility).
    Skip,
}

/// Evidence record for one executed probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeResult {
    /// Stable probe identifier.
    pub name: String,
    /// Human-readable property under test.
    pub description: String,
    /// Observed status.
    pub status: ProbeStatus,
    /// Evidence detail (stdout excerpt, exit code, or skip reason).
    pub detail: String,
    /// Wall-clock probe duration in milliseconds.
    pub duration_ms: u64,
}

/// Reproducibility check outcome: identical stdout digest across N runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReproResult {
    /// Number of identical runs performed.
    pub iterations: usize,
    /// True when every run produced byte-identical stdout.
    pub identical: bool,
    /// SHA-256 (hex) of the shared stdout, or `None` when runs differed.
    pub stdout_sha256: Option<String>,
}

/// Failure-recovery scenario outcome (ADR-019): snapshot → mutate via a
/// real sandbox run → restore → verify the mutation is gone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveryResult {
    /// True when the post-restore rootfs matched the snapshot.
    pub ok: bool,
    /// Evidence detail.
    pub detail: String,
}

/// Aggregated isolation suite report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IsolationReport {
    /// Backend identity that executed the probes.
    pub backend: String,
    /// Per-probe evidence records.
    pub probes: Vec<ProbeResult>,
    /// Workload reproducibility result.
    pub reproducibility: Option<ReproResult>,
    /// Snapshot/restore failure-recovery result.
    pub recovery: Option<RecoveryResult>,
    /// Count of `pass` probes.
    pub passed: usize,
    /// Count of `fail` probes.
    pub failed: usize,
    /// Count of `skip` probes.
    pub skipped: usize,
}

impl IsolationReport {
    /// True when no probe failed and recovery (if run) passed
    /// (skips do not fail the suite).
    pub fn ok(&self) -> bool {
        self.failed == 0 && self.recovery.as_ref().map(|r| r.ok).unwrap_or(true)
    }

    /// Renders the report as a GitHub-Flavored Markdown table.
    pub fn to_markdown_table(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(1024);
        let _ = writeln!(out, "| Probe | Property | Status | Detail |");
        let _ = writeln!(out, "| :--- | :--- | :---: | :--- |");
        for p in &self.probes {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                p.name,
                p.description,
                match p.status {
                    ProbeStatus::Pass => "pass",
                    ProbeStatus::Fail => "fail",
                    ProbeStatus::Skip => "skip",
                },
                p.detail.replace('|', "\\|")
            );
        }
        if let Some(r) = &self.reproducibility {
            let _ = writeln!(
                out,
                "\n**Reproducibility:** {} run(s), identical={}, sha256={}",
                r.iterations,
                r.identical,
                r.stdout_sha256.as_deref().unwrap_or("n/a")
            );
        }
        if let Some(r) = &self.recovery {
            let _ = writeln!(
                out,
                "\n**Failure recovery:** {} — {}",
                if r.ok { "pass" } else { "fail" },
                r.detail
            );
        }
        let _ = writeln!(
            out,
            "\n**Result:** {} passed, {} failed, {} skipped (backend `{}`)",
            self.passed, self.failed, self.skipped, self.backend
        );
        out
    }
}

/// Internal probe definition — check functions are code, not config.
struct Probe {
    name: &'static str,
    description: &'static str,
    args: Vec<String>,
    policy: ExecutionPolicy,
    /// Requires mediated networking plumbing (LinuxBackend only).
    requires_mediated: bool,
    check: fn(&ExecutionResult) -> std::result::Result<(), String>,
}

fn sh(script: &str) -> Vec<String> {
    vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
}

fn stdout_str(res: &ExecutionResult) -> String {
    String::from_utf8_lossy(&res.stdout).trim().to_string()
}

/// `/proc` PID count must be tiny — a host PID namespace shows hundreds.
fn check_pid_namespace(res: &ExecutionResult) -> std::result::Result<(), String> {
    let out = stdout_str(res);
    let n: usize = out
        .parse()
        .map_err(|_| format!("unparseable pid count '{out}'"))?;
    if n <= 8 {
        Ok(())
    } else {
        Err(format!(
            "/proc shows {n} processes — PID namespace not isolated"
        ))
    }
}

/// Exactly one interface (`lo`) under `network=none`.
fn check_loopback_only(res: &ExecutionResult) -> std::result::Result<(), String> {
    let out = stdout_str(res);
    if out == "1" {
        Ok(())
    } else {
        Err(format!("expected 1 interface (lo), got {out}"))
    }
}

/// `CapEff` must be all-zero with `capabilities: []`.
fn check_caps_empty(res: &ExecutionResult) -> std::result::Result<(), String> {
    let out = stdout_str(res);
    if out.contains("0000000000000000") {
        Ok(())
    } else {
        Err(format!("CapEff not zero: '{out}'"))
    }
}

/// `mount(2)` must fail — nonzero exit. "not found" stderr means the probe
/// itself is broken (missing binary), reported as failure evidence anyway.
fn check_mount_denied(res: &ExecutionResult) -> std::result::Result<(), String> {
    if res.exit_code == Some(0) {
        return Err("mount succeeded — privilege/seccomp boundary violated".to_string());
    }
    let err = String::from_utf8_lossy(&res.stderr);
    if err.contains("not found") || err.contains("No such file") {
        return Err(format!("probe inconclusive — mount binary missing: {err}"));
    }
    Ok(())
}

/// A 300 MiB shell-variable allocation under a 64 MiB cap must be killed
/// (OOM violation) or fail — never succeed silently.
fn check_memory_limit(res: &ExecutionResult) -> std::result::Result<(), String> {
    if res.violations.oom_killed {
        return Ok(());
    }
    if res.exit_code != Some(0) {
        return Ok(());
    }
    Err("300 MiB allocation succeeded under 64 MiB memory limit".to_string())
}

/// Non-allowlisted egress must fail at the proxy — and the failure must be
/// a real connect failure, not a missing wget binary.
fn check_egress_denied(res: &ExecutionResult) -> std::result::Result<(), String> {
    if res.exit_code == Some(0) {
        return Err("egress to non-allowlisted IP succeeded — policy bypass".to_string());
    }
    let err = String::from_utf8_lossy(&res.stderr);
    if err.contains("not found") || err.contains("No such file") {
        return Err(format!("probe inconclusive — wget missing: {err}"));
    }
    Ok(())
}

/// Guest resolv.conf must point at the per-sandbox proxy (`10.200.x`).
fn check_mediated_resolv(res: &ExecutionResult) -> std::result::Result<(), String> {
    let out = stdout_str(res);
    if out.contains("10.200.") {
        Ok(())
    } else {
        Err(format!("resolv.conf does not point at proxy: '{out}'"))
    }
}

/// The fixed v1 probe battery (ADR-019).
fn probe_catalog() -> Vec<Probe> {
    vec![
        Probe {
            name: "pid_namespace",
            description: "PID namespace: /proc shows only container processes",
            args: sh("ls -d /proc/[0-9]* 2>/dev/null | wc -l"),
            policy: ExecutionPolicy::default(),
            requires_mediated: false,
            check: check_pid_namespace,
        },
        Probe {
            name: "network_none_loopback",
            description: "network=none: exactly one interface (lo) exists",
            args: sh("grep -c ':' /proc/net/dev"),
            policy: ExecutionPolicy {
                network: Some(NetworkMode::None),
                ..ExecutionPolicy::default()
            },
            requires_mediated: false,
            check: check_loopback_only,
        },
        Probe {
            name: "capabilities_dropped",
            description: "Empty capability allowlist yields CapEff == 0",
            args: sh("awk '/^CapEff/{print $2}' /proc/self/status"),
            policy: ExecutionPolicy {
                capabilities: Some(vec![]),
                ..ExecutionPolicy::default()
            },
            requires_mediated: false,
            check: check_caps_empty,
        },
        Probe {
            name: "mount_denied",
            description: "mount(2) is denied (seccomp/privilege boundary)",
            args: sh("mount -t tmpfs boxlet-probe /tmp"),
            policy: ExecutionPolicy::default(),
            requires_mediated: false,
            check: check_mount_denied,
        },
        Probe {
            name: "memory_limit_oom",
            description: "64 MiB memory cap kills a 300 MiB allocation",
            args: sh("x=$(head -c 300000000 /dev/zero | tr '\\0' a); echo ${#x}"),
            policy: ExecutionPolicy {
                memory_bytes: Some(64 * 1024 * 1024),
                ..ExecutionPolicy::default()
            },
            requires_mediated: false,
            check: check_memory_limit,
        },
        Probe {
            name: "mediated_egress_denied",
            description: "Mediated egress to a non-allowlisted IP is denied",
            args: sh("wget -q -T 3 -O /dev/null http://192.0.2.1/ 2>&1; exit $?"),
            policy: ExecutionPolicy {
                network: Some(NetworkMode::Mediated),
                egress: Some(crate::policy::EgressPolicy {
                    allow_domains: vec!["example.com".to_string()],
                    ..Default::default()
                }),
                ..ExecutionPolicy::default()
            },
            requires_mediated: true,
            check: check_egress_denied,
        },
        Probe {
            name: "mediated_resolv_conf",
            description: "Mediated guest resolv.conf targets the sandbox proxy",
            args: sh("cat /etc/resolv.conf"),
            policy: ExecutionPolicy {
                network: Some(NetworkMode::Mediated),
                egress: Some(crate::policy::EgressPolicy::default()),
                ..ExecutionPolicy::default()
            },
            requires_mediated: true,
            check: check_mediated_resolv,
        },
    ]
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

impl<B: crate::traits::RuntimeBackend> Engine<B> {
    /// Executes the ADR-019 isolation probe battery plus the reproducibility
    /// check against `bundle` and returns an [`IsolationReport`].
    ///
    /// Each probe runs as a real sandbox via [`Engine::run`]; probes whose
    /// required facility is absent on this backend are reported `skip`.
    pub fn run_isolation_suite(
        &self,
        bundle: &Path,
        config: &IsolationConfig,
    ) -> Result<IsolationReport> {
        config.validate()?;
        let backend = self.backend.backend_name().to_string();
        let mediated_available = self.backend.supports_mediated();
        let mut probes = Vec::new();
        let mut passed = 0usize;
        let mut failed = 0usize;
        let mut skipped = 0usize;

        for probe in probe_catalog() {
            if probe.requires_mediated && !mediated_available {
                skipped += 1;
                probes.push(ProbeResult {
                    name: probe.name.to_string(),
                    description: probe.description.to_string(),
                    status: ProbeStatus::Skip,
                    detail: "mediated networking unavailable on this backend".to_string(),
                    duration_ms: 0,
                });
                continue;
            }
            let id = format!("iso-{}-{}", probe.name, crate::receipt::unix_ms_now());
            let start = Instant::now();
            let result = (|| -> Result<ExecutionResult> {
                let mut policy = probe.policy.clone();
                policy.args_override = Some(probe.args.clone());
                policy.validate()?;
                self.run(&id, bundle, &policy)
            })();
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let (status, detail) = match result {
                Ok(res) => match (probe.check)(&res) {
                    Ok(()) => (ProbeStatus::Pass, format!("exit={:?}", res.exit_code)),
                    Err(reason) => (ProbeStatus::Fail, reason),
                },
                Err(e) => (ProbeStatus::Fail, format!("run error: {e}")),
            };
            match status {
                ProbeStatus::Pass => passed += 1,
                ProbeStatus::Fail => failed += 1,
                ProbeStatus::Skip => skipped += 1,
            }
            probes.push(ProbeResult {
                name: probe.name.to_string(),
                description: probe.description.to_string(),
                status,
                detail,
                duration_ms,
            });
        }

        // Reproducibility: N identical runs must yield identical stdout.
        let mut reproducibility = None;
        if config.repro_iterations >= 1 {
            let mut digests: Vec<Option<String>> = Vec::with_capacity(config.repro_iterations);
            let mut first_stdout: Option<Vec<u8>> = None;
            let mut all_ok = true;
            for idx in 0..config.repro_iterations {
                let id = format!("iso-repro-{}-{}", idx, crate::receipt::unix_ms_now());
                let policy = ExecutionPolicy {
                    args_override: Some(sh("cat /proc/sys/kernel/hostname")),
                    ..ExecutionPolicy::default()
                };
                policy.validate()?;
                match self.run(&id, bundle, &policy) {
                    Ok(res) if res.exit_code == Some(0) => {
                        if let Some(first) = &first_stdout {
                            if *first != res.stdout {
                                all_ok = false;
                            }
                        } else {
                            first_stdout = Some(res.stdout.clone());
                        }
                        digests.push(Some(sha256_hex(&res.stdout)));
                    }
                    _ => {
                        all_ok = false;
                        digests.push(None);
                    }
                }
            }
            let identical = all_ok && digests.iter().all(|d| d.is_some());
            reproducibility = Some(ReproResult {
                iterations: config.repro_iterations,
                identical,
                stdout_sha256: if identical {
                    digests.into_iter().flatten().next()
                } else {
                    None
                },
            });
        }

        // Failure recovery (ADR-019): snapshot rootfs → mutate via a real
        // sandbox run → restore → assert the mutation is gone. Runs against
        // the bundle's live rootfs; the snapshot is always restored.
        let recovery = self.run_recovery_check(bundle)?;

        Ok(IsolationReport {
            backend,
            probes,
            reproducibility,
            recovery: Some(recovery),
            passed,
            failed,
            skipped,
        })
    }

    /// Snapshot → sandbox mutation → restore → verify (ADR-019).
    fn run_recovery_check(&self, bundle: &Path) -> Result<RecoveryResult> {
        use crate::oci::load_bundle_spec;
        use crate::snapshot::WorkspaceSnapshot;

        const MARKER: &str = ".boxlet-recovery-probe";
        let fail = |detail: String| RecoveryResult { ok: false, detail };

        let base_spec = load_bundle_spec(bundle)?;
        let configured_rootfs = base_spec
            .root()
            .as_ref()
            .map(|r| r.path().clone())
            .unwrap_or_else(|| PathBuf::from("rootfs"));
        let rootfs = if configured_rootfs.is_absolute() {
            configured_rootfs
        } else {
            bundle.join(configured_rootfs)
        };
        if !rootfs.is_dir() {
            return Ok(fail(format!(
                "bundle rootfs '{}' is not a directory",
                rootfs.display()
            )));
        }

        let snap_tmp = std::env::temp_dir().join(format!(
            "boxlet-iso-recovery-{}-{}",
            std::process::id(),
            crate::receipt::unix_ms_now()
        ));
        std::fs::create_dir_all(&snap_tmp).map_err(|e| crate::error::BoxletError::Runtime {
            subsystem: "isolation",
            message: format!("recovery tempdir {}: {e}", snap_tmp.display()),
        })?;
        let snap = match WorkspaceSnapshot::create("iso-recovery", &rootfs, &snap_tmp) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&snap_tmp);
                return Err(e);
            }
        };

        // Mutate the rootfs from inside a real sandbox run.
        let marker = rootfs.join(MARKER);
        let policy = ExecutionPolicy {
            args_override: Some(sh(&format!("echo boxlet-recovery > /{MARKER}"))),
            ..ExecutionPolicy::default()
        };
        policy.validate()?;
        let run_id = format!("iso-recovery-{}", crate::receipt::unix_ms_now());
        let run_result = self.run(&run_id, bundle, &policy);

        let mutation_observed = marker.exists();
        // Always restore — even when the run or mutation failed.
        let restore_result = snap.restore(&rootfs);
        let restored_clean = !marker.exists();

        match (run_result, restore_result) {
            (Err(e), _) => {
                let _ = std::fs::remove_dir_all(&snap_tmp);
                Ok(fail(format!("mutation run failed: {e}")))
            }
            (Ok(_), Err(e)) => {
                let _ = std::fs::remove_dir_all(&snap_tmp);
                Ok(fail(format!("snapshot restore failed: {e}")))
            }
            (Ok(res), Ok(_)) => {
                let _ = std::fs::remove_dir_all(&snap_tmp);
                if !mutation_observed {
                    Ok(fail(format!(
                        "mutation did not land (exit={:?}) — probe inconclusive",
                        res.exit_code
                    )))
                } else if restored_clean {
                    Ok(RecoveryResult {
                        ok: true,
                        detail: format!(
                            "marker written (exit={:?}) and removed by restore",
                            res.exit_code
                        ),
                    })
                } else {
                    Ok(fail(
                        "restore completed but marker still present".to_string(),
                    ))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_result() -> ExecutionResult {
        ExecutionResult {
            container_id: "t".to_string(),
            exit_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            usage: Default::default(),
            violations: Default::default(),
            cleanup: crate::policy::CleanupStatus::Clean,
        }
    }

    #[test]
    fn config_validate_rejects_zero_iterations() {
        let cfg = IsolationConfig {
            repro_iterations: 0,
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn pid_check_accepts_small_counts() {
        let mut r = ok_result();
        r.stdout = b"3\n".to_vec();
        assert!(check_pid_namespace(&r).is_ok());
        r.stdout = b"412\n".to_vec();
        assert!(check_pid_namespace(&r).is_err());
    }

    #[test]
    fn loopback_check_requires_exactly_one() {
        let mut r = ok_result();
        r.stdout = b"1\n".to_vec();
        assert!(check_loopback_only(&r).is_ok());
        r.stdout = b"2\n".to_vec();
        assert!(check_loopback_only(&r).is_err());
    }

    #[test]
    fn mount_check_fails_on_success() {
        let mut r = ok_result();
        assert!(check_mount_denied(&r).is_err());
        r.exit_code = Some(1);
        r.stderr = b"mount: permission denied".to_vec();
        assert!(check_mount_denied(&r).is_ok());
        r.stderr = b"sh: mount: not found".to_vec();
        assert!(check_mount_denied(&r).is_err());
    }

    #[test]
    fn memory_check_requires_kill_or_failure() {
        let mut r = ok_result();
        assert!(check_memory_limit(&r).is_err());
        r.violations.oom_killed = true;
        assert!(check_memory_limit(&r).is_ok());
    }

    #[test]
    fn egress_check_rejects_success() {
        let r = ok_result();
        assert!(check_egress_denied(&r).is_err());
    }

    #[test]
    fn report_markdown_contains_probes() {
        let report = IsolationReport {
            backend: "test".to_string(),
            probes: vec![ProbeResult {
                name: "pid_namespace".to_string(),
                description: "desc".to_string(),
                status: ProbeStatus::Pass,
                detail: "exit=Some(0)".to_string(),
                duration_ms: 1,
            }],
            reproducibility: None,
            recovery: None,
            passed: 1,
            failed: 0,
            skipped: 0,
        };
        let md = report.to_markdown_table();
        assert!(md.contains("pid_namespace"));
        assert!(md.contains("pass"));
    }
}
