//! Hardware-virtualized microVM specification synthesis (AWS Firecracker and `libkrun`)
//! and pluggable [`RuntimeBackend`] implementation.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use oci_spec::runtime::Spec;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use crate::error::{BoxletError, Result};
#[cfg(target_os = "linux")]
use crate::fc::FirecrackerProcess;
#[cfg(target_os = "linux")]
use crate::guestproto::Message;
use crate::oci::state::{ContainerState, ContainerStatus, StateStore};
use crate::oci::validate_container_id;
#[cfg(target_os = "linux")]
use crate::policy::{BoundedBuffer, CleanupStatus, PolicyViolations, ResourceUsage};
use crate::policy::{ExecutionPolicy, ExecutionResult, ResolvedRunSpec};
#[cfg(target_os = "linux")]
use crate::rootfsimg::prepare_guest_rootfs;
use crate::traits::RuntimeBackend;
#[cfg(target_os = "linux")]
use crate::vsock::VsockStream;

/// Minimum allowed guest RAM allocation in MiB for microVM sandboxes.
const MIN_MEM_SIZE_MIB: u64 = 16;

/// Minimum allowed guest vsock Context ID (CIDs 0, 1, and 2 are reserved by the hypervisor/host).
const MIN_VSOCK_CID: u32 = 3;

/// Bytes per MiB (`1024 * 1024`).
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Hardware virtualization VMM driver target for microVM sandboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmmDriver {
    /// AWS Firecracker microVM (`firecracker` VMM config JSON).
    Firecracker,
    /// `libkrun` KVM/HVF microVM library configuration.
    Libkrun,
}

impl fmt::Display for VmmDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Firecracker => f.write_str("firecracker"),
            Self::Libkrun => f.write_str("libkrun"),
        }
    }
}

impl FromStr for VmmDriver {
    type Err = BoxletError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "firecracker" => Ok(Self::Firecracker),
            "libkrun" => Ok(Self::Libkrun),
            other => Err(BoxletError::InvalidPolicy {
                reason: format!(
                    "unsupported VMM driver '{other}' (expected 'firecracker' or 'libkrun')"
                ),
            }),
        }
    }
}

/// Host-side configuration for launching or generating a hardware-virtualized microVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmConfig {
    /// Selected VMM driver (`Firecracker` or `Libkrun`).
    pub driver: VmmDriver,
    /// Path to the uncompressed guest Linux kernel image (`vmlinux`), required for Firecracker.
    pub kernel_image_path: PathBuf,
    /// Optional initrd path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<PathBuf>,
    /// Kernel boot arguments.
    pub boot_args: String,
    /// Guest vCPU count (`>= 1`).
    pub vcpu_count: u8,
    /// Guest RAM size in MiB (`>= 16`).
    pub mem_size_mib: u64,
    /// Guest vsock Context ID (`>= 3`).
    pub vsock_cid: u32,
}

impl Default for MicroVmConfig {
    fn default() -> Self {
        Self {
            driver: VmmDriver::Firecracker,
            kernel_image_path: PathBuf::from("/var/lib/boxlet/vmlinux"),
            initrd_path: None,
            boot_args: "console=ttyS0 reboot=k panic=1 pci=off".to_string(),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_cid: 3,
        }
    }
}

/// Complete Firecracker VMM configuration document (`/boot-source`, `/drives/rootfs`, `/machine-config`, `/vsock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerVmSpec {
    /// Container or sandbox identifier.
    pub sandbox_id: String,
    /// Guest kernel image path (`boot-source.kernel_image_path`).
    pub kernel_image_path: PathBuf,
    /// Optional initrd path (`boot-source.initrd_path`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<PathBuf>,
    /// Kernel command line (`boot-source.boot_args`).
    pub boot_args: String,
    /// Root filesystem image or directory path (`drives[0].path_on_host`).
    pub rootfs_path: PathBuf,
    /// Whether the root drive is mounted read-only (`drives[0].is_read_only`).
    pub is_read_only: bool,
    /// Number of vCPUs (`machine-config.vcpu_count`).
    pub vcpu_count: u8,
    /// Memory size in MiB (`machine-config.mem_size_mib`).
    pub mem_size_mib: u64,
    /// Guest vsock CID (`vsock.guest_cid`).
    pub vsock_cid: u32,
    /// Guest workload entrypoint argv (`process.args`).
    pub guest_argv: Vec<String>,
    /// Guest environment variables (`process.env`).
    pub guest_env: Vec<String>,
    /// Guest working directory (`process.cwd`).
    pub guest_cwd: String,
}

/// Complete `libkrun` microVM context configuration (`krun_set_vm_config`, `krun_set_root`, `krun_set_exec`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibkrunVmSpec {
    /// Container or sandbox identifier.
    pub sandbox_id: String,
    /// Host rootfs directory mapped into the microVM via virtio-fs (`krun_set_root`).
    pub rootfs_path: PathBuf,
    /// Whether the rootfs is read-only.
    pub readonly: bool,
    /// Number of vCPUs (`krun_set_vm_config`).
    pub num_vcpus: u8,
    /// RAM size in MiB (`krun_set_vm_config`).
    pub ram_mib: u64,
    /// Workload executable path (`krun_set_exec`).
    pub exec_path: String,
    /// Workload arguments (`krun_set_exec`).
    pub args: Vec<String>,
    /// Workload environment variables (`krun_set_exec`).
    pub env: Vec<String>,
    /// Workload working directory (`krun_set_workdir`).
    pub workdir: String,
}

impl MicroVmConfig {
    /// Validates host-side microVM parameters (`vcpu_count >= 1`, `mem_size_mib >= 16`,
    /// `vsock_cid >= 3`, and non-empty `kernel_image_path`).
    pub fn validate(&self) -> Result<()> {
        if self.vcpu_count < 1 {
            return Err(BoxletError::InvalidPolicy {
                reason: "microvm vcpu_count must be at least 1".to_string(),
            });
        }
        if self.mem_size_mib < MIN_MEM_SIZE_MIB {
            return Err(BoxletError::InvalidPolicy {
                reason: format!(
                    "microvm mem_size_mib must be at least {MIN_MEM_SIZE_MIB} (got {})",
                    self.mem_size_mib
                ),
            });
        }
        if self.vsock_cid < MIN_VSOCK_CID {
            return Err(BoxletError::InvalidPolicy {
                reason: format!(
                    "microvm vsock_cid must be at least {MIN_VSOCK_CID} (got {})",
                    self.vsock_cid
                ),
            });
        }
        if self.kernel_image_path.as_os_str().is_empty() {
            return Err(BoxletError::InvalidPolicy {
                reason: "microvm kernel_image_path must not be empty".to_string(),
            });
        }
        Ok(())
    }

    /// Synthesizes a validated [`FirecrackerVmSpec`] from an OCI bundle [`Spec`] and optional [`ExecutionPolicy`].
    pub fn build_firecracker_spec(
        &self,
        id: &str,
        bundle: &Path,
        spec: &Spec,
        policy: Option<&ExecutionPolicy>,
    ) -> Result<FirecrackerVmSpec> {
        validate_container_id(id)?;
        self.validate()?;
        if let Some(pol) = policy {
            pol.validate()?;
        }

        let (vcpu_count, mem_size_mib) = self.derive_resources(spec, policy);
        let (rootfs_path, is_read_only, guest_argv, guest_env, guest_cwd) =
            extract_oci_workload(bundle, spec)?;

        Ok(FirecrackerVmSpec {
            sandbox_id: id.to_string(),
            kernel_image_path: self.kernel_image_path.clone(),
            initrd_path: self.initrd_path.clone(),
            boot_args: self.boot_args.clone(),
            rootfs_path,
            is_read_only,
            vcpu_count,
            mem_size_mib,
            vsock_cid: self.vsock_cid,
            guest_argv,
            guest_env,
            guest_cwd,
        })
    }

    /// Synthesizes a validated [`LibkrunVmSpec`] from an OCI bundle [`Spec`] and optional [`ExecutionPolicy`].
    pub fn build_libkrun_spec(
        &self,
        id: &str,
        bundle: &Path,
        spec: &Spec,
        policy: Option<&ExecutionPolicy>,
    ) -> Result<LibkrunVmSpec> {
        validate_container_id(id)?;
        self.validate()?;
        if let Some(pol) = policy {
            pol.validate()?;
        }

        let (num_vcpus, ram_mib) = self.derive_resources(spec, policy);
        let (rootfs_path, readonly, guest_argv, env, workdir) = extract_oci_workload(bundle, spec)?;

        let exec_path = guest_argv
            .first()
            .cloned()
            .unwrap_or_else(|| "/bin/sh".to_string());
        let args = if guest_argv.len() > 1 {
            guest_argv[1..].to_vec()
        } else {
            Vec::new()
        };

        Ok(LibkrunVmSpec {
            sandbox_id: id.to_string(),
            rootfs_path,
            readonly,
            num_vcpus,
            ram_mib,
            exec_path,
            args,
            env,
            workdir,
        })
    }

    fn derive_resources(&self, spec: &Spec, policy: Option<&ExecutionPolicy>) -> (u8, u64) {
        let oci_resources = spec.linux().as_ref().and_then(|l| l.resources().as_ref());

        let vcpu_count = if let Some(cpus) = policy.and_then(|p| p.cpus) {
            cpus.ceil().clamp(1.0, f64::from(u8::MAX)) as u8
        } else if let Some(oci_cpu) = oci_resources.and_then(|r| r.cpu().as_ref()) {
            let period = oci_cpu.period().unwrap_or(100_000).max(1);
            if let Some(quota) = oci_cpu.quota().and_then(|q| u64::try_from(q).ok()) {
                let cpus = (quota as f64) / (period as f64);
                cpus.ceil().clamp(1.0, f64::from(u8::MAX)) as u8
            } else {
                self.vcpu_count
            }
        } else {
            self.vcpu_count
        };

        let mem_size_mib = if let Some(bytes) = policy.and_then(|p| p.memory_bytes) {
            (bytes / BYTES_PER_MIB).max(MIN_MEM_SIZE_MIB)
        } else if let Some(limit) = oci_resources
            .and_then(|r| r.memory().as_ref())
            .and_then(|m| m.limit())
            .and_then(|l| u64::try_from(l).ok())
        {
            (limit / BYTES_PER_MIB).max(MIN_MEM_SIZE_MIB)
        } else {
            self.mem_size_mib
        };

        (vcpu_count, mem_size_mib)
    }
}

type WorkloadParts = (PathBuf, bool, Vec<String>, Vec<String>, String);

fn extract_oci_workload(bundle: &Path, spec: &Spec) -> Result<WorkloadParts> {
    let configured_root = spec
        .root()
        .as_ref()
        .map(|r| r.path().clone())
        .unwrap_or_else(|| PathBuf::from("rootfs"));
    let rootfs_path = if configured_root.is_absolute() {
        configured_root
    } else {
        bundle.join(configured_root)
    };
    let is_read_only = spec
        .root()
        .as_ref()
        .and_then(|r| r.readonly())
        .unwrap_or(false);

    let guest_argv = match spec.process().as_ref().and_then(|p| p.args().clone()) {
        Some(args) if args.is_empty() => {
            return Err(BoxletError::InvalidPolicy {
                reason: "OCI process.args must not be empty for microVM execution".to_string(),
            });
        }
        Some(args) => args,
        None => vec!["/bin/sh".to_string()],
    };

    let guest_env = spec
        .process()
        .as_ref()
        .and_then(|p| p.env().clone())
        .unwrap_or_default();

    let guest_cwd = spec
        .process()
        .as_ref()
        .map(|p| p.cwd().to_string_lossy().into_owned())
        .filter(|cwd| !cwd.is_empty())
        .unwrap_or_else(|| "/".to_string());

    Ok((rootfs_path, is_read_only, guest_argv, guest_env, guest_cwd))
}

/// Pluggable [`RuntimeBackend`] adapter that materializes validated Firecracker or `libkrun`
/// microVM specifications under `<state_root>/<id>/microvm.json` and tracks OCI lifecycle state.
#[derive(Debug, Clone)]
pub struct MicroVmBackend {
    state_store: StateStore,
    vm_config: MicroVmConfig,
}

impl MicroVmBackend {
    /// Creates a new [`MicroVmBackend`] rooted at `state_root` with the given [`MicroVmConfig`].
    pub fn new(state_root: impl Into<PathBuf>, vm_config: MicroVmConfig) -> Self {
        Self {
            state_store: StateStore::new(state_root),
            vm_config,
        }
    }

    /// Returns a reference to the underlying [`MicroVmConfig`].
    pub fn vm_config(&self) -> &MicroVmConfig {
        &self.vm_config
    }

    /// Returns a reference to the underlying [`StateStore`].
    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    /// Returns the path to `<state_root>/<id>/microvm.json`.
    pub fn spec_path(&self, id: &str) -> Result<PathBuf> {
        Ok(self.state_store.container_dir(id)?.join("microvm.json"))
    }

    fn write_vm_spec_json(
        &self,
        id: &str,
        bundle: &Path,
        spec: &Spec,
        policy: Option<&ExecutionPolicy>,
    ) -> Result<Vec<u8>> {
        let json_bytes = match self.vm_config.driver {
            VmmDriver::Firecracker => {
                let fc_spec = self
                    .vm_config
                    .build_firecracker_spec(id, bundle, spec, policy)?;
                serde_json::to_vec_pretty(&fc_spec)?
            }
            VmmDriver::Libkrun => {
                let krun_spec = self
                    .vm_config
                    .build_libkrun_spec(id, bundle, spec, policy)?;
                serde_json::to_vec_pretty(&krun_spec)?
            }
        };

        let container_dir = self.state_store.container_dir(id)?;
        let spec_path = container_dir.join("microvm.json");
        let tmp_path = container_dir.join("microvm.json.tmp");

        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut tmp_file = opts
            .open(&tmp_path)
            .map_err(|source| BoxletError::StateStore {
                path: tmp_path.clone(),
                source,
            })?;
        tmp_file
            .write_all(&json_bytes)
            .map_err(|source| BoxletError::StateStore {
                path: tmp_path.clone(),
                source,
            })?;
        tmp_file
            .sync_all()
            .map_err(|source| BoxletError::StateStore {
                path: tmp_path.clone(),
                source,
            })?;
        drop(tmp_file);

        fs::rename(&tmp_path, &spec_path).map_err(|source| BoxletError::StateStore {
            path: spec_path,
            source,
        })?;

        Ok(json_bytes)
    }
}

impl RuntimeBackend for MicroVmBackend {
    fn create(&self, id: &str, bundle: &Path, spec: &Spec) -> Result<ContainerState> {
        validate_container_id(id)?;
        self.vm_config.validate()?;

        let annotations: BTreeMap<String, String> = spec
            .annotations()
            .as_ref()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        self.state_store
            .init_creating(id, bundle.to_path_buf(), annotations)?;

        if let Err(err) = self.write_vm_spec_json(id, bundle, spec, None) {
            let _ = self.state_store.delete(id, true);
            return Err(err);
        }

        match self
            .state_store
            .transition(id, ContainerStatus::Created, Some(std::process::id()))
        {
            Ok(state) => Ok(state),
            Err(err) => {
                let _ = self.state_store.delete(id, true);
                Err(err)
            }
        }
    }

    fn start(&self, id: &str) -> Result<ContainerState> {
        validate_container_id(id)?;
        let spec_path = self.spec_path(id)?;
        if !spec_path.is_file() {
            return Err(BoxletError::ContainerNotFound { id: id.to_string() });
        }
        self.state_store
            .transition(id, ContainerStatus::Running, Some(std::process::id()))
    }

    fn state(&self, id: &str) -> Result<ContainerState> {
        validate_container_id(id)?;
        self.state_store.load(id)
    }

    fn kill(&self, id: &str, _signal: i32) -> Result<()> {
        validate_container_id(id)?;
        let _ = self
            .state_store
            .transition(id, ContainerStatus::Stopped, None)?;
        Ok(())
    }

    fn delete(&self, id: &str, force: bool) -> Result<()> {
        validate_container_id(id)?;
        self.state_store.delete(id, force)
    }

    fn list(&self) -> Result<Vec<ContainerState>> {
        self.state_store.list()
    }

    fn stats(&self, id: &str) -> Result<crate::policy::ContainerStats> {
        let st = self.state(id)?;
        Ok(crate::policy::ContainerStats {
            id: st.id,
            status: st.status,
            pid: st.pid,
            memory_peak_bytes: Some(self.vm_config.mem_size_mib * BYTES_PER_MIB),
            cpu_usage_usec: None,
            oom_kill_count: 0,
            psi: None,
        })
    }

    fn run(&self, id: &str, bundle: &Path, resolved: &ResolvedRunSpec) -> Result<ExecutionResult> {
        validate_container_id(id)?;
        self.vm_config.validate()?;

        #[cfg(target_os = "linux")]
        {
            self.run_firecracker(id, bundle, resolved)
        }

        #[cfg(not(target_os = "linux"))]
        {
            // ADR-014 honest-execution invariant: never fabricate exit codes,
            // stdout, or observed usage on platforms without a VMM path.
            let _ = (bundle, resolved);
            Err(BoxletError::UnsupportedExecution {
                backend: "microvm",
                reason: format!(
                    "VMM '{}' execution requires Linux x86_64 with /dev/kvm \
                     (ADR-014); this host is {}",
                    self.vm_config.driver,
                    std::env::consts::OS
                ),
            })
        }
    }
}

/// `(stdout, stderr, exit_code, signal)` collected from the guest agent.
#[cfg(target_os = "linux")]
type GuestExecOutcome = (Vec<u8>, Vec<u8>, Option<i32>, Option<i32>);

/// Linux-only real execution path (ADR-014): build an ext4 guest rootfs with
/// the injected agent, cold-boot a Firecracker VM via its REST API, and run
/// the workload through the `boxlet-guest/v1` vsock protocol.
#[cfg(target_os = "linux")]
impl MicroVmBackend {
    fn run_firecracker(
        &self,
        id: &str,
        bundle: &Path,
        resolved: &ResolvedRunSpec,
    ) -> Result<ExecutionResult> {
        let started = Instant::now();
        let rootfs_src = bundle.join("rootfs");
        if !rootfs_src.is_dir() {
            return Err(BoxletError::Runtime {
                subsystem: "microvm",
                message: format!("bundle '{}' has no rootfs directory", bundle.display()),
            });
        }

        // Mirror the policy derivation used for spec synthesis so vCPU/RAM
        // defaults stay consistent with the OCI spec.
        let derived_cpus = resolved.resources.cpu_quota_usec.map(|quota| {
            let period = resolved.resources.cpu_period_usec.max(1);
            (quota as f64) / (period as f64)
        });
        let derived_policy = ExecutionPolicy {
            memory_bytes: resolved.resources.memory_bytes,
            cpus: derived_cpus,
            pids_limit: resolved.resources.pids_limit,
            io_max: if resolved.resources.io_max.is_empty() {
                None
            } else {
                Some(resolved.resources.io_max.clone())
            },
            network: Some(resolved.network),
            no_new_privs: Some(resolved.no_new_privs),
            capabilities: resolved.capabilities.clone(),
            seccomp: Some(resolved.seccomp.clone()),
            timeout: resolved.timeout,
            max_output_bytes: Some(resolved.max_output_bytes),
            max_concurrency: None,
            nofile_limit: resolved.nofile_limit,
            bind_mounts: if resolved.bind_mounts.is_empty() {
                None
            } else {
                Some(resolved.bind_mounts.clone())
            },
            tmpfs_mounts: if resolved.tmpfs_mounts.is_empty() {
                None
            } else {
                Some(resolved.tmpfs_mounts.clone())
            },
            args_override: None,
            env_overrides: None,
            cwd_override: None,
        };

        let fc_spec = self.vm_config.build_firecracker_spec(
            id,
            bundle,
            &resolved.oci_spec,
            Some(&derived_policy),
        )?;

        if !fc_spec.kernel_image_path.is_file() {
            return Err(BoxletError::UnsupportedExecution {
                backend: "microvm",
                reason: format!(
                    "kernel image '{}' not found; cold boot requires a \
                     Firecracker-compatible vmlinux at \
                     MicroVmConfig::kernel_image_path (ADR-014)",
                    fc_spec.kernel_image_path.display()
                ),
            });
        }

        let work = self.state_store.container_dir(id)?;
        let vm_dir = work.join("vm");
        fs::create_dir_all(&vm_dir).map_err(|source| BoxletError::StateStore {
            path: vm_dir.clone(),
            source,
        })?;

        let agent_bin = resolve_guest_agent_binary()?;
        let image_mib = estimate_rootfs_size_mib(&rootfs_src)?;
        let image_path = prepare_guest_rootfs(&rootfs_src, &agent_bin, &vm_dir, image_mib)?;

        let api_sock = vm_dir.join("api.sock");
        let uds_path = vm_dir.join("vsock.sock");
        let fc_bin =
            std::env::var("BOXLET_FC_BINARY").unwrap_or_else(|_| "firecracker".to_string());
        let proc = FirecrackerProcess::spawn(Path::new(&fc_bin), &api_sock, None)?;

        let outcome = (|| -> Result<GuestExecOutcome> {
            proc.put(
                "/drives/rootfs",
                &json!({
                    "drive_id": "rootfs",
                    "path_on_host": image_path.display().to_string(),
                    "is_root_device": true,
                    "is_read_only": false,
                }),
            )?;
            let mut boot_source = json!({
                "kernel_image_path": fc_spec.kernel_image_path.display().to_string(),
                "boot_args": fc_spec.boot_args,
            });
            if let Some(initrd) = &fc_spec.initrd_path {
                boot_source["initrd_path"] = json!(initrd.display().to_string());
            }
            proc.put("/boot-source", &boot_source)?;
            proc.put(
                "/machine-config",
                &json!({
                    "vcpu_count": fc_spec.vcpu_count,
                    "mem_size_mib": fc_spec.mem_size_mib,
                }),
            )?;
            proc.put(
                "/vsock",
                &json!({
                    "guest_cid": fc_spec.vsock_cid,
                    "uds_path": uds_path.display().to_string(),
                }),
            )?;
            proc.put("/actions", &json!({"action_type": "InstanceStart"}))?;

            // Wait for the guest agent: the UDS appears once the kernel has
            // booted and the agent bound vsock :1024.
            let exec_budget = resolved.timeout.unwrap_or(Duration::from_secs(300));
            let agent_deadline = Instant::now() + exec_budget.min(Duration::from_secs(120));
            let mut stream = loop {
                if Instant::now() >= agent_deadline {
                    return Err(BoxletError::Runtime {
                        subsystem: "microvm",
                        message: format!(
                            "timed out waiting for guest agent on '{}'",
                            uds_path.display()
                        ),
                    });
                }
                match VsockStream::connect_unix(&uds_path, Duration::from_secs(2)) {
                    Ok(mut s) => match s.recv() {
                        Ok(Message::Hello { .. }) => break s,
                        _ => std::thread::sleep(Duration::from_millis(200)),
                    },
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            };

            if fc_spec.guest_argv.is_empty() {
                return Err(BoxletError::Runtime {
                    subsystem: "microvm",
                    message: "OCI spec has no process args to execute".into(),
                });
            }
            stream.set_recv_timeout(exec_budget)?;
            stream.exec(
                1,
                &fc_spec.guest_argv,
                &fc_spec.guest_env,
                &fc_spec.guest_cwd,
            )
        })();

        let stop_result = proc.stop();
        let _ = fs::remove_dir_all(&vm_dir);

        let (stdout_raw, stderr_raw, exit_code, signal) = outcome?;

        let mut out_buf = BoundedBuffer::new(resolved.max_output_bytes);
        out_buf.push(&stdout_raw);
        let mut err_buf = BoundedBuffer::new(resolved.max_output_bytes);
        err_buf.push(&stderr_raw);
        let (stdout, stdout_truncated) = out_buf.into_parts();
        let (stderr, stderr_truncated) = err_buf.into_parts();

        let violations = PolicyViolations {
            termination_signal: signal,
            ..Default::default()
        };

        Ok(ExecutionResult {
            container_id: id.to_string(),
            exit_code,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            usage: ResourceUsage {
                duration: started.elapsed(),
                // Firecracker guest memory/CPU are not exposed via cgroup v2;
                // report honestly rather than fabricate (ADR-014).
                memory_peak_bytes: None,
                cpu_usage_usec: None,
                psi: None,
            },
            violations,
            cleanup: match &stop_result {
                Ok(()) => CleanupStatus::Clean,
                Err(e) => CleanupStatus::Partial {
                    warnings: vec![e.to_string()],
                },
            },
        })
    }
}

/// Locates the static `boxlet-agent` binary for injection into the guest
/// rootfs: `BOXLET_GUEST_AGENT` env override, then next to the `boxlet`
/// executable (CI builds `x86_64-unknown-linux-musl`), then PATH lookup is
/// intentionally absent — the guest needs a known-static binary.
#[cfg(target_os = "linux")]
fn resolve_guest_agent_binary() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("BOXLET_GUEST_AGENT") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(BoxletError::UnsupportedExecution {
            backend: "microvm",
            reason: format!("BOXLET_GUEST_AGENT '{}' is not a file", path.display()),
        });
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("boxlet-agent");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(BoxletError::UnsupportedExecution {
        backend: "microvm",
        reason: "boxlet-agent binary not found; set BOXLET_GUEST_AGENT to a \
                 static x86_64-unknown-linux-musl build (ADR-014)"
            .into(),
    })
}

/// Estimates ext4 image size from the rootfs tree: 1.5x content, clamped to
/// [64, 8192] MiB so tiny test bundles still boot and huge ones don't exhaust
/// host disk silently.
#[cfg(target_os = "linux")]
fn estimate_rootfs_size_mib(rootfs: &Path) -> Result<u64> {
    fn walk(dir: &Path, total: &mut u64) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                walk(&entry.path(), total)?;
            } else {
                *total += meta.len();
            }
        }
        Ok(())
    }
    let mut bytes = 0u64;
    walk(rootfs, &mut bytes).map_err(|source| BoxletError::Runtime {
        subsystem: "microvm",
        message: format!("failed to size rootfs '{}': {source}", rootfs.display()),
    })?;
    Ok((bytes * 3 / 2 / BYTES_PER_MIB).clamp(64, 8192))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use crate::oci::BundleBuilder;

    #[test]
    fn firecracker_and_libkrun_specs_derive_vcpus_and_memory_from_policy() -> Result<()> {
        assert_eq!("FIRECRACKER".parse::<VmmDriver>()?, VmmDriver::Firecracker);
        assert_eq!("libkrun".parse::<VmmDriver>()?, VmmDriver::Libkrun);
        assert!(matches!(
            "qemu".parse::<VmmDriver>(),
            Err(BoxletError::InvalidPolicy { .. })
        ));

        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let bundle_dir = tmp.path().join("bundle");
        let spec = BundleBuilder::new()
            .with_args(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo microvm-ready".to_string(),
            ])
            .with_env(vec!["PATH=/bin:/usr/bin".to_string()])
            .with_cwd("/workspace")
            .with_readonly_rootfs(true)
            .build(&bundle_dir)?;

        let policy = ExecutionPolicy {
            cpus: Some(2.5),
            memory_bytes: Some(256 * 1024 * 1024),
            ..ExecutionPolicy::default()
        };

        let vm_cfg = MicroVmConfig::default();
        let fc_spec =
            vm_cfg.build_firecracker_spec("vm-fc-1", &bundle_dir, &spec, Some(&policy))?;
        assert_eq!(fc_spec.sandbox_id, "vm-fc-1");
        assert_eq!(fc_spec.vcpu_count, 3);
        assert_eq!(fc_spec.mem_size_mib, 256);
        assert_eq!(fc_spec.vsock_cid, 3);
        assert!(fc_spec.is_read_only);
        assert_eq!(fc_spec.rootfs_path, bundle_dir.join("rootfs"));
        assert_eq!(
            fc_spec.guest_argv,
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo microvm-ready".to_string()
            ]
        );
        assert_eq!(fc_spec.guest_cwd, "/workspace");

        let krun_cfg = MicroVmConfig {
            driver: VmmDriver::Libkrun,
            ..MicroVmConfig::default()
        };
        let krun_spec =
            krun_cfg.build_libkrun_spec("vm-krun-1", &bundle_dir, &spec, Some(&policy))?;
        assert_eq!(krun_spec.sandbox_id, "vm-krun-1");
        assert_eq!(krun_spec.num_vcpus, 3);
        assert_eq!(krun_spec.ram_mib, 256);
        assert!(krun_spec.readonly);
        assert_eq!(krun_spec.exec_path, "/bin/sh");
        assert_eq!(
            krun_spec.args,
            vec!["-c".to_string(), "echo microvm-ready".to_string()]
        );
        assert_eq!(krun_spec.workdir, "/workspace");

        // Verify validation rejects out-of-range parameters
        let bad_cfg = MicroVmConfig {
            vcpu_count: 0,
            ..MicroVmConfig::default()
        };
        assert!(matches!(
            bad_cfg.validate(),
            Err(BoxletError::InvalidPolicy { .. })
        ));

        Ok(())
    }

    #[test]
    fn microvm_backend_implements_full_runtime_backend_lifecycle() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })?;
        let state_root = tmp.path().join("state");
        let bundle_dir = tmp.path().join("bundle");
        let _spec = BundleBuilder::new()
            .with_shell_command("echo hello-microvm")
            .build(&bundle_dir)?;

        let backend = MicroVmBackend::new(&state_root, MicroVmConfig::default());
        let engine = Engine::new(backend.clone());

        let created = engine.create("vm-box-1", &bundle_dir)?;
        assert_eq!(created.status, ContainerStatus::Created);
        assert!(backend.spec_path("vm-box-1")?.is_file());

        let started = engine.start("vm-box-1")?;
        assert_eq!(started.status, ContainerStatus::Running);

        let queried = engine.state("vm-box-1")?;
        assert_eq!(queried.status, ContainerStatus::Running);

        let stats = backend.stats("vm-box-1")?;
        assert_eq!(stats.id, "vm-box-1");
        assert_eq!(stats.status, ContainerStatus::Running);
        assert_eq!(stats.memory_peak_bytes, Some(128 * BYTES_PER_MIB));
        assert_eq!(stats.oom_kill_count, 0);

        let listed = engine.list()?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "vm-box-1");

        engine.kill("vm-box-1", 15)?;
        assert_eq!(engine.state("vm-box-1")?.status, ContainerStatus::Stopped);

        engine.delete("vm-box-1", false)?;
        assert!(engine.list()?.is_empty());

        // Engine::run on MicroVmBackend fails closed until a real VMM
        // launch exists (ADR-014 honest-execution invariant).
        let run_policy = ExecutionPolicy {
            cpus: Some(2.0),
            memory_bytes: Some(64 * 1024 * 1024),
            ..ExecutionPolicy::default()
        };
        let run_err = engine
            .run("vm-run-1", &bundle_dir, &run_policy)
            .expect_err("microvm run must fail closed without a real VMM");
        assert!(matches!(
            run_err,
            BoxletError::UnsupportedExecution {
                backend: "microvm",
                ..
            }
        ));
        assert!(engine.list()?.iter().all(|c| c.id != "vm-run-1"));

        Ok(())
    }
}
