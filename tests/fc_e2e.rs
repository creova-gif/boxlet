//! End-to-end Firecracker execution test (ADR-014, M0).
//!
//! Boots a real microVM on a KVM-capable Linux x86_64 host and verifies that
//! `MicroVmBackend::run` returns guest-observed output — never fabricated.
//!
//! Gated: the test is a no-op unless `BOXLET_FC_E2E=1` is set. Required env:
//! - `BOXLET_FC_BINARY`   — path to the `firecracker` binary
//! - `BOXLET_VMLINUX`     — uncompressed guest kernel image (e.g. Kata's
//!   `vmlinux.container`)
//! - `BOXLET_GUEST_AGENT` — static `x86_64-unknown-linux-musl` boxlet-agent
//! - `/bin/busybox`       — from the `busybox-static` package (workload)
//! - `mkfs.ext4`          — from `e2fsprogs`
//! - `/dev/kvm` writable + `vhost_vsock` host module loadable

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::time::Duration;

use boxlet::policy::ExecutionPolicy;
use boxlet::{BundleBuilder, Engine, MicroVmBackend, MicroVmConfig};

fn required_env(name: &str) -> PathBuf {
    let value = std::env::var(name).unwrap_or_else(|_| {
        panic!("fc_e2e requires {name} to be set (see test docstring)");
    });
    PathBuf::from(value)
}

#[test]
fn firecracker_run_returns_real_guest_output() {
    if std::env::var("BOXLET_FC_E2E").ok().as_deref() != Some("1") {
        eprintln!("SKIP: BOXLET_FC_E2E != 1; Firecracker e2e not requested");
        return;
    }

    let fc_binary = required_env("BOXLET_FC_BINARY");
    let vmlinux = required_env("BOXLET_VMLINUX");
    let agent = required_env("BOXLET_GUEST_AGENT");
    assert!(fc_binary.is_file(), "BOXLET_FC_BINARY not a file");
    assert!(vmlinux.is_file(), "BOXLET_VMLINUX not a file");
    assert!(agent.is_file(), "BOXLET_GUEST_AGENT not a file");

    let tmp = tempfile::tempdir().expect("tempdir");
    let bundle_dir = tmp.path().join("bundle");
    BundleBuilder::new()
        .with_args(vec![
            "/bin/busybox".to_string(),
            "echo".to_string(),
            "boxlet-m0-ok".to_string(),
        ])
        .with_env(vec!["PATH=/bin:/usr/bin".to_string()])
        .with_cwd("/")
        .with_busybox("/bin/busybox")
        .build(&bundle_dir)
        .expect("bundle build");

    let vm_config = MicroVmConfig {
        kernel_image_path: vmlinux,
        // root=/dev/vda: Firecracker exposes the ext4 image as virtio-blk vda.
        // init=/boxlet-agent: the injected agent is PID 1 and serves exec.
        boot_args: "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/boxlet-agent"
            .to_string(),
        mem_size_mib: 512,
        vcpu_count: 1,
        ..MicroVmConfig::default()
    };

    let backend = MicroVmBackend::new(tmp.path().join("state"), vm_config);
    let engine = Engine::new(backend);

    let policy = ExecutionPolicy {
        timeout: Some(Duration::from_secs(120)),
        ..ExecutionPolicy::default()
    };

    let result = engine
        .run("fc-e2e-1", &bundle_dir, &policy)
        .expect("microvm run should succeed on a KVM host");

    assert_eq!(result.exit_code, Some(0), "guest exit code");
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        stdout.contains("boxlet-m0-ok"),
        "expected guest echo in stdout, got: {stdout:?}"
    );
    assert!(
        result.usage.duration > Duration::ZERO,
        "duration must be measured, not fabricated"
    );
}
