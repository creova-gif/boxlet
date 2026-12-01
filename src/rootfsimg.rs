//! Guest rootfs preparation for the microVM path (ADR-014, M0).
//!
//! Firecracker boots block devices, not directories: the OCI bundle's
//! `rootfs/` directory must be converted to an ext4 image, and the
//! `boxlet-agent` binary must be injected so the guest-agent contract
//! (`boxlet-guest/v1`) is reachable over vsock.
//!
//! Image creation shells out to `mkfs.ext4 -d <rootfs>` (e2fsprogs >= 1.43),
//! which populates the filesystem directly from a directory — no loop
//! mounts or debugfs scripting required. All failures are explicit; nothing
//! here fabricates an image.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{BoxletError, Result};

/// In-guest path where the agent binary is injected.
pub const GUEST_AGENT_PATH: &str = "/boxlet-agent";
/// In-guest path for the Firecracker block image inside the state dir.
pub const GUEST_ROOTFS_IMAGE_NAME: &str = "rootfs.ext4";

fn io_err(path: &Path, source: std::io::Error) -> BoxletError {
    BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    }
}

/// Returns the path to the `mkfs.ext4` binary, or an error explaining the
/// requirement. Checks `PATH` via a probe invocation-free lookup.
pub fn find_mkfs_ext4() -> Result<PathBuf> {
    // Common locations first, then PATH.
    for candidate in [
        "/sbin/mkfs.ext4",
        "/usr/sbin/mkfs.ext4",
        "/usr/bin/mkfs.ext4",
        "/bin/mkfs.ext4",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Ok(p);
        }
    }
    // Probe PATH with `which`-style check via Command::new("mkfs.ext4")
    // is avoided; instead check each PATH dir.
    if let Ok(paths) = std::env::var("PATH") {
        for dir in paths.split(':') {
            let p = Path::new(dir).join("mkfs.ext4");
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err(BoxletError::UnsupportedExecution {
        backend: "microvm",
        reason: "mkfs.ext4 (e2fsprogs >= 1.43) not found; required to build \
                 guest rootfs images for Firecracker (ADR-014)"
            .to_string(),
    })
}

/// Injects the `boxlet-agent` binary into a rootfs directory at
/// [`GUEST_AGENT_PATH`] with mode 0755. Fails if the agent binary is
/// missing or the rootfs is not a directory.
pub fn inject_guest_agent(rootfs_dir: &Path, agent_binary: &Path) -> Result<()> {
    if !rootfs_dir.is_dir() {
        return Err(BoxletError::Runtime {
            subsystem: "rootfsimg",
            message: format!("rootfs dir '{}' is not a directory", rootfs_dir.display()),
        });
    }
    if !agent_binary.is_file() {
        return Err(BoxletError::Runtime {
            subsystem: "rootfsimg",
            message: format!(
                "guest agent binary '{}' not found; build with \
                 `cargo build --release --bin boxlet-agent --target x86_64-unknown-linux-musl`",
                agent_binary.display()
            ),
        });
    }
    let dest = rootfs_dir.join(GUEST_AGENT_PATH.trim_start_matches('/'));
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    std::fs::copy(agent_binary, &dest).map_err(|e| io_err(&dest, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| io_err(&dest, e))?;
    }
    Ok(())
}

/// Builds an ext4 filesystem image at `out_path` populated from
/// `rootfs_dir`, sized `size_mib` MiB. Removes any pre-existing `out_path`
/// first so retries are deterministic.
pub fn build_ext4_image(rootfs_dir: &Path, out_path: &Path, size_mib: u64) -> Result<()> {
    if !rootfs_dir.is_dir() {
        return Err(BoxletError::Runtime {
            subsystem: "rootfsimg",
            message: format!("rootfs dir '{}' is not a directory", rootfs_dir.display()),
        });
    }
    if size_mib < 16 {
        return Err(BoxletError::InvalidPolicy {
            reason: format!("rootfs image size {size_mib} MiB is below the 16 MiB minimum"),
        });
    }
    let mkfs = find_mkfs_ext4()?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    let _ = std::fs::remove_file(out_path);

    let output = Command::new(&mkfs)
        .arg("-q")
        .arg("-F") // force: overwrite without prompting
        .arg("-d")
        .arg(rootfs_dir)
        .arg(out_path)
        .arg(format!("{size_mib}M"))
        .output()
        .map_err(|e| io_err(&mkfs, e))?;

    if !output.status.success() {
        return Err(BoxletError::Runtime {
            subsystem: "rootfsimg",
            message: format!(
                "mkfs.ext4 failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    Ok(())
}

/// Convenience: inject the agent into `rootfs_dir`, then build the ext4
/// image. Returns the image path (`out_dir/rootfs.ext4`).
pub fn prepare_guest_rootfs(
    rootfs_dir: &Path,
    agent_binary: &Path,
    out_dir: &Path,
    size_mib: u64,
) -> Result<PathBuf> {
    inject_guest_agent(rootfs_dir, agent_binary)?;
    let image = out_dir.join(GUEST_ROOTFS_IMAGE_NAME);
    build_ext4_image(rootfs_dir, &image, size_mib)?;
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_agent_requires_real_binary_and_dir() {
        let dir = tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let fake_agent = dir.path().join("agent");
        std::fs::write(&fake_agent, b"\x7fELFfake").unwrap();

        inject_guest_agent(&rootfs, &fake_agent).unwrap();
        let dest = rootfs.join(GUEST_AGENT_PATH.trim_start_matches('/'));
        assert!(dest.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }

        // Missing binary -> explicit error, not silent skip.
        assert!(inject_guest_agent(&rootfs, &dir.path().join("nope")).is_err());
        // Missing rootfs -> explicit error.
        assert!(inject_guest_agent(&dir.path().join("nope"), &fake_agent).is_err());
    }

    #[test]
    fn build_ext4_image_fails_closed_without_mkfs() {
        let dir = tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let out = dir.path().join("rootfs.ext4");
        // Either mkfs.ext4 exists (image builds or tool errors) or the
        // error is the documented UnsupportedExecution — never a panic.
        match build_ext4_image(&rootfs, &out, 16) {
            Ok(()) => assert!(out.is_file()),
            Err(e) => assert!(
                e.to_string().contains("mkfs.ext4")
                    || e.to_string().contains("rootfsimg")
                    || matches!(e, BoxletError::UnsupportedExecution { .. })
            ),
        }
    }
}
