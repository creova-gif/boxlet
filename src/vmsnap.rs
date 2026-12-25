//! Versioned manifest, fork refcounting, retention GC, and size metrics for
//! Firecracker VM snapshots (V11-M3, `docs/designs/boxlet-v11-platform.md`).
//!
//! Complements the filesystem-snapshot machinery in [`crate::snapshot`]: where
//! `WorkspaceSnapshot` captures rootfs trees for the namespace backend, this
//! module manages the on-disk registry of *VM-state* snapshots produced by
//! `boxlet checkpoint` — mem/vmstate/snapshot files plus the portability pins
//! (Firecracker snapshot-format version, CPU template, kernel release,
//! tap/block/vsock paths) required by the snapshot-format-versioning ADR.
//!
//! Fork semantics: a `checkpoint fork` shares the parent's payload files
//! until the child diverges. The manifest records `parent_id` (lineage) and
//! `payload_source` (the snapshot id whose directory actually holds the
//! mem/vmstate files). GC never deletes a payload owner while any manifest
//! still references it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{BoxletError, Result};
use crate::oci::validate_container_id;
use crate::snapshot::dir_size_bytes;

/// On-disk manifest schema version for [`VmSnapshotManifest`].
pub const VM_SNAPSHOT_MANIFEST_VERSION: u32 = 1;

/// Manifest filename inside each `<base>/<id>/` snapshot directory.
pub const VM_SNAPSHOT_MANIFEST_FILE: &str = "manifest.json";

/// Firecracker `mem` file name inside a snapshot payload directory.
pub const MEM_FILE_NAME: &str = "mem";
/// Firecracker `vmstate` file name inside a snapshot payload directory.
pub const VMSTATE_FILE_NAME: &str = "vmstate";
/// Firecracker snapshot-file name inside a snapshot payload directory.
pub const SNAP_FILE_NAME: &str = "snap";

/// Default grace period before a manifest-less payload directory is treated
/// as an orphan safe to collect. A crashed `checkpoint create` leaves payload
/// files with no `manifest.json`; the grace window protects an in-flight
/// create whose VMM is still writing payload.
pub const DEFAULT_ORPHAN_GRACE_SECS: u64 = 3600;

fn state_store(path: &Path, source: std::io::Error) -> BoxletError {
    BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    }
}

fn io_err(path: &Path) -> impl Fn(std::io::Error) -> BoxletError + '_ {
    move |source| state_store(path, source)
}

/// Versioned, signed-input-ready description of one VM snapshot.
///
/// Portability contract (V11-M3): restores are only valid on the same
/// Firecracker snapshot-format version, CPU template, and kernel release
/// class. `cpu_template`/`kernel_release` are recorded verbatim so the store
/// can reject cross-model restores before touching the VMM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSnapshotManifest {
    /// Manifest schema version ([`VM_SNAPSHOT_MANIFEST_VERSION`]).
    pub manifest_version: u32,
    /// Pinned Firecracker snapshot-format version this payload was written with.
    pub snapshot_format_version: u32,
    /// Snapshot identifier (also the directory name under the store base).
    pub id: String,
    /// Fork lineage: the snapshot this one was forked/restored from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Id of the snapshot whose directory holds the payload files this
    /// snapshot loads. Equals `id` once the snapshot owns its payload;
    /// differs while a fork still shares the parent's files.
    pub payload_source: String,
    /// CPU template the snapshot is compatible with (e.g. `host`, `T2`, `C3`).
    pub cpu_template: String,
    /// Guest kernel release the snapshot was taken under, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_release: Option<String>,
    /// Configured guest memory in MiB at snapshot time.
    pub mem_mib: u64,
    /// Configured guest vCPU count at snapshot time.
    pub vcpu_count: u8,
    /// Payload file names relative to the `payload_source` snapshot dir.
    /// `None` means "inherited from `payload_source`" (shared fork payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmstate_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_file: Option<String>,
    /// OCI image digest the guest rootfs was built from, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    /// Network pins required to recreate the VM's plumbing on restore
    /// (ADR-018/ADR-014): tap device name, host block-file path backing the
    /// rootfs, and the vsock socket path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_socket: Option<String>,
    /// Optional session label for per-session retention (`boxlet` sessions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Optional workload class label for per-class retention overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// Unix timestamp (seconds) when the snapshot was registered.
    pub created_at_unix: u64,
}

impl VmSnapshotManifest {
    /// True while this snapshot's payload files live in another snapshot's
    /// directory (a fork that has not diverged yet).
    pub fn shares_payload(&self) -> bool {
        self.payload_source != self.id
    }

    /// Relative payload file names, resolved against the payload owner's dir.
    pub fn payload_files(&self) -> (String, String, String) {
        (
            self.mem_file
                .clone()
                .unwrap_or_else(|| MEM_FILE_NAME.to_string()),
            self.vmstate_file
                .clone()
                .unwrap_or_else(|| VMSTATE_FILE_NAME.to_string()),
            self.snapshot_file
                .clone()
                .unwrap_or_else(|| SNAP_FILE_NAME.to_string()),
        )
    }
}

/// A manifest plus on-disk accounting, returned by [`VmSnapshotStore::list`].
#[derive(Debug, Clone, Serialize)]
pub struct VmSnapshotEntry {
    /// The snapshot manifest.
    pub manifest: VmSnapshotManifest,
    /// Total bytes in this snapshot's own directory (shared forks are ~0).
    pub size_bytes: u64,
    /// Ids of other snapshots whose `payload_source` points at this one.
    pub referenced_by: Vec<String>,
}

/// Aggregate store metrics for observability and unit-economics tracking.
#[derive(Debug, Clone, Default, Serialize)]
pub struct VmStoreStats {
    /// Number of registered snapshot manifests.
    pub snapshots: usize,
    /// Sum of all snapshot directory sizes in bytes.
    pub total_bytes: u64,
    /// Snapshots currently sharing another snapshot's payload.
    pub shared_payload_snapshots: usize,
    /// Payload owners referenced by at least one other snapshot.
    pub shared_payload_owners: usize,
    /// Directories under the store base with payload files but no
    /// `manifest.json` (e.g. left by a crashed `checkpoint create`).
    pub orphan_dirs: usize,
    /// Directories whose `manifest.json` exists but fails to load — never
    /// auto-collected; they need human inspection.
    pub suspect_dirs: usize,
}

/// Retention knobs for [`VmSnapshotStore::gc`].
///
/// Mirrors [`crate::snapshot::GcOptions`] and adds `class_ttl_secs`: a
/// per-workload-class TTL override for per-class retention. A snapshot is
/// collected when it violates its effective TTL (class override wins over the
/// global `older_than_secs`) or when it is among the oldest entries needed to
/// bring the store under `max_count`/`max_bytes`. Payload owners referenced
/// by live forks and ids in `keep` are never collected.
#[derive(Debug, Clone, Default)]
pub struct VmGcOptions {
    /// Remove snapshots older than this many seconds (by `created_at_unix`).
    pub older_than_secs: Option<u64>,
    /// Per-class TTL overrides keyed by manifest `class` label.
    pub class_ttl_secs: BTreeMap<String, u64>,
    /// Maximum number of snapshot manifests to retain.
    pub max_count: Option<usize>,
    /// Maximum total payload bytes across retained snapshots.
    pub max_bytes: Option<u64>,
    /// Snapshot ids that are never collected.
    pub keep: Vec<String>,
    /// Minimum age (seconds since last filesystem activity) before a
    /// manifest-less payload directory is collected as an orphan.
    /// `None` uses [`DEFAULT_ORPHAN_GRACE_SECS`]; `Some(0)` collects
    /// immediately. Orphan dirs are garbage by definition — they are not
    /// subject to the TTL/count/byte caps, only `keep`, `dry_run`, and this
    /// grace window.
    pub orphan_grace_secs: Option<u64>,
    /// Report what would be removed without deleting anything.
    pub dry_run: bool,
}

/// Outcome of a [`VmSnapshotStore::gc`] pass.
#[derive(Debug, Clone, Default, Serialize)]
pub struct VmGcReport {
    /// Snapshot manifests considered (excluding pins and protected payloads).
    pub scanned: usize,
    /// Snapshot ids selected for removal, oldest first.
    pub removed: Vec<String>,
    /// Payload owners skipped because live forks still reference them.
    pub protected: Vec<String>,
    /// Bytes freed (or that would be freed under `dry_run`).
    pub freed_bytes: u64,
    /// Per-directory errors encountered; collection continued.
    pub errors: Vec<String>,
    /// Manifest-less payload directories selected for removal (crashed
    /// `checkpoint create` leftovers). Their bytes are included in
    /// `freed_bytes`.
    pub orphans: Vec<String>,
    /// Directories with an unreadable or invalid `manifest.json`. Reported
    /// for operator review; never auto-deleted.
    pub suspect: Vec<String>,
    /// True when `dry_run` was set — nothing was deleted.
    pub dry_run: bool,
}

struct GcCandidate {
    id: String,
    size_bytes: u64,
    created_at_unix: u64,
    class: Option<String>,
}

/// An orphan payload dir: `(directory name, seconds since last filesystem
/// activity)`.
type OrphanDir = (String, u64);

/// Filesystem registry of VM snapshots under `<base>/<id>/`.
///
/// Each snapshot directory holds `manifest.json` plus, for payload owners,
/// the `mem`/`vmstate`/`snap` files. Fork children initially contain only a
/// manifest pointing at the parent's payload.
pub struct VmSnapshotStore {
    base: PathBuf,
}

impl VmSnapshotStore {
    /// Opens (creating if needed) a snapshot store rooted at `base`.
    pub fn new(base: impl Into<PathBuf>) -> Result<Self> {
        let base = base.into();
        fs::create_dir_all(&base).map_err(io_err(&base))?;
        Ok(Self { base })
    }

    /// Root directory of the store.
    pub fn base(&self) -> &Path {
        &self.base
    }

    /// Directory for a snapshot id.
    pub fn snapshot_dir(&self, id: &str) -> Result<PathBuf> {
        validate_container_id(id)?;
        Ok(self.base.join(id))
    }

    /// Registers a manifest, writing `<base>/<id>/manifest.json`.
    /// Fails if the id already exists or the manifest is internally
    /// inconsistent (version mismatch, self-referential lineage).
    pub fn register(&self, manifest: &VmSnapshotManifest) -> Result<()> {
        validate_container_id(&manifest.id)?;
        if manifest.manifest_version != VM_SNAPSHOT_MANIFEST_VERSION {
            return Err(BoxletError::InvalidPolicy {
                reason: format!(
                    "unsupported vm snapshot manifest version {} (expected {})",
                    manifest.manifest_version, VM_SNAPSHOT_MANIFEST_VERSION
                ),
            });
        }
        if let Some(parent) = &manifest.parent_id {
            if parent == &manifest.id {
                return Err(BoxletError::InvalidPolicy {
                    reason: "snapshot cannot be its own parent".to_string(),
                });
            }
        }
        let dir = self.snapshot_dir(&manifest.id)?;
        if dir.exists() {
            return Err(BoxletError::ContainerAlreadyExists {
                id: manifest.id.clone(),
            });
        }
        fs::create_dir_all(&dir).map_err(io_err(&dir))?;
        let body = serde_json::to_vec_pretty(manifest)?;
        fs::write(dir.join(VM_SNAPSHOT_MANIFEST_FILE), body).map_err(io_err(&dir))?;
        Ok(())
    }

    /// Loads and validates the manifest for `id`.
    pub fn load(&self, id: &str) -> Result<VmSnapshotManifest> {
        let dir = self.snapshot_dir(id)?;
        let path = dir.join(VM_SNAPSHOT_MANIFEST_FILE);
        let raw = fs::read(&path).map_err(io_err(&path))?;
        let manifest: VmSnapshotManifest = serde_json::from_slice(&raw)?;
        if manifest.id != id {
            return Err(BoxletError::InvalidPolicy {
                reason: format!(
                    "manifest id '{}' does not match directory '{id}'",
                    manifest.id
                ),
            });
        }
        Ok(manifest)
    }

    /// Lists all registered snapshots with sizes and reverse payload refs.
    pub fn list(&self) -> Result<Vec<VmSnapshotEntry>> {
        let mut manifests = Vec::new();
        let mut errors = Vec::new();
        for entry in fs::read_dir(&self.base).map_err(io_err(&self.base))? {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    errors.push(format!("read_dir entry: {e}"));
                    continue;
                }
            };
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let id = entry.file_name().to_string_lossy().into_owned();
            match self.load(&id) {
                Ok(m) => manifests.push(m),
                Err(e) => errors.push(format!("{id}: {e}")),
            }
        }
        if !errors.is_empty() && manifests.is_empty() {
            return Err(BoxletError::Runtime {
                subsystem: "vmsnap",
                message: format!("no readable manifests: {}", errors.join("; ")),
            });
        }
        let mut referents: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for m in &manifests {
            if m.payload_source != m.id {
                referents
                    .entry(m.payload_source.clone())
                    .or_default()
                    .push(m.id.clone());
            }
        }
        let mut out = Vec::with_capacity(manifests.len());
        for m in manifests {
            let dir = self.snapshot_dir(&m.id)?;
            let size_bytes = dir_size_bytes(&dir).unwrap_or(0);
            let referenced_by = referents.remove(&m.id).unwrap_or_default();
            out.push(VmSnapshotEntry {
                manifest: m,
                size_bytes,
                referenced_by,
            });
        }
        out.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
        Ok(out)
    }

    /// Scans the store base for directories invisible to [`Self::list`]:
    /// manifest-less payload dirs (orphans, returned with seconds since last
    /// filesystem activity) and dirs whose `manifest.json` fails to load
    /// (suspects — reported, never auto-collected). Non-directories ignored.
    fn scan_unmanifested_dirs(&self) -> Result<(Vec<OrphanDir>, Vec<String>)> {
        let mut orphans: Vec<OrphanDir> = Vec::new();
        let mut suspects = Vec::new();
        for entry in fs::read_dir(&self.base).map_err(io_err(&self.base))? {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let id = entry.file_name().to_string_lossy().into_owned();
            let manifest_path = entry.path().join(VM_SNAPSHOT_MANIFEST_FILE);
            if manifest_path.exists() {
                if self.load(&id).is_err() {
                    suspects.push(id);
                }
                continue;
            }
            match last_activity_unix(&entry.path()) {
                Some(last) => orphans.push((id, now_unix().saturating_sub(last))),
                // Cannot age the directory — treat as suspect rather than
                // risk deleting something still being written.
                None => suspects.push(id),
            }
        }
        Ok((orphans, suspects))
    }

    /// Forks `parent_id` into a new manifest `child_id` that shares the
    /// parent's payload until it records its own via [`Self::record_payload`].
    /// Does not touch the VMM — pair with `snapshot.load` on the child VM.
    pub fn fork(&self, parent_id: &str, child_id: &str) -> Result<VmSnapshotManifest> {
        let parent = self.load(parent_id)?;
        let now = now_unix();
        let child = VmSnapshotManifest {
            manifest_version: VM_SNAPSHOT_MANIFEST_VERSION,
            snapshot_format_version: parent.snapshot_format_version,
            id: child_id.to_string(),
            parent_id: Some(parent.id.clone()),
            payload_source: parent.payload_source.clone(),
            cpu_template: parent.cpu_template.clone(),
            kernel_release: parent.kernel_release.clone(),
            mem_mib: parent.mem_mib,
            vcpu_count: parent.vcpu_count,
            mem_file: None,
            vmstate_file: None,
            snapshot_file: None,
            rootfs_digest: parent.rootfs_digest.clone(),
            tap_device: parent.tap_device.clone(),
            block_file: parent.block_file.clone(),
            vsock_socket: parent.vsock_socket.clone(),
            session: parent.session.clone(),
            class: parent.class.clone(),
            created_at_unix: now,
        };
        self.register(&child)?;
        Ok(child)
    }

    /// Records that snapshot `id` now owns its own payload files (a diverged
    /// fork or a fresh `checkpoint create`). Paths are stored relative to the
    /// snapshot's own directory.
    pub fn record_payload(
        &self,
        id: &str,
        mem_file: &str,
        vmstate_file: &str,
        snapshot_file: &str,
    ) -> Result<VmSnapshotManifest> {
        let mut manifest = self.load(id)?;
        manifest.payload_source = manifest.id.clone();
        manifest.mem_file = Some(mem_file.to_string());
        manifest.vmstate_file = Some(vmstate_file.to_string());
        manifest.snapshot_file = Some(snapshot_file.to_string());
        let dir = self.snapshot_dir(id)?;
        let body = serde_json::to_vec_pretty(&manifest)?;
        fs::write(dir.join(VM_SNAPSHOT_MANIFEST_FILE), body).map_err(io_err(&dir))?;
        Ok(manifest)
    }

    /// Resolves the absolute payload file paths for `id`, following
    /// `payload_source` for shared forks. Fails if the owner or files are
    /// missing — restores must fail closed, never fabricate state.
    pub fn resolve_payload(&self, id: &str) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let manifest = self.load(id)?;
        let owner = self.load(&manifest.payload_source)?;
        let owner_dir = self.snapshot_dir(&owner.id)?;
        let (mem, vmstate, snap) = manifest.payload_files();
        let mem_path = owner_dir.join(&mem);
        let vmstate_path = owner_dir.join(&vmstate);
        let snap_path = owner_dir.join(&snap);
        for p in [&mem_path, &vmstate_path, &snap_path] {
            if !p.is_file() {
                return Err(BoxletError::Runtime {
                    subsystem: "vmsnap",
                    message: format!("snapshot payload file missing: {}", p.display()),
                });
            }
        }
        Ok((mem_path, vmstate_path, snap_path))
    }

    /// Deletes a snapshot manifest and its directory. Refuses to delete a
    /// payload owner while any other manifest still references it — callers
    /// must `record_payload` or delete the forks first.
    pub fn delete(&self, id: &str) -> Result<()> {
        let entries = self.list()?;
        for entry in &entries {
            if entry.manifest.payload_source == id && entry.manifest.id != id {
                return Err(BoxletError::InvalidPolicy {
                    reason: format!(
                        "cannot delete '{id}': payload still referenced by fork '{}'",
                        entry.manifest.id
                    ),
                });
            }
        }
        let dir = self.snapshot_dir(id)?;
        if !dir.exists() {
            return Err(BoxletError::ContainerNotFound { id: id.into() });
        }
        fs::remove_dir_all(&dir).map_err(io_err(&dir))
    }

    /// Collects old/oversized snapshots per [`VmGcOptions`].
    ///
    /// Deterministic: candidates ordered by `(created_at_unix, id)` ascending,
    /// removed oldest-first until every limit holds. Payload owners referenced
    /// by surviving-or-removed forks are reported in `protected` and skipped —
    /// a fork must never be left pointing at deleted payload.
    pub fn gc(&self, opts: &VmGcOptions) -> Result<VmGcReport> {
        if !self.base.is_dir() {
            return Err(state_store(
                &self.base,
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "vm snapshot base directory does not exist",
                ),
            ));
        }
        // `list()` fails only when zero manifests are readable (base
        // existence is checked above); in that case there are no manifests
        // to collect but orphans/suspects may still need sweeping.
        let entries = self.list().unwrap_or_default();
        let keep: BTreeSet<&str> = opts.keep.iter().map(String::as_str).collect();

        // Payload owners referenced by any manifest are protected from
        // collection regardless of age or caps.
        let mut refcount: BTreeMap<String, usize> = BTreeMap::new();
        for e in &entries {
            if e.manifest.payload_source != e.manifest.id {
                *refcount
                    .entry(e.manifest.payload_source.clone())
                    .or_default() += 1;
            }
        }

        let now = now_unix();
        let mut report = VmGcReport {
            scanned: 0,
            dry_run: opts.dry_run,
            ..VmGcReport::default()
        };
        let mut candidates: Vec<GcCandidate> = Vec::new();
        for e in entries {
            let id = e.manifest.id.clone();
            if keep.contains(id.as_str()) {
                continue;
            }
            if refcount.get(&id).copied().unwrap_or(0) > 0 {
                report.protected.push(id);
                continue;
            }
            report.scanned += 1;
            candidates.push(GcCandidate {
                id,
                size_bytes: e.size_bytes,
                created_at_unix: e.manifest.created_at_unix,
                class: e.manifest.class.clone(),
            });
        }
        candidates.sort_by(|a, b| {
            a.created_at_unix
                .cmp(&b.created_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });

        // Pass 1: TTL eviction with per-class overrides.
        let mut retained: Vec<GcCandidate> = Vec::with_capacity(candidates.len());
        for cand in candidates {
            let ttl = cand
                .class
                .as_ref()
                .and_then(|c| opts.class_ttl_secs.get(c).copied())
                .or(opts.older_than_secs);
            let expired = ttl.is_some_and(|t| now.saturating_sub(cand.created_at_unix) > t);
            if expired {
                report.removed.push(cand.id);
                report.freed_bytes = report.freed_bytes.saturating_add(cand.size_bytes);
            } else {
                retained.push(cand);
            }
        }

        // Pass 2: count cap.
        if let Some(max_count) = opts.max_count {
            while retained.len() > max_count {
                let cand = retained.remove(0);
                report.removed.push(cand.id);
                report.freed_bytes = report.freed_bytes.saturating_add(cand.size_bytes);
            }
        }

        // Pass 3: byte cap over real on-disk payload bytes.
        if let Some(max_bytes) = opts.max_bytes {
            let mut total: u64 = retained.iter().map(|c| c.size_bytes).sum();
            while total > max_bytes && !retained.is_empty() {
                let cand = retained.remove(0);
                total = total.saturating_sub(cand.size_bytes);
                report.removed.push(cand.id);
                report.freed_bytes = report.freed_bytes.saturating_add(cand.size_bytes);
            }
        }

        // Orphan sweep: manifest-less payload dirs are unrecoverable garbage
        // (crashed `checkpoint create`). They bypass the TTL/count/byte caps
        // but still honor `keep`, `dry_run`, and the grace window that
        // protects an in-flight create. Suspect dirs are report-only.
        let (orphans, suspects) = self.scan_unmanifested_dirs()?;
        report.suspect = suspects;
        let grace = opts.orphan_grace_secs.unwrap_or(DEFAULT_ORPHAN_GRACE_SECS);
        for (id, age_secs) in orphans {
            if keep.contains(id.as_str()) || age_secs < grace {
                continue;
            }
            let dir = self.base.join(&id);
            report.freed_bytes = report
                .freed_bytes
                .saturating_add(dir_size_bytes(&dir).unwrap_or(0));
            report.orphans.push(id.clone());
            if !opts.dry_run {
                let _ = fs::remove_dir_all(&dir);
            }
        }

        if !opts.dry_run {
            for id in &report.removed {
                let dir = self.snapshot_dir(id)?;
                let _ = fs::remove_dir_all(dir);
            }
        }
        Ok(report)
    }

    /// Store-level metrics: snapshot count, total bytes, sharing topology.
    pub fn stats(&self) -> Result<VmStoreStats> {
        if !self.base.is_dir() {
            return Err(state_store(
                &self.base,
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "vm snapshot base directory does not exist",
                ),
            ));
        }
        // Same rule as `gc`: a store with only orphans/suspects still
        // reports metrics instead of erroring on zero readable manifests.
        let entries = self.list().unwrap_or_default();
        let mut stats = VmStoreStats {
            snapshots: entries.len(),
            ..VmStoreStats::default()
        };
        let mut owners = BTreeSet::new();
        for e in &entries {
            stats.total_bytes = stats.total_bytes.saturating_add(e.size_bytes);
            if e.manifest.shares_payload() {
                stats.shared_payload_snapshots += 1;
                owners.insert(e.manifest.payload_source.clone());
            }
        }
        stats.shared_payload_owners = owners.len();
        if let Ok((orphans, suspects)) = self.scan_unmanifested_dirs() {
            stats.orphan_dirs = orphans.len();
            stats.suspect_dirs = suspects.len();
        }
        Ok(stats)
    }
}

/// Latest mtime (unix seconds) across `dir` and its immediate children —
/// approximates the last write activity for orphan-age checks. `None` when
/// metadata is unreadable.
fn last_activity_unix(dir: &Path) -> Option<u64> {
    let mut latest = fs::metadata(dir).ok()?.modified().ok()?;
    if let Ok(children) = fs::read_dir(dir) {
        for child in children.flatten() {
            if let Ok(meta) = child.metadata() {
                if let Ok(mtime) = meta.modified() {
                    if mtime > latest {
                        latest = mtime;
                    }
                }
            }
        }
    }
    latest.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> Result<(tempfile::TempDir, VmSnapshotStore)> {
        let dir = tempfile::tempdir().map_err(|source| state_store(Path::new("tmp"), source))?;
        let store = VmSnapshotStore::new(dir.path().join("vm-snaps"))?;
        Ok((dir, store))
    }

    fn manifest(id: &str, payload_source: &str) -> VmSnapshotManifest {
        VmSnapshotManifest {
            manifest_version: VM_SNAPSHOT_MANIFEST_VERSION,
            snapshot_format_version: 7,
            id: id.to_string(),
            parent_id: None,
            payload_source: payload_source.to_string(),
            cpu_template: "host".to_string(),
            kernel_release: Some("6.1.0".to_string()),
            mem_mib: 512,
            vcpu_count: 2,
            mem_file: None,
            vmstate_file: None,
            snapshot_file: None,
            rootfs_digest: Some("sha256:abc".to_string()),
            tap_device: Some("tap0".to_string()),
            block_file: Some("/var/lib/boxlet/rootfs.ext4".to_string()),
            vsock_socket: Some("/tmp/vsock.sock".to_string()),
            session: Some("sess-1".to_string()),
            class: Some("agent".to_string()),
            created_at_unix: now_unix(),
        }
    }

    fn write_payload(store: &VmSnapshotStore, id: &str) -> Result<()> {
        let dir = store.snapshot_dir(id)?;
        for name in [MEM_FILE_NAME, VMSTATE_FILE_NAME, SNAP_FILE_NAME] {
            fs::write(dir.join(name), b"payload").map_err(io_err(&dir))?;
        }
        Ok(())
    }

    #[test]
    fn register_load_and_list_roundtrip() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        let mut m = manifest("snap-a", "snap-a");
        m.mem_file = Some(MEM_FILE_NAME.into());
        m.vmstate_file = Some(VMSTATE_FILE_NAME.into());
        m.snapshot_file = Some(SNAP_FILE_NAME.into());
        store.register(&m)?;
        write_payload(&store, "snap-a")?;

        let loaded = store.load("snap-a")?;
        assert_eq!(loaded.id, "snap-a");
        assert!(!loaded.shares_payload());

        let entries = store.list()?;
        assert_eq!(entries.len(), 1);
        assert!(entries[0].size_bytes > 0);
        assert!(entries[0].referenced_by.is_empty());
        Ok(())
    }

    #[test]
    fn register_rejects_duplicate_and_bad_version() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        store.register(&manifest("snap-a", "snap-a"))?;
        assert!(matches!(
            store.register(&manifest("snap-a", "snap-a")),
            Err(BoxletError::ContainerAlreadyExists { .. })
        ));
        let mut bad = manifest("snap-b", "snap-b");
        bad.manifest_version = 99;
        assert!(store.register(&bad).is_err());
        Ok(())
    }

    #[test]
    fn fork_shares_payload_and_blocks_owner_delete() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        let mut parent = manifest("parent", "parent");
        parent.mem_file = Some(MEM_FILE_NAME.into());
        parent.vmstate_file = Some(VMSTATE_FILE_NAME.into());
        parent.snapshot_file = Some(SNAP_FILE_NAME.into());
        store.register(&parent)?;
        write_payload(&store, "parent")?;

        let child = store.fork("parent", "child-1")?;
        assert_eq!(child.parent_id.as_deref(), Some("parent"));
        assert_eq!(child.payload_source, "parent");
        assert!(child.shares_payload());
        assert!(child.mem_file.is_none());

        // Child resolves the parent's payload files.
        let (mem, vmstate, snap) = store.resolve_payload("child-1")?;
        assert!(mem.ends_with("mem"));
        assert!(vmstate.ends_with("vmstate"));
        assert!(snap.ends_with("snap"));

        // Deleting the owner while a fork references it must fail.
        assert!(store.delete("parent").is_err());

        // list() reports the reverse reference.
        let entries = store.list()?;
        let parent_entry = entries.iter().find(|e| e.manifest.id == "parent").unwrap();
        assert_eq!(parent_entry.referenced_by, vec!["child-1".to_string()]);

        // Once the child records its own payload, the parent is deletable.
        let child_dir = store.snapshot_dir("child-1")?;
        for name in [MEM_FILE_NAME, VMSTATE_FILE_NAME, SNAP_FILE_NAME] {
            fs::write(child_dir.join(name), b"diverged").map_err(io_err(&child_dir))?;
        }
        store.record_payload("child-1", MEM_FILE_NAME, VMSTATE_FILE_NAME, SNAP_FILE_NAME)?;
        assert!(!store.load("child-1")?.shares_payload());
        store.delete("parent")?;
        assert!(store.load("parent").is_err());
        Ok(())
    }

    #[test]
    fn resolve_payload_fails_closed_on_missing_files() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        store.register(&manifest("snap-a", "snap-a"))?;
        // No payload files written — restore must fail, not fabricate.
        assert!(store.resolve_payload("snap-a").is_err());
        Ok(())
    }

    #[test]
    fn gc_respects_ttl_count_bytes_keep_and_protection() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        // Old snapshot, no forks -> collectable.
        let mut old = manifest("old", "old");
        old.created_at_unix = now_unix() - 10_000;
        store.register(&old)?;
        // Parent + fork: parent is protected while fork lives.
        store.register(&manifest("parent", "parent"))?;
        write_payload(&store, "parent")?;
        store.fork("parent", "fork")?;
        // Pinned snapshot survives everything.
        store.register(&manifest("pinned", "pinned"))?;

        let report = store.gc(&VmGcOptions {
            older_than_secs: Some(100),
            keep: vec!["pinned".to_string()],
            dry_run: true,
            ..VmGcOptions::default()
        })?;
        assert!(report.removed.contains(&"old".to_string()));
        assert!(report.protected.contains(&"parent".to_string()));
        assert!(!report.removed.contains(&"pinned".to_string()));
        assert!(!report.removed.contains(&"fork".to_string()));
        // dry_run deleted nothing.
        assert!(store.load("old").is_ok());

        store.gc(&VmGcOptions {
            older_than_secs: Some(100),
            keep: vec!["pinned".to_string()],
            dry_run: false,
            ..VmGcOptions::default()
        })?;
        assert!(store.load("old").is_err());
        assert!(store.load("parent").is_ok());
        assert!(store.load("fork").is_ok());
        Ok(())
    }

    #[test]
    fn gc_class_ttl_override_beats_global() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        let mut fast = manifest("fast", "fast");
        fast.class = Some("ephemeral".to_string());
        fast.created_at_unix = now_unix() - 200;
        store.register(&fast)?;
        let mut slow = manifest("slow", "slow");
        slow.class = Some("golden".to_string());
        slow.created_at_unix = now_unix() - 200;
        store.register(&slow)?;

        let mut class_ttl = BTreeMap::new();
        class_ttl.insert("ephemeral".to_string(), 60);
        class_ttl.insert("golden".to_string(), 10_000);
        let report = store.gc(&VmGcOptions {
            older_than_secs: Some(50),
            class_ttl_secs: class_ttl,
            dry_run: true,
            ..VmGcOptions::default()
        })?;
        assert!(report.removed.contains(&"fast".to_string()));
        assert!(!report.removed.contains(&"slow".to_string()));
        Ok(())
    }

    #[test]
    fn gc_sweeps_orphan_dirs_and_reports_suspects() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        // Orphan: payload files, no manifest (crashed `checkpoint create`).
        let orphan_dir = store.snapshot_dir("orphan-1")?;
        fs::create_dir_all(&orphan_dir).map_err(io_err(&orphan_dir))?;
        for name in [MEM_FILE_NAME, VMSTATE_FILE_NAME, SNAP_FILE_NAME] {
            fs::write(orphan_dir.join(name), b"payload").map_err(io_err(&orphan_dir))?;
        }
        // Pinned orphan must survive collection.
        let pinned_dir = store.snapshot_dir("orphan-pinned")?;
        fs::create_dir_all(&pinned_dir).map_err(io_err(&pinned_dir))?;
        fs::write(pinned_dir.join(MEM_FILE_NAME), b"payload").map_err(io_err(&pinned_dir))?;
        // Suspect: manifest.json present but unparseable — report only.
        let suspect_dir = store.snapshot_dir("suspect-1")?;
        fs::create_dir_all(&suspect_dir).map_err(io_err(&suspect_dir))?;
        fs::write(suspect_dir.join(VM_SNAPSHOT_MANIFEST_FILE), b"not json")
            .map_err(io_err(&suspect_dir))?;

        // Huge grace: nothing is old enough — orphans kept, suspect reported.
        let report = store.gc(&VmGcOptions {
            orphan_grace_secs: Some(u64::MAX),
            dry_run: false,
            ..VmGcOptions::default()
        })?;
        assert!(report.orphans.is_empty());
        assert_eq!(report.suspect, vec!["suspect-1".to_string()]);
        assert!(orphan_dir.exists());

        // Zero grace: orphans collected except pinned; suspect untouched.
        let report = store.gc(&VmGcOptions {
            orphan_grace_secs: Some(0),
            keep: vec!["orphan-pinned".to_string()],
            dry_run: false,
            ..VmGcOptions::default()
        })?;
        assert!(report.orphans.contains(&"orphan-1".to_string()));
        assert!(!report.orphans.contains(&"orphan-pinned".to_string()));
        assert!(!orphan_dir.exists());
        assert!(pinned_dir.exists());
        assert!(suspect_dir.exists());

        // stats() surfaces the remaining orphan + suspect counts.
        let stats = store.stats()?;
        assert_eq!(stats.orphan_dirs, 1);
        assert_eq!(stats.suspect_dirs, 1);
        Ok(())
    }

    #[test]
    fn stats_reports_sharing_topology() -> Result<()> {
        let (_tmp, store) = temp_store()?;
        store.register(&manifest("a", "a"))?;
        store.fork("a", "b")?;
        store.fork("a", "c")?;
        let stats = store.stats()?;
        assert_eq!(stats.snapshots, 3);
        assert_eq!(stats.shared_payload_snapshots, 2);
        assert_eq!(stats.shared_payload_owners, 1);
        Ok(())
    }
}
