//! Deterministic filesystem tree manifests, diffs, and copy-on-write workspace snapshots.
//!
//! Provides the portable V2 foundation described in `docs/adr/002-filesystem-snapshots-and-diffing.md`
//! and `docs/adr/004-branch-promotion-and-rollback.md`:
//! capturing a base rootfs into a [`WorkspaceSnapshot`], branching it into `N` isolated sandbox
//! root directories, computing exact [`FsDiff`]s (`added`, `modified`, `deleted`) after
//! parallel agent runs complete, promoting a winning branch onto a target rootfs, and
//! deterministically rolling a mutated workspace back to an immutable checkpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{BoxletError, Result};
use crate::oci::validate_container_id;

/// Internal pivot directory skipped during rootfs manifest capture and snapshot copies.
const OLD_ROOT_DIR_NAME: &str = ".boxlet_old_root";

/// 64-bit FNV-1a offset basis.
const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// 64-bit FNV-1a prime.
const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

static STAGE_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Classification of a filesystem entry inside a [`TreeManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
}

/// Deterministic metadata recorded for a single relative path in a [`TreeManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMetadata {
    /// Kind of filesystem entry (`File`, `Directory`, or `Symlink`).
    pub kind: EntryKind,
    /// Logical byte size (`0` for directories, byte length for regular files and symlinks).
    pub size: u64,
    /// Lower 12 POSIX permission bits (`mode & 0o7777`).
    pub mode: u32,
    /// 64-bit FNV-1a digest of file contents for regular files or link target path for symlinks (`None` for directories).
    pub fnv1a64: Option<u64>,
}

/// Alias for [`EntryMetadata`] referenced in architecture documentation.
pub type FileEntryMetadata = EntryMetadata;

/// Deterministic, ordered snapshot of every entry inside a root filesystem directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeManifest {
    /// Map from root-relative path to [`EntryMetadata`], ordered lexicographically.
    pub entries: BTreeMap<PathBuf, EntryMetadata>,
}

/// Structured filesystem diff between two [`TreeManifest`] snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsDiff {
    /// Relative paths present in the target manifest that did not exist in the base manifest.
    pub added: Vec<PathBuf>,
    /// Relative paths present in both manifests whose [`EntryMetadata`] changed.
    pub modified: Vec<PathBuf>,
    /// Relative paths present in the base manifest that were removed from the target manifest.
    pub deleted: Vec<PathBuf>,
}

impl FsDiff {
    /// Returns `true` if no entries were added, modified, or deleted.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }

    /// Returns the total number of added, modified, and deleted paths.
    pub fn total_changes(&self) -> usize {
        self.added.len() + self.modified.len() + self.deleted.len()
    }
}

impl TreeManifest {
    /// Recursively walks `root` deterministically and captures a [`TreeManifest`].
    ///
    /// Symbolic links are inspected via `symlink_metadata` without following targets outside
    /// `root`, regular files are hashed with 64-bit FNV-1a, and `.boxlet_old_root` is skipped.
    pub fn capture(root: &Path) -> Result<Self> {
        if !root.exists() {
            return Err(BoxletError::StateStore {
                path: root.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "snapshot root directory does not exist",
                ),
            });
        }

        let mut entries = BTreeMap::new();
        capture_dir_recursive(root, root, &mut entries)?;
        Ok(Self { entries })
    }

    /// Computes the deterministic [`FsDiff`] from `self` (before) to `after`.
    pub fn diff(&self, after: &TreeManifest) -> FsDiff {
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();

        for (path, before_meta) in &self.entries {
            match after.entries.get(path) {
                None => deleted.push(path.clone()),
                Some(after_meta) if after_meta != before_meta => modified.push(path.clone()),
                Some(_) => {}
            }
        }

        for path in after.entries.keys() {
            if !self.entries.contains_key(path) {
                added.push(path.clone());
            }
        }

        FsDiff {
            added,
            modified,
            deleted,
        }
    }
}

/// Immutable checkpoint of a workspace rootfs that can spawn isolated writable branches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    /// Validated unique identifier for this snapshot.
    pub id: String,
    /// Directory holding the checkpointed base rootfs contents.
    pub snapshot_dir: PathBuf,
    /// Deterministic manifest captured when the snapshot was created.
    pub manifest: TreeManifest,
}

impl WorkspaceSnapshot {
    /// Creates a new [`WorkspaceSnapshot`] by copying `source_rootfs` into `<snapshot_base>/<id>`
    /// and capturing its initial [`TreeManifest`].
    pub fn create(
        id: impl Into<String>,
        source_rootfs: &Path,
        snapshot_base: &Path,
    ) -> Result<Self> {
        let id = id.into();
        validate_container_id(&id)?;

        if !source_rootfs.exists() {
            return Err(BoxletError::StateStore {
                path: source_rootfs.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "source rootfs directory does not exist",
                ),
            });
        }

        let snapshot_dir = snapshot_base.join(&id);
        ensure_not_nested(source_rootfs, &snapshot_dir)?;

        fs::create_dir_all(snapshot_base).map_err(|source| BoxletError::StateStore {
            path: snapshot_base.to_path_buf(),
            source,
        })?;

        match fs::create_dir(&snapshot_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(BoxletError::ContainerAlreadyExists { id });
            }
            Err(source) => {
                return Err(BoxletError::StateStore {
                    path: snapshot_dir,
                    source,
                });
            }
        }

        let manifest = match copy_tree_recursive(source_rootfs, &snapshot_dir, true)
            .and_then(|()| TreeManifest::capture(&snapshot_dir))
        {
            Ok(manifest) => manifest,
            Err(err) => {
                let _ = fs::remove_dir_all(&snapshot_dir);
                return Err(err);
            }
        };

        Ok(Self {
            id,
            snapshot_dir,
            manifest,
        })
    }

    /// Creates an isolated writable branch of this snapshot at `<branch_dest>/<branch_id>`
    /// and returns the resulting branch rootfs path.
    pub fn branch(&self, branch_id: &str, branch_dest: &Path) -> Result<PathBuf> {
        validate_container_id(branch_id)?;

        let branch_path = branch_dest.join(branch_id);
        ensure_not_nested(&self.snapshot_dir, &branch_path)?;

        fs::create_dir_all(branch_dest).map_err(|source| BoxletError::StateStore {
            path: branch_dest.to_path_buf(),
            source,
        })?;

        match fs::create_dir(&branch_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(BoxletError::ContainerAlreadyExists {
                    id: branch_id.to_string(),
                });
            }
            Err(source) => {
                return Err(BoxletError::StateStore {
                    path: branch_path,
                    source,
                });
            }
        }

        if let Err(err) = copy_tree_recursive(&self.snapshot_dir, &branch_path, true) {
            let _ = fs::remove_dir_all(&branch_path);
            return Err(err);
        }
        Ok(branch_path)
    }

    /// Loads an existing [`WorkspaceSnapshot`] from `snapshot_dir` and captures its [`TreeManifest`].
    pub fn load(id: impl Into<String>, snapshot_dir: &Path) -> Result<Self> {
        let id = id.into();
        validate_container_id(&id)?;
        let manifest = TreeManifest::capture(snapshot_dir)?;
        Ok(Self {
            id,
            snapshot_dir: snapshot_dir.to_path_buf(),
            manifest,
        })
    }

    /// Promotes a winning branch rootfs (`branch_rootfs`) onto `target_rootfs`, updating
    /// `target_rootfs` to match `branch_rootfs` and returning the branch's [`FsDiff`]
    /// relative to this snapshot's base [`TreeManifest`].
    pub fn promote_branch(&self, branch_rootfs: &Path, target_rootfs: &Path) -> Result<FsDiff> {
        ensure_dir_exists(branch_rootfs, "branch rootfs directory does not exist")?;
        ensure_dir_exists(target_rootfs, "target rootfs directory does not exist")?;
        ensure_not_nested(branch_rootfs, target_rootfs)?;
        ensure_not_nested(target_rootfs, branch_rootfs)?;
        ensure_not_nested(&self.snapshot_dir, target_rootfs)?;
        ensure_not_nested(target_rootfs, &self.snapshot_dir)?;
        ensure_not_nested(&self.snapshot_dir, branch_rootfs)?;
        ensure_not_nested(branch_rootfs, &self.snapshot_dir)?;

        let current_target = TreeManifest::capture(target_rootfs)?;
        if !self.manifest.diff(&current_target).is_empty() {
            return Err(BoxletError::StateStore {
                path: target_rootfs.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "target rootfs diverged from base snapshot during branch evaluation",
                ),
            });
        }

        let branch_manifest = TreeManifest::capture(branch_rootfs)?;
        let branch_diff = self.manifest.diff(&branch_manifest);
        let _applied = sync_tree_to_source(branch_rootfs, &branch_manifest, target_rootfs)?;
        Ok(branch_diff)
    }

    /// Restores `target_rootfs` to match this snapshot's immutable checkpoint directory,
    /// returning the [`FsDiff`] applied from the pre-restore `target_rootfs` state to the snapshot.
    pub fn restore(&self, target_rootfs: &Path) -> Result<FsDiff> {
        ensure_dir_exists(&self.snapshot_dir, "snapshot root directory does not exist")?;
        ensure_dir_exists(target_rootfs, "target rootfs directory does not exist")?;
        ensure_not_nested(&self.snapshot_dir, target_rootfs)?;
        ensure_not_nested(target_rootfs, &self.snapshot_dir)?;

        sync_tree_to_source(&self.snapshot_dir, &self.manifest, target_rootfs)
    }

    /// Restores `target_rootfs` to match an arbitrary `snapshot_dir` on disk, returning the
    /// [`FsDiff`] applied from the pre-restore `target_rootfs` state to `snapshot_dir`.
    pub fn restore_from_dir(snapshot_dir: &Path, target_rootfs: &Path) -> Result<FsDiff> {
        sync_rootfs_delta(snapshot_dir, target_rootfs)
    }
}

/// Synchronizes `target_rootfs` so its directory tree matches `source_rootfs`, returning the
/// [`FsDiff`] applied from `target_rootfs` (before) to `source_rootfs` (after).
pub fn sync_rootfs_delta(source_rootfs: &Path, target_rootfs: &Path) -> Result<FsDiff> {
    ensure_dir_exists(source_rootfs, "source rootfs directory does not exist")?;
    ensure_dir_exists(target_rootfs, "target rootfs directory does not exist")?;
    ensure_not_nested(source_rootfs, target_rootfs)?;
    ensure_not_nested(target_rootfs, source_rootfs)?;

    let source_manifest = TreeManifest::capture(source_rootfs)?;
    sync_tree_to_source(source_rootfs, &source_manifest, target_rootfs)
}

fn ensure_dir_exists(path: &Path, message: &'static str) -> Result<()> {
    if !path.exists() {
        return Err(BoxletError::StateStore {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, message),
        });
    }
    Ok(())
}

fn sync_tree_to_source(
    source_rootfs: &Path,
    source_manifest: &TreeManifest,
    target_rootfs: &Path,
) -> Result<FsDiff> {
    let source_root_meta =
        fs::symlink_metadata(source_rootfs).map_err(|source| BoxletError::StateStore {
            path: source_rootfs.to_path_buf(),
            source,
        })?;
    let source_root_mode = extract_mode(&source_root_meta);
    let target_root_meta =
        fs::symlink_metadata(target_rootfs).map_err(|source| BoxletError::StateStore {
            path: target_rootfs.to_path_buf(),
            source,
        })?;
    let target_root_mode = extract_mode(&target_root_meta);

    let target_manifest = TreeManifest::capture(target_rootfs)?;
    let applied_diff = target_manifest.diff(source_manifest);

    // Collect relative directory paths whose immediate or nested children are added,
    // modified, or deleted so we only `chmod` directories that actually require writes.
    let mut touched_dirs = BTreeSet::new();
    let mut root_touched = false;
    for changed in applied_diff
        .added
        .iter()
        .chain(applied_diff.modified.iter())
        .chain(applied_diff.deleted.iter())
    {
        let mut cursor = changed.parent();
        while let Some(parent) = cursor {
            if parent.as_os_str().is_empty() {
                root_touched = true;
                break;
            }
            touched_dirs.insert(parent.to_path_buf());
            cursor = parent.parent();
        }
        if changed.parent().is_none_or(|p| p.as_os_str().is_empty()) {
            root_touched = true;
        }
    }

    if root_touched {
        make_dir_writable(target_rootfs)?;
    }
    for rel_dir in &touched_dirs {
        if let Some(meta) = target_manifest.entries.get(rel_dir) {
            if meta.kind == EntryKind::Directory {
                let dir_path = target_rootfs.join(rel_dir);
                if dir_path.exists() {
                    make_dir_writable(&dir_path)?;
                }
            }
        }
    }

    // Remove deleted paths and paths whose EntryKind changed, deepest paths first.
    let mut paths_to_remove: Vec<PathBuf> = target_manifest
        .entries
        .iter()
        .filter_map(
            |(rel_path, target_meta)| match source_manifest.entries.get(rel_path) {
                None => Some(rel_path.clone()),
                Some(source_meta) if source_meta.kind != target_meta.kind => Some(rel_path.clone()),
                Some(_) => None,
            },
        )
        .collect();
    paths_to_remove.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| b.cmp(a))
    });

    for rel_path in paths_to_remove {
        let dst_path = target_rootfs.join(&rel_path);
        remove_entry_if_exists(&dst_path)?;
    }

    // Apply additions and modifications in topological (parent-before-child) order.
    for (rel_path, src_meta) in &source_manifest.entries {
        let needs_update = target_manifest.entries.get(rel_path) != Some(src_meta);
        let src_path = source_rootfs.join(rel_path);
        let dst_path = target_rootfs.join(rel_path);

        match src_meta.kind {
            EntryKind::Directory => {
                if !dst_path.exists() {
                    fs::create_dir_all(&dst_path).map_err(|source| BoxletError::StateStore {
                        path: dst_path.clone(),
                        source,
                    })?;
                    touched_dirs.insert(rel_path.clone());
                }
                if touched_dirs.contains(rel_path) {
                    make_dir_writable(&dst_path)?;
                }
            }
            EntryKind::Symlink => {
                if needs_update {
                    remove_entry_if_exists(&dst_path)?;
                    let link_target =
                        fs::read_link(&src_path).map_err(|source| BoxletError::StateStore {
                            path: src_path.clone(),
                            source,
                        })?;
                    create_symlink(&link_target, &dst_path)?;
                }
            }
            EntryKind::File => {
                if needs_update {
                    atomic_copy_file(&src_path, &dst_path, src_meta.mode)?;
                }
            }
        }
    }

    // Restore directory permissions in reverse depth order for touched or mode-changed directories.
    let mut source_dirs: Vec<(&PathBuf, u32)> = source_manifest
        .entries
        .iter()
        .filter_map(|(rel_path, meta)| {
            if meta.kind == EntryKind::Directory {
                let mode_changed = target_manifest
                    .entries
                    .get(rel_path)
                    .is_none_or(|t| t.mode != meta.mode);
                if mode_changed || touched_dirs.contains(rel_path) {
                    return Some((rel_path, meta.mode));
                }
            }
            None
        })
        .collect();
    source_dirs.sort_by(|(a, _), (b, _)| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| b.cmp(a))
    });

    for (rel_path, mode) in source_dirs {
        let dst_path = target_rootfs.join(rel_path);
        set_mode_permissions(&dst_path, mode)?;
    }

    if root_touched || source_root_mode != target_root_mode {
        set_mode_permissions(target_rootfs, source_root_mode)?;
    }

    Ok(applied_diff)
}

fn atomic_copy_file(src_path: &Path, dst_path: &Path, mode: u32) -> Result<()> {
    let parent = dst_path.parent().unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let seq = STAGE_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stage_path = parent.join(format!(".boxlet-stage-{pid}-{seq}"));

    if let Err(source) = fs::copy(src_path, &stage_path) {
        let _ = fs::remove_file(&stage_path);
        return Err(BoxletError::StateStore {
            path: dst_path.to_path_buf(),
            source,
        });
    }
    if let Err(err) = set_mode_permissions(&stage_path, mode) {
        let _ = fs::remove_file(&stage_path);
        return Err(err);
    }
    if let Err(source) = fs::rename(&stage_path, dst_path) {
        let _ = fs::remove_file(&stage_path);
        return Err(BoxletError::StateStore {
            path: dst_path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn remove_entry_if_exists(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(BoxletError::StateStore {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    if meta.file_type().is_dir() {
        fs::remove_dir_all(path).map_err(|source| BoxletError::StateStore {
            path: path.to_path_buf(),
            source,
        })
    } else {
        fs::remove_file(path).map_err(|source| BoxletError::StateStore {
            path: path.to_path_buf(),
            source,
        })
    }
}

#[cfg(unix)]
fn make_dir_writable(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|source| BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    })?;
    let current_mode = meta.permissions().mode() & 0o7777;
    if current_mode & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(current_mode | 0o700)).map_err(
            |source| BoxletError::StateStore {
                path: path.to_path_buf(),
                source,
            },
        )?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_dir_writable(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|source| BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    })?;
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        fs::set_permissions(path, perms).map_err(|source| BoxletError::StateStore {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode_permissions(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777)).map_err(|source| {
        BoxletError::StateStore {
            path: path.to_path_buf(),
            source,
        }
    })
}

#[cfg(not(unix))]
fn set_mode_permissions(path: &Path, mode: u32) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|source| BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    })?;
    let mut perms = meta.permissions();
    perms.set_readonly(mode & 0o200 == 0);
    fs::set_permissions(path, perms).map_err(|source| BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    })
}

fn resolve_existing_prefix(path: &Path) -> Result<PathBuf> {
    let mut current = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| BoxletError::StateStore {
                path: path.to_path_buf(),
                source,
            })?
            .join(path)
    };
    let mut tail = Vec::new();
    while !current.exists() {
        if let Some(name) = current.file_name() {
            tail.push(name.to_os_string());
        }
        if !current.pop() {
            break;
        }
    }
    let mut resolved = fs::canonicalize(&current).map_err(|source| BoxletError::StateStore {
        path: current,
        source,
    })?;
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn ensure_not_nested(src_root: &Path, dst_root: &Path) -> Result<()> {
    let canon_src = fs::canonicalize(src_root).map_err(|source| BoxletError::StateStore {
        path: src_root.to_path_buf(),
        source,
    })?;
    let resolved_dst = resolve_existing_prefix(dst_root)?;
    if resolved_dst.starts_with(&canon_src) {
        return Err(BoxletError::StateStore {
            path: dst_root.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination directory cannot be inside source rootfs directory",
            ),
        });
    }
    Ok(())
}

fn capture_dir_recursive(
    root: &Path,
    current: &Path,
    entries: &mut BTreeMap<PathBuf, EntryMetadata>,
) -> Result<()> {
    let read_dir = fs::read_dir(current).map_err(|source| BoxletError::StateStore {
        path: current.to_path_buf(),
        source,
    })?;

    let mut dir_entries = Vec::new();
    for item in read_dir {
        let entry = item.map_err(|source| BoxletError::StateStore {
            path: current.to_path_buf(),
            source,
        })?;
        dir_entries.push(entry);
    }
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
        let path = entry.path();
        let rel_path = match path.strip_prefix(root) {
            Ok(rel) => rel.to_path_buf(),
            Err(_) => continue,
        };

        if rel_path.as_os_str() == OLD_ROOT_DIR_NAME {
            continue;
        }

        let meta = fs::symlink_metadata(&path).map_err(|source| BoxletError::StateStore {
            path: path.clone(),
            source,
        })?;
        let file_type = meta.file_type();
        let mode = extract_mode(&meta);

        if file_type.is_dir() {
            entries.insert(
                rel_path,
                EntryMetadata {
                    kind: EntryKind::Directory,
                    size: 0,
                    mode,
                    fnv1a64: None,
                },
            );
            capture_dir_recursive(root, &path, entries)?;
        } else if file_type.is_symlink() {
            let target = fs::read_link(&path).map_err(|source| BoxletError::StateStore {
                path: path.clone(),
                source,
            })?;
            let target_bytes = target.as_os_str().as_encoded_bytes();
            entries.insert(
                rel_path,
                EntryMetadata {
                    kind: EntryKind::Symlink,
                    size: target_bytes.len() as u64,
                    mode,
                    fnv1a64: Some(hash_bytes_fnv1a64(target_bytes)),
                },
            );
        } else if file_type.is_file() {
            let hash = hash_file_fnv1a64(&path)?;
            entries.insert(
                rel_path,
                EntryMetadata {
                    kind: EntryKind::File,
                    size: meta.len(),
                    mode,
                    fnv1a64: Some(hash),
                },
            );
        }
    }

    Ok(())
}

fn copy_tree_recursive(src_dir: &Path, dst_dir: &Path, is_root: bool) -> Result<()> {
    let read_dir = fs::read_dir(src_dir).map_err(|source| BoxletError::StateStore {
        path: src_dir.to_path_buf(),
        source,
    })?;

    let mut dir_entries = Vec::new();
    for item in read_dir {
        let entry = item.map_err(|source| BoxletError::StateStore {
            path: src_dir.to_path_buf(),
            source,
        })?;
        dir_entries.push(entry);
    }
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
        let file_name = entry.file_name();
        if is_root && file_name == OLD_ROOT_DIR_NAME {
            continue;
        }

        let src_path = entry.path();
        let dst_path = dst_dir.join(&file_name);
        let meta = fs::symlink_metadata(&src_path).map_err(|source| BoxletError::StateStore {
            path: src_path.clone(),
            source,
        })?;
        let file_type = meta.file_type();

        if file_type.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|source| BoxletError::StateStore {
                path: dst_path.clone(),
                source,
            })?;
            copy_tree_recursive(&src_path, &dst_path, false)?;
            fs::set_permissions(&dst_path, meta.permissions()).map_err(|source| {
                BoxletError::StateStore {
                    path: dst_path.clone(),
                    source,
                }
            })?;
        } else if file_type.is_symlink() {
            let target = fs::read_link(&src_path).map_err(|source| BoxletError::StateStore {
                path: src_path.clone(),
                source,
            })?;
            create_symlink(&target, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|source| BoxletError::StateStore {
                path: dst_path.clone(),
                source,
            })?;
            fs::set_permissions(&dst_path, meta.permissions()).map_err(|source| {
                BoxletError::StateStore {
                    path: dst_path,
                    source,
                }
            })?;
        }
    }

    Ok(())
}

#[cfg(unix)]
fn extract_mode(meta: &fs::Metadata) -> u32 {
    meta.mode() & 0o7777
}

#[cfg(not(unix))]
fn extract_mode(meta: &fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    }
}

#[cfg(unix)]
fn create_symlink(target: &Path, link_path: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, link_path).map_err(|source| BoxletError::StateStore {
        path: link_path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn create_symlink(_target: &Path, link_path: &Path) -> Result<()> {
    Err(BoxletError::StateStore {
        path: link_path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks require a Unix host filesystem",
        ),
    })
}

fn hash_bytes_fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

fn hash_file_fnv1a64(path: &Path) -> Result<u64> {
    let mut file = File::open(path).map_err(|source| BoxletError::StateStore {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hash = FNV1A_64_OFFSET_BASIS;
    let mut buf = [0u8; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|source| BoxletError::StateStore {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        for &byte in &buf[..n] {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV1A_64_PRIME);
        }
    }
    Ok(hash)
}

/// Retention knobs for [`gc_snapshots`]. All limits are optional; a snapshot
/// is removed when it violates `older_than_secs` (age since the snapshot
/// directory's mtime) or when it is among the oldest entries needed to bring
/// the store back under `max_count`/`max_bytes`. `keep` pins snapshot ids.
#[derive(Debug, Clone, Default)]
pub struct GcOptions {
    /// Remove snapshots whose directory mtime is older than this many seconds.
    pub older_than_secs: Option<u64>,
    /// Maximum number of snapshot directories to retain.
    pub max_count: Option<usize>,
    /// Maximum total bytes across retained snapshot directories.
    pub max_bytes: Option<u64>,
    /// Snapshot ids that are never collected.
    pub keep: Vec<String>,
    /// Report what would be removed without deleting anything.
    pub dry_run: bool,
}

/// Outcome of a [`gc_snapshots`] pass.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GcReport {
    /// Snapshot directories considered (excluding `keep` pins and non-dirs).
    pub scanned: usize,
    /// Snapshot ids selected for removal, oldest first.
    pub removed: Vec<String>,
    /// Bytes freed (or that would be freed under `dry_run`).
    pub freed_bytes: u64,
    /// Per-directory errors encountered while sizing; collection continued.
    pub errors: Vec<String>,
    /// True when `dry_run` was set — nothing was deleted.
    pub dry_run: bool,
}

struct GcCandidate {
    id: String,
    size_bytes: u64,
    modified_ms: u64,
}

pub(crate) fn dir_size_bytes(root: &Path) -> std::io::Result<u64> {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                total = total.saturating_add(entry.metadata()?.len());
            }
        }
    }
    Ok(total)
}

fn modified_ms(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Collects old/oversized snapshot directories under `base` per [`GcOptions`].
///
/// Deterministic: candidates are ordered by `(mtime, id)` ascending and
/// removed oldest-first until every configured limit is satisfied. Pinning
/// via `keep` exempts a snapshot from all rules. Per-directory stat failures
/// are reported in `errors` and skipped rather than aborting the pass.
pub fn gc_snapshots(base: &Path, opts: &GcOptions) -> Result<GcReport> {
    if !base.is_dir() {
        return Err(BoxletError::StateStore {
            path: base.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "snapshot base directory does not exist",
            ),
        });
    }

    let keep: std::collections::BTreeSet<&str> = opts.keep.iter().map(String::as_str).collect();
    let mut candidates: Vec<GcCandidate> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for entry in fs::read_dir(base).map_err(|source| BoxletError::StateStore {
        path: base.to_path_buf(),
        source,
    })? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("read_dir entry: {e}"));
                continue;
            }
        };
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            errors.push(format!("file_type {}: failed", path.display()));
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        if keep.contains(id.as_str()) {
            continue;
        }
        let size_bytes = match dir_size_bytes(&path) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!("size {}: {e}", path.display()));
                continue;
            }
        };
        let modified_ms = entry.metadata().map(|m| modified_ms(&m)).unwrap_or(0);
        candidates.push(GcCandidate {
            id,
            size_bytes,
            modified_ms,
        });
    }

    candidates.sort_by(|a, b| {
        a.modified_ms
            .cmp(&b.modified_ms)
            .then_with(|| a.id.cmp(&b.id))
    });

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let ttl_ms = opts.older_than_secs.map(|s| s.saturating_mul(1000));

    let mut report = GcReport {
        scanned: candidates.len(),
        dry_run: opts.dry_run,
        errors,
        ..GcReport::default()
    };

    // Pass 1: TTL eviction.
    let mut retained: Vec<GcCandidate> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let expired = ttl_ms.is_some_and(|ttl| cand.modified_ms.saturating_add(ttl) < now_ms);
        if expired {
            report.removed.push(cand.id);
            report.freed_bytes = report.freed_bytes.saturating_add(cand.size_bytes);
        } else {
            retained.push(cand);
        }
    }

    // Pass 2: count cap — drop oldest until under the limit.
    if let Some(max_count) = opts.max_count {
        while retained.len() > max_count {
            let cand = retained.remove(0);
            report.removed.push(cand.id);
            report.freed_bytes = report.freed_bytes.saturating_add(cand.size_bytes);
        }
    }

    // Pass 3: byte cap — drop oldest until total size is under the limit.
    if let Some(max_bytes) = opts.max_bytes {
        let mut total: u64 = retained.iter().map(|c| c.size_bytes).sum();
        while total > max_bytes && !retained.is_empty() {
            let cand = retained.remove(0);
            total = total.saturating_sub(cand.size_bytes);
            report.removed.push(cand.id);
            report.freed_bytes = report.freed_bytes.saturating_add(cand.size_bytes);
        }
    }

    if !opts.dry_run {
        for id in &report.removed {
            let _ = fs::remove_dir_all(base.join(id));
        }
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// Git-like snapshot log (V11-M3)
// ---------------------------------------------------------------------------

/// One row in a [`SnapshotLogReport`].
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotLogEntry {
    /// Snapshot directory name.
    pub id: String,
    /// Absolute path to the snapshot directory.
    pub path: PathBuf,
    /// Number of entries in the captured [`TreeManifest`] (`0` on read error).
    pub entries: usize,
    /// Directory mtime in unix milliseconds (best-effort chronology).
    pub modified_ms: u64,
    /// [`FsDiff`] versus the chronologically previous snapshot in the store
    /// (`None` for the oldest snapshot or when the previous manifest could
    /// not be captured).
    pub diff_from_previous: Option<FsDiff>,
    /// Non-fatal error encountered while reading this snapshot.
    pub error: Option<String>,
}

/// Git-like log over the filesystem-snapshot store.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SnapshotLogReport {
    /// Base directory that was scanned.
    pub base: PathBuf,
    /// Snapshots ordered newest-first (reverse chronological by
    /// `(mtime, id)`); `diff_from_previous` still refers to the
    /// chronologically previous snapshot.
    pub snapshots: Vec<SnapshotLogEntry>,
    /// Directory-level enumeration errors (non-fatal).
    pub errors: Vec<String>,
}

/// Lists every snapshot directory under `base` newest-first with manifest
/// entry counts and per-snapshot diffs against the chronologically previous
/// snapshot.
///
/// Chronology is best-effort: snapshots carry no parent/lineage metadata on
/// disk, so ordering uses directory mtime then id (same ordering as
/// [`gc_snapshots`]). A snapshot created by copying an older tree will diff
/// against whatever precedes it in that order, not necessarily its logical
/// parent.
pub fn snapshot_log(base: &Path) -> Result<SnapshotLogReport> {
    if !base.is_dir() {
        return Err(BoxletError::StateStore {
            path: base.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "snapshot base directory does not exist",
            ),
        });
    }

    struct Raw {
        id: String,
        path: PathBuf,
        modified_ms: u64,
    }

    let mut raw: Vec<Raw> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for entry in fs::read_dir(base).map_err(|source| BoxletError::StateStore {
        path: base.to_path_buf(),
        source,
    })? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("read_dir entry: {e}"));
                continue;
            }
        };
        let Ok(ft) = entry.file_type() else {
            errors.push(format!("file_type {}: failed", entry.path().display()));
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        raw.push(Raw {
            id: entry.file_name().to_string_lossy().into_owned(),
            path: entry.path(),
            modified_ms: entry.metadata().map(|m| modified_ms(&m)).unwrap_or(0),
        });
    }
    raw.sort_by(|a, b| {
        a.modified_ms
            .cmp(&b.modified_ms)
            .then_with(|| a.id.cmp(&b.id))
    });

    // Capture manifests chronologically so each diff is vs. the previous.
    let mut entries_out: Vec<SnapshotLogEntry> = Vec::with_capacity(raw.len());
    let mut prev_manifest: Option<TreeManifest> = None;
    for snap in &raw {
        match TreeManifest::capture(&snap.path) {
            Ok(manifest) => {
                let diff = prev_manifest.as_ref().map(|prev| prev.diff(&manifest));
                entries_out.push(SnapshotLogEntry {
                    id: snap.id.clone(),
                    path: snap.path.clone(),
                    entries: manifest.entries.len(),
                    modified_ms: snap.modified_ms,
                    diff_from_previous: diff,
                    error: None,
                });
                prev_manifest = Some(manifest);
            }
            Err(e) => {
                entries_out.push(SnapshotLogEntry {
                    id: snap.id.clone(),
                    path: snap.path.clone(),
                    entries: 0,
                    modified_ms: snap.modified_ms,
                    diff_from_previous: None,
                    error: Some(e.to_string()),
                });
                // Keep prev_manifest: a broken snapshot should not reset the
                // diff baseline for its successor.
            }
        }
    }

    entries_out.reverse();
    Ok(SnapshotLogReport {
        base: base.to_path_buf(),
        snapshots: entries_out,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tempdir() -> Result<tempfile::TempDir> {
        tempfile::tempdir().map_err(|source| BoxletError::StateStore {
            path: PathBuf::from("tempdir"),
            source,
        })
    }

    fn write_file(path: &Path, contents: &[u8]) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| BoxletError::StateStore {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(path, contents).map_err(|source| BoxletError::StateStore {
            path: path.to_path_buf(),
            source,
        })
    }

    #[test]
    fn three_way_workspace_branching_computes_exact_diffs_without_mutating_base() -> Result<()> {
        let tmp = make_tempdir()?;
        let source_rootfs = tmp.path().join("source-rootfs");
        let snapshot_base = tmp.path().join("snapshots");
        let branches_base = tmp.path().join("branches");

        // Populate base rootfs (+ internal .boxlet_old_root which must be ignored)
        write_file(&source_rootfs.join("etc/config.toml"), b"port = 8080\n")?;
        write_file(&source_rootfs.join("src/main.rs"), b"fn main() {}\n")?;
        write_file(&source_rootfs.join("README.md"), b"# Base Workspace\n")?;
        write_file(
            &source_rootfs.join(".boxlet_old_root/leaked.txt"),
            b"ignore me",
        )?;

        let snapshot = WorkspaceSnapshot::create("base-v1", &source_rootfs, &snapshot_base)?;
        assert!(!snapshot
            .manifest
            .entries
            .contains_key(Path::new(".boxlet_old_root")));

        // Branch into 3 independent sandboxes
        let branch_a = snapshot.branch("branch-a", &branches_base)?;
        let branch_b = snapshot.branch("branch-b", &branches_base)?;
        let branch_c = snapshot.branch("branch-c", &branches_base)?;

        // branch-a: adds a new module and modifies src/main.rs
        write_file(&branch_a.join("src/agent_a.rs"), b"pub fn solve() {}\n")?;
        write_file(
            &branch_a.join("src/main.rs"),
            b"mod agent_a;\nfn main() { agent_a::solve(); }\n",
        )?;

        // branch-b: modifies etc/config.toml and deletes README.md
        write_file(&branch_b.join("etc/config.toml"), b"port = 9090\n")?;
        fs::remove_file(branch_b.join("README.md")).map_err(|source| BoxletError::StateStore {
            path: branch_b.join("README.md"),
            source,
        })?;

        // branch-c: adds a test file, modifies README.md, and deletes src/main.rs
        write_file(&branch_c.join("tests/smoke.rs"), b"#[test] fn ok() {}\n")?;
        write_file(&branch_c.join("README.md"), b"# Candidate C\n")?;
        fs::remove_file(branch_c.join("src/main.rs")).map_err(|source| {
            BoxletError::StateStore {
                path: branch_c.join("src/main.rs"),
                source,
            }
        })?;

        // Compute diffs for each branch against the base snapshot
        let diff_a = snapshot.manifest.diff(&TreeManifest::capture(&branch_a)?);
        assert!(!diff_a.is_empty());
        assert_eq!(diff_a.total_changes(), 2);
        assert_eq!(diff_a.added, vec![PathBuf::from("src/agent_a.rs")]);
        assert_eq!(diff_a.modified, vec![PathBuf::from("src/main.rs")]);
        assert!(diff_a.deleted.is_empty());

        let diff_b = snapshot.manifest.diff(&TreeManifest::capture(&branch_b)?);
        assert!(!diff_b.is_empty());
        assert_eq!(diff_b.total_changes(), 2);
        assert!(diff_b.added.is_empty());
        assert_eq!(diff_b.modified, vec![PathBuf::from("etc/config.toml")]);
        assert_eq!(diff_b.deleted, vec![PathBuf::from("README.md")]);

        let diff_c = snapshot.manifest.diff(&TreeManifest::capture(&branch_c)?);
        assert!(!diff_c.is_empty());
        assert_eq!(diff_c.total_changes(), 4);
        assert_eq!(
            diff_c.added,
            vec![PathBuf::from("tests"), PathBuf::from("tests/smoke.rs")]
        );
        assert_eq!(diff_c.modified, vec![PathBuf::from("README.md")]);
        assert_eq!(diff_c.deleted, vec![PathBuf::from("src/main.rs")]);

        // Verify the original snapshot directory is completely untouched
        let current_snapshot_manifest = TreeManifest::capture(&snapshot.snapshot_dir)?;
        let snapshot_self_diff = snapshot.manifest.diff(&current_snapshot_manifest);
        assert!(snapshot_self_diff.is_empty());
        assert_eq!(snapshot_self_diff.total_changes(), 0);
        assert_eq!(current_snapshot_manifest, snapshot.manifest);

        Ok(())
    }

    #[test]
    fn duplicate_snapshot_or_branch_id_and_invalid_ids_are_rejected() -> Result<()> {
        let tmp = make_tempdir()?;
        let source_rootfs = tmp.path().join("rootfs");
        let snapshot_base = tmp.path().join("snapshots");
        write_file(&source_rootfs.join("hello.txt"), b"world")?;

        assert!(matches!(
            WorkspaceSnapshot::create("../escape", &source_rootfs, &snapshot_base),
            Err(BoxletError::InvalidContainerId { .. })
        ));

        let snap = WorkspaceSnapshot::create("snap-1", &source_rootfs, &snapshot_base)?;
        assert!(matches!(
            WorkspaceSnapshot::create("snap-1", &source_rootfs, &snapshot_base),
            Err(BoxletError::ContainerAlreadyExists { .. })
        ));

        let branches_base = tmp.path().join("branches");
        let _b1 = snap.branch("branch-1", &branches_base)?;
        assert!(matches!(
            snap.branch("branch-1", &branches_base),
            Err(BoxletError::ContainerAlreadyExists { .. })
        ));

        Ok(())
    }

    #[test]
    fn nested_destinations_are_rejected_and_nested_pivot_dir_is_preserved() -> Result<()> {
        let tmp = make_tempdir()?;
        let source_rootfs = tmp.path().join("rootfs");
        write_file(&source_rootfs.join("app/main.rs"), b"fn main() {}")?;
        write_file(
            &source_rootfs.join("nested/.boxlet_old_root/keep.txt"),
            b"keep",
        )?;

        // Destination inside source_rootfs must be rejected before creating directories
        let nested_snap_base = source_rootfs.join("snapshots");
        assert!(WorkspaceSnapshot::create("nested-1", &source_rootfs, &nested_snap_base).is_err());
        assert!(!nested_snap_base.exists());

        let snapshot_base = tmp.path().join("snapshots");
        let snap = WorkspaceSnapshot::create("snap-ok", &source_rootfs, &snapshot_base)?;
        assert!(snap
            .manifest
            .entries
            .contains_key(Path::new("nested/.boxlet_old_root/keep.txt")));

        // Branch destination inside snapshot_dir must also be rejected
        let nested_branch_dest = snap.snapshot_dir.join("branches");
        assert!(snap.branch("branch-nested", &nested_branch_dest).is_err());
        assert!(!nested_branch_dest.exists());

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn same_length_symlink_retarget_and_readonly_dir_copy_work() -> Result<()> {
        let tmp = make_tempdir()?;
        let source_rootfs = tmp.path().join("rootfs");
        let snapshot_base = tmp.path().join("snapshots");
        let branches_base = tmp.path().join("branches");

        write_file(&source_rootfs.join("ro_dir/file.txt"), b"readonly child")?;
        let ro_dir = source_rootfs.join("ro_dir");
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).map_err(|source| {
            BoxletError::StateStore {
                path: ro_dir.clone(),
                source,
            }
        })?;
        create_symlink(Path::new("target-a"), &source_rootfs.join("current_link"))?;

        let snap = WorkspaceSnapshot::create("snap-sym", &source_rootfs, &snapshot_base)?;
        let branch = snap.branch("branch-sym", &branches_base)?;

        // Replace symlink with a same-length target ("target-a" -> "target-b")
        let branch_link = branch.join("current_link");
        fs::remove_file(&branch_link).map_err(|source| BoxletError::StateStore {
            path: branch_link.clone(),
            source,
        })?;
        create_symlink(Path::new("target-b"), &branch_link)?;

        let diff = snap.manifest.diff(&TreeManifest::capture(&branch)?);
        assert_eq!(diff.modified, vec![PathBuf::from("current_link")]);

        // Restore write permissions on temp dirs before TempDir drop cleanup
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).map_err(|source| {
            BoxletError::StateStore {
                path: ro_dir,
                source,
            }
        })?;
        fs::set_permissions(
            snap.snapshot_dir.join("ro_dir"),
            fs::Permissions::from_mode(0o755),
        )
        .map_err(|source| BoxletError::StateStore {
            path: snap.snapshot_dir.join("ro_dir"),
            source,
        })?;
        fs::set_permissions(branch.join("ro_dir"), fs::Permissions::from_mode(0o755)).map_err(
            |source| BoxletError::StateStore {
                path: branch.join("ro_dir"),
                source,
            },
        )?;

        Ok(())
    }

    #[test]
    fn promote_branch_applies_winning_branch_changes_and_restore_rolls_back_cleanly() -> Result<()>
    {
        let tmp = make_tempdir()?;
        let source_rootfs = tmp.path().join("source-rootfs");
        let snapshot_base = tmp.path().join("snapshots");
        let branches_base = tmp.path().join("branches");

        // Populate initial workspace state
        write_file(
            &source_rootfs.join("Cargo.toml"),
            b"[package]\nname = \"demo\"\n",
        )?;
        write_file(
            &source_rootfs.join("src/lib.rs"),
            b"pub fn answer() -> u32 { 0 }\n",
        )?;
        write_file(&source_rootfs.join("src/legacy.rs"), b"// remove me\n")?;
        write_file(&source_rootfs.join("README.md"), b"# Demo\n")?;

        let snapshot = WorkspaceSnapshot::create("checkpoint-1", &source_rootfs, &snapshot_base)?;
        let loaded = WorkspaceSnapshot::load("checkpoint-1", &snapshot.snapshot_dir)?;
        assert_eq!(loaded.manifest, snapshot.manifest);

        let branch_fail = snapshot.branch("branch-fail", &branches_base)?;
        let branch_win = snapshot.branch("branch-win", &branches_base)?;

        // Mutate branch-fail: breaks code and adds garbage artifacts
        write_file(
            &branch_fail.join("src/lib.rs"),
            b"pub fn answer() -> u32 { panic!(\"broken\") }\n",
        )?;
        write_file(&branch_fail.join("tmp/crash.log"), b"segfault\n")?;
        fs::remove_file(branch_fail.join("README.md")).map_err(|source| {
            BoxletError::StateStore {
                path: branch_fail.join("README.md"),
                source,
            }
        })?;

        // Mutate branch-win: fixes implementation, adds unit test, removes legacy file
        write_file(
            &branch_win.join("src/lib.rs"),
            b"pub fn answer() -> u32 { 42 }\n",
        )?;
        write_file(
            &branch_win.join("tests/answer_test.rs"),
            b"#[test] fn it_works() { assert_eq!(42, 42); }\n",
        )?;
        fs::remove_file(branch_win.join("src/legacy.rs")).map_err(|source| {
            BoxletError::StateStore {
                path: branch_win.join("src/legacy.rs"),
                source,
            }
        })?;

        // Promote winning branch onto source_rootfs
        let promoted_diff = snapshot.promote_branch(&branch_win, &source_rootfs)?;
        assert_eq!(
            promoted_diff.added,
            vec![
                PathBuf::from("tests"),
                PathBuf::from("tests/answer_test.rs")
            ]
        );
        assert_eq!(promoted_diff.modified, vec![PathBuf::from("src/lib.rs")]);
        assert_eq!(promoted_diff.deleted, vec![PathBuf::from("src/legacy.rs")]);

        // Verify source_rootfs now matches branch-win identically
        let promoted_manifest = TreeManifest::capture(&source_rootfs)?;
        let win_manifest = TreeManifest::capture(&branch_win)?;
        assert_eq!(promoted_manifest, win_manifest);
        assert!(!source_rootfs.join("src/legacy.rs").exists());
        assert!(source_rootfs.join("tests/answer_test.rs").exists());

        // Roll source_rootfs back to the original checkpoint via snapshot.restore
        let rollback_diff = snapshot.restore(&source_rootfs)?;
        assert_eq!(rollback_diff.added, vec![PathBuf::from("src/legacy.rs")]);
        assert_eq!(rollback_diff.modified, vec![PathBuf::from("src/lib.rs")]);
        assert_eq!(
            rollback_diff.deleted,
            vec![
                PathBuf::from("tests"),
                PathBuf::from("tests/answer_test.rs")
            ]
        );

        let restored_manifest = TreeManifest::capture(&source_rootfs)?;
        assert_eq!(restored_manifest, snapshot.manifest);
        assert!(snapshot.manifest.diff(&restored_manifest).is_empty());

        // Also verify restore_from_dir after directly dirtying source_rootfs
        write_file(&source_rootfs.join("untracked/new.txt"), b"dirty")?;
        let dir_restore_diff =
            WorkspaceSnapshot::restore_from_dir(&snapshot.snapshot_dir, &source_rootfs)?;
        assert_eq!(
            dir_restore_diff.deleted,
            vec![
                PathBuf::from("untracked"),
                PathBuf::from("untracked/new.txt")
            ]
        );
        assert_eq!(TreeManifest::capture(&source_rootfs)?, snapshot.manifest);

        Ok(())
    }

    fn make_snapshot_dir(base: &Path, id: &str, payload: &[u8]) -> Result<()> {
        let dir = base.join(id);
        fs::create_dir_all(&dir).map_err(|source| BoxletError::StateStore {
            path: dir.clone(),
            source,
        })?;
        write_file(&dir.join("payload.bin"), payload)?;
        Ok(())
    }

    #[test]
    fn gc_max_count_removes_oldest_first() -> Result<()> {
        let tmp = make_tempdir()?;
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).map_err(|source| BoxletError::StateStore {
            path: base.clone(),
            source,
        })?;
        make_snapshot_dir(&base, "snap-a", b"aaa")?;
        make_snapshot_dir(&base, "snap-b", b"bbb")?;
        make_snapshot_dir(&base, "snap-c", b"ccc")?;
        // Creation order gives ascending mtimes: a oldest, c newest.

        let report = gc_snapshots(
            &base,
            &GcOptions {
                max_count: Some(1),
                ..GcOptions::default()
            },
        )?;
        assert_eq!(report.scanned, 3);
        assert_eq!(
            report.removed,
            vec!["snap-a".to_string(), "snap-b".to_string()]
        );
        assert!(!base.join("snap-a").exists());
        assert!(!base.join("snap-b").exists());
        assert!(base.join("snap-c").exists());
        Ok(())
    }

    #[test]
    fn gc_keep_and_dry_run() -> Result<()> {
        let tmp = make_tempdir()?;
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).map_err(|source| BoxletError::StateStore {
            path: base.clone(),
            source,
        })?;
        make_snapshot_dir(&base, "snap-a", b"aaa")?;
        make_snapshot_dir(&base, "snap-b", b"bbb")?;

        let report = gc_snapshots(
            &base,
            &GcOptions {
                max_count: Some(0),
                keep: vec!["snap-a".to_string()],
                dry_run: true,
                ..GcOptions::default()
            },
        )?;
        assert!(report.dry_run);
        assert_eq!(report.removed, vec!["snap-b".to_string()]);
        // dry_run: nothing deleted
        assert!(base.join("snap-b").exists());

        let report = gc_snapshots(
            &base,
            &GcOptions {
                max_count: Some(0),
                keep: vec!["snap-a".to_string()],
                ..GcOptions::default()
            },
        )?;
        assert!(!report.dry_run);
        assert!(!base.join("snap-b").exists());
        assert!(base.join("snap-a").exists());
        Ok(())
    }

    #[test]
    fn gc_max_bytes_and_missing_dir() -> Result<()> {
        let tmp = make_tempdir()?;
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).map_err(|source| BoxletError::StateStore {
            path: base.clone(),
            source,
        })?;
        make_snapshot_dir(&base, "big", &[0u8; 4096])?;
        make_snapshot_dir(&base, "small", b"x")?;
        // big was created first → oldest → collected before small.

        let report = gc_snapshots(
            &base,
            &GcOptions {
                max_bytes: Some(100),
                ..GcOptions::default()
            },
        )?;
        // big (4096B) removed first; small still exceeds? small=1B < 100, so only big removed.
        assert_eq!(report.removed, vec!["big".to_string()]);
        assert!(report.freed_bytes >= 4096);
        assert!(!base.join("big").exists());
        assert!(base.join("small").exists());

        assert!(gc_snapshots(&tmp.path().join("nonexistent"), &GcOptions::default()).is_err());
        Ok(())
    }

    #[test]
    fn snapshot_log_lists_newest_first_with_diffs() -> Result<()> {
        let tmp = make_tempdir()?;
        let base = tmp.path().join("snapshots");
        fs::create_dir_all(&base).map_err(|source| BoxletError::StateStore {
            path: base.clone(),
            source,
        })?;
        make_snapshot_dir(&base, "snap-a", b"alpha")?;
        make_snapshot_dir(&base, "snap-b", b"beta")?;
        // Non-directory entries are ignored.
        fs::write(base.join("not-a-snapshot"), b"x").map_err(|source| BoxletError::StateStore {
            path: base.clone(),
            source,
        })?;

        let report = snapshot_log(&base)?;
        assert_eq!(report.snapshots.len(), 2);
        // Newest-first: snap-b precedes snap-a (mtime tie → id order, reversed).
        assert_eq!(report.snapshots[0].id, "snap-b");
        assert_eq!(report.snapshots[1].id, "snap-a");
        // The oldest snapshot has no predecessor diff.
        assert!(report.snapshots[1].diff_from_previous.is_none());
        // snap-b diffs against snap-a: payload.bin modified.
        let diff = report.snapshots[0]
            .diff_from_previous
            .as_ref()
            .expect("snap-b should diff against snap-a");
        assert_eq!(diff.modified, vec![PathBuf::from("payload.bin")]);
        assert!(report.errors.is_empty());

        assert!(snapshot_log(&tmp.path().join("missing")).is_err());
        Ok(())
    }
}
