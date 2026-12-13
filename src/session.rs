//! `boxlet session` — minimal agent-session primitive (V11-M3).
//!
//! A [`AgentSession`] is a named, resumable run-chain: an ordered list of
//! [`SessionStep`]s, each recording how the step's workspace was checkpointed
//! and which [`ResumeClass`] a future resume would use.
//!
//! Resume classes are honest about what state survives:
//!
//! - [`ResumeClass::VmStateRestore`] — a Firecracker VM snapshot restores
//!   live process state (requires the microVM backend + compatible host).
//! - [`ResumeClass::FsSnapshotRestart`] — a filesystem snapshot restores the
//!   workspace; the process restarts from its recorded command (namespace
//!   backend best-effort; process memory is lost).
//! - [`ResumeClass::FreshStart`] — no checkpoint exists; resume re-runs the
//!   step's command against the current workspace.
//!
//! The record never claims a stronger resume class than the checkpoint
//! actually provides.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{BoxletError, Result};
use crate::receipt::unix_ms_now;
use crate::snapshot::FsDiff;

/// Schema tag for session documents.
pub const SESSION_SCHEMA: &str = "boxlet-session/v1";

/// How a session step's state can be resumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResumeClass {
    /// Live VM state restore (Firecracker snapshot; process memory survives).
    VmStateRestore,
    /// Filesystem snapshot restore + command restart (workspace survives,
    /// process state does not).
    FsSnapshotRestart,
    /// No checkpoint; resume is a fresh run of the recorded command.
    FreshStart,
}

impl ResumeClass {
    /// Stable string form for reports and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VmStateRestore => "vm_state_restore",
            Self::FsSnapshotRestart => "fs_snapshot_restart",
            Self::FreshStart => "fresh_start",
        }
    }
}

/// Lifecycle status of a session step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Step recorded; execution outcome pending or not tracked.
    Recorded,
    /// Step executed successfully.
    Succeeded,
    /// Step execution failed.
    Failed,
}

impl StepStatus {
    /// Stable string form for reports and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
}

/// One step in an agent-session run-chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStep {
    /// Zero-based ordinal within the session.
    pub seq: u64,
    /// Step label (free-form; defaults to `step-<seq>`).
    pub label: String,
    /// Command argv recorded for restart-style resume (`None` when the step
    /// was checkpoint-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Receipt id emitted by the run, when receipts were enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    /// Filesystem snapshot id checkpointing this step's workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_snapshot_id: Option<String>,
    /// Firecracker VM snapshot id checkpointing this step's VM state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_snapshot_id: Option<String>,
    /// The resume class this step's checkpoint supports.
    pub resume_class: ResumeClass,
    /// Step status.
    pub status: StepStatus,
    /// Unix-ms timestamp of the step record.
    pub recorded_at_unix_ms: u64,
}

/// A `boxlet-session/v1` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSession {
    /// Always [`SESSION_SCHEMA`].
    pub schema: String,
    /// Session identifier (validated container-id-safe name).
    pub session_id: String,
    /// Human-facing session name.
    pub name: String,
    /// Backend the session was created against (`linux-cgroup-v2`,
    /// `firecracker-vm`, ...).
    pub backend: String,
    /// OCI bundle directory the run-chain executes against.
    pub bundle: PathBuf,
    /// Ordered run-chain steps.
    pub steps: Vec<SessionStep>,
    /// Creation timestamp (unix ms).
    pub created_at_unix_ms: u64,
    /// Last mutation timestamp (unix ms).
    pub updated_at_unix_ms: u64,
}

/// Filesystem-backed store for [`AgentSession`] documents.
///
/// Layout: `<dir>/<session_id>.json` (pretty JSON). `dir` is created on
/// first write.
#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
}

impl SessionStore {
    /// Creates a store rooted at `dir` (not created until first write).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Default store location: `$BOXLET_HOME/sessions` (or `~/.boxlet/sessions`).
    pub fn default_dir() -> PathBuf {
        crate::receipt::boxlet_home().join("sessions")
    }

    /// Path of the document for `session_id`.
    pub fn path_for(&self, session_id: &str) -> PathBuf {
        self.dir.join(format!("{session_id}.json"))
    }

    /// Creates a new session, failing when the id already exists.
    pub fn create(
        &self,
        session_id: &str,
        name: &str,
        backend: &str,
        bundle: &Path,
    ) -> Result<AgentSession> {
        crate::oci::validate_container_id(session_id)?;
        let path = self.path_for(session_id);
        if path.exists() {
            return Err(BoxletError::ContainerAlreadyExists {
                id: session_id.to_string(),
            });
        }
        let now = unix_ms_now();
        let session = AgentSession {
            schema: SESSION_SCHEMA.to_string(),
            session_id: session_id.to_string(),
            name: name.to_string(),
            backend: backend.to_string(),
            bundle: bundle.to_path_buf(),
            steps: Vec::new(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        self.save(&session)?;
        Ok(session)
    }

    /// Loads a session document.
    pub fn load(&self, session_id: &str) -> Result<AgentSession> {
        let path = self.path_for(session_id);
        let text = fs::read_to_string(&path).map_err(|source| BoxletError::StateStore {
            path: path.clone(),
            source,
        })?;
        let session: AgentSession = serde_json::from_str(&text)?;
        if session.schema != SESSION_SCHEMA {
            return Err(BoxletError::Receipt {
                reason: format!(
                    "expected session schema '{SESSION_SCHEMA}', got '{}'",
                    session.schema
                ),
            });
        }
        Ok(session)
    }

    /// Persists a session document (creates `dir` when needed).
    pub fn save(&self, session: &AgentSession) -> Result<()> {
        fs::create_dir_all(&self.dir).map_err(|source| BoxletError::StateStore {
            path: self.dir.clone(),
            source,
        })?;
        let path = self.path_for(&session.session_id);
        let text = serde_json::to_string_pretty(session)?;
        fs::write(&path, text).map_err(|source| BoxletError::StateStore {
            path: path.clone(),
            source,
        })
    }

    /// Lists all stored sessions, sorted by session id.
    pub fn list(&self) -> Result<Vec<AgentSession>> {
        let mut out = Vec::new();
        if !self.dir.is_dir() {
            return Ok(out);
        }
        for entry in fs::read_dir(&self.dir).map_err(|source| BoxletError::StateStore {
            path: self.dir.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| BoxletError::StateStore {
                path: self.dir.clone(),
                source,
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.ends_with(".json") {
                continue;
            }
            let id = name.trim_end_matches(".json").to_string();
            match self.load(&id) {
                Ok(session) => out.push(session),
                Err(e) => {
                    eprintln!("boxlet: skipping unreadable session '{id}': {e}");
                }
            }
        }
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        Ok(out)
    }

    /// Appends a step to `session_id`, assigning the next sequence number and
    /// persisting the document.
    #[allow(clippy::too_many_arguments)]
    pub fn append_step(
        &self,
        session_id: &str,
        label: Option<&str>,
        command: Option<Vec<String>>,
        receipt_id: Option<String>,
        fs_snapshot_id: Option<String>,
        vm_snapshot_id: Option<String>,
        resume_class: ResumeClass,
        status: StepStatus,
    ) -> Result<SessionStep> {
        let mut session = self.load(session_id)?;
        let seq = session.steps.len() as u64;
        let step = SessionStep {
            seq,
            label: label
                .map(str::to_string)
                .unwrap_or_else(|| format!("step-{seq}")),
            command,
            receipt_id,
            fs_snapshot_id,
            vm_snapshot_id,
            resume_class,
            status,
            recorded_at_unix_ms: unix_ms_now(),
        };
        session.steps.push(step.clone());
        session.updated_at_unix_ms = unix_ms_now();
        self.save(&session)?;
        Ok(step)
    }

    /// Returns the most recent step, when any exist.
    pub fn latest_step(&self, session_id: &str) -> Result<Option<SessionStep>> {
        Ok(self.load(session_id)?.steps.last().cloned())
    }
}

/// Summary of a filesystem restore applied while resuming a session.
#[derive(Debug, Clone, Serialize)]
pub struct ResumeReport {
    /// Session that was resumed.
    pub session_id: String,
    /// Step ordinal that anchored the resume.
    pub step_seq: u64,
    /// The resume class recorded on that step.
    pub resume_class: ResumeClass,
    /// Filesystem diff applied to the target rootfs (`None` when the step
    /// had no fs snapshot or resume was a fresh start).
    pub applied_diff: Option<FsDiff>,
    /// Command that should be re-executed for restart-style resume.
    pub restart_command: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, SessionStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions"));
        (dir, store)
    }

    #[test]
    fn create_load_list_roundtrip() {
        let (_tmp, store) = store();
        let session = store
            .create(
                "agent-01",
                "builder",
                "test-backend",
                Path::new("/bundles/app"),
            )
            .unwrap();
        assert_eq!(session.schema, SESSION_SCHEMA);
        assert_eq!(session.steps.len(), 0);

        let loaded = store.load("agent-01").unwrap();
        assert_eq!(loaded.name, "builder");
        assert_eq!(loaded.bundle, PathBuf::from("/bundles/app"));

        let list = store.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].session_id, "agent-01");
    }

    #[test]
    fn create_rejects_duplicate_and_bad_ids() {
        let (_tmp, store) = store();
        store.create("agent-01", "a", "b", Path::new(".")).unwrap();
        assert!(store.create("agent-01", "a", "b", Path::new(".")).is_err());
        assert!(store.create("../escape", "a", "b", Path::new(".")).is_err());
    }

    #[test]
    fn append_step_assigns_seq_and_persists() {
        let (_tmp, store) = store();
        store.create("s1", "s", "b", Path::new(".")).unwrap();
        let step = store
            .append_step(
                "s1",
                Some("compile"),
                Some(vec!["/bin/sh".into(), "-c".into(), "make".into()]),
                Some("rcpt_1".into()),
                Some("snap-1".into()),
                None,
                ResumeClass::FsSnapshotRestart,
                StepStatus::Succeeded,
            )
            .unwrap();
        assert_eq!(step.seq, 0);
        assert_eq!(step.resume_class, ResumeClass::FsSnapshotRestart);

        let step2 = store
            .append_step(
                "s1",
                None,
                None,
                None,
                None,
                None,
                ResumeClass::FreshStart,
                StepStatus::Recorded,
            )
            .unwrap();
        assert_eq!(step2.seq, 1);
        assert_eq!(step2.label, "step-1");

        let session = store.load("s1").unwrap();
        assert_eq!(session.steps.len(), 2);
        let latest = store.latest_step("s1").unwrap().unwrap();
        assert_eq!(latest.seq, 1);
    }

    #[test]
    fn resume_class_strings_are_stable() {
        assert_eq!(ResumeClass::VmStateRestore.as_str(), "vm_state_restore");
        assert_eq!(
            ResumeClass::FsSnapshotRestart.as_str(),
            "fs_snapshot_restart"
        );
        assert_eq!(ResumeClass::FreshStart.as_str(), "fresh_start");
    }
}
