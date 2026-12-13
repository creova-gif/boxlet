//! Boxlet: Minimal Linux OCI-compatible container runtime and programmable execution core.

pub mod audit;
pub mod bench;
pub mod demo;
pub mod doctor;
pub mod engine;
pub mod error;
pub mod eval;
#[cfg(unix)]
pub mod fc;
pub mod guestproto;
pub mod image;
pub mod isolation;
#[cfg(target_os = "linux")]
pub(crate) mod linux;
pub mod microvm;
pub mod netproxy;
pub mod oci;
pub mod policy;
pub mod receipt;
#[cfg(feature = "pull")]
pub mod registry;
pub mod replay;
pub mod rootfsimg;
#[cfg(unix)]
pub mod serve;
pub mod session;
pub mod snapshot;
pub mod template;
pub mod traits;
pub mod vmsnap;
#[cfg(target_os = "linux")]
pub mod vsock;

pub use audit::{AuditEvent, AuditRecord, AuditSummary, JsonlAuditLogger};
pub use bench::{BenchmarkConfig, BenchmarkReport, LatencySummary};
pub use demo::{
    default_demo_candidates, run_demo, DemoCandidate, DemoCandidateSpec, DemoReport, DemoVerify,
    DEFAULT_MARKER, DEMO_SCHEMA,
};
pub use doctor::{run_doctor, DoctorCheck, DoctorReport, DoctorStatus};
pub use engine::{BranchBatchReport, BranchExecutionResult, BranchSpec, Engine, PruneReport};
pub use eval::{CandidateVerdict, EvalReport, EvalRubric, EvalSpec};
#[cfg(unix)]
pub use fc::{FirecrackerApiClient, FirecrackerProcess, SnapshotType};
pub use image::{
    export_rootfs_tar, import_rootfs_tar, pack_oci_image_layout, unpack_oci_image_layout,
    OciImageLayoutReport, OciLayerDescriptor, RootfsArchiveReport,
};
pub use isolation::{IsolationConfig, IsolationReport, ProbeResult, ProbeStatus, ReproResult};
#[cfg(target_os = "linux")]
pub use linux::overlay::{inspect_upper_diff, OverlayDirs, OverlayRootfsProvider};
#[cfg(target_os = "linux")]
pub use linux::tproxy::{proxy_main, ProxyArgs};
#[cfg(target_os = "linux")]
pub use linux::LinuxBackend;
pub use microvm::{FirecrackerVmSpec, LibkrunVmSpec, MicroVmBackend, MicroVmConfig, VmmDriver};
pub use netproxy::{
    credential_headers_for, decide_tcp, decide_udp, endpoint_matches, parse_http_host,
    parse_tls_sni, EgressDecision,
};
pub use oci::BundleBuilder;
pub use policy::{
    build_default_seccomp_profile, load_seccomp_profile, BindMountSpec, CredentialRule,
    EgressEndpoint, EgressPolicy, EgressProto, IngressRule, IoMaxRule, PsiMetrics, TmpfsMountSpec,
};
pub use receipt::{
    boxlet_home, build_checkpoint, build_receipt, checkpoint_mismatches, cost_events_from_records,
    cost_events_jsonl, explain_verify, keygen, keys_dir, load_key, load_key_from, read_receipt,
    receipt_canonical_bytes, sign_checkpoint_body, sign_receipt, summarize_ledger,
    verify_checkpoint, verify_receipt, write_receipt, BoxletKey, Checkpoint, CheckpointBody,
    CostEvent, Receipt, ReceiptAudit, ReceiptBindings, ReceiptResult, SignatureBlock, VerifyReport,
    CHECKPOINT_SCHEMA, COST_EVENT_SCHEMA, RECEIPT_SCHEMA,
};
#[cfg(feature = "pull")]
pub use registry::{parse_image_ref, pull_image, ImageRef, PullReport};
pub use replay::{
    build_report as build_replay_report, explain_report as explain_replay_report,
    image_digest as replay_image_digest, input_digest as replay_input_digest,
    normalize_stream as replay_normalize_stream, policy_digest as replay_policy_digest,
    spec_digest as replay_spec_digest, CheckStatus, ReplayCheck, ReplayInputs, ReplayReport,
    ReplayTolerance, ReplayVerdict, RerunSummary, REPLAY_SCHEMA,
};
pub use rootfsimg::{build_ext4_image, inject_guest_agent, prepare_guest_rootfs};
#[cfg(unix)]
pub use serve::{default_socket_path, run_serve, ServeConfig, ServeState};
pub use session::{
    AgentSession, ResumeClass, ResumeReport, SessionStep, SessionStore, StepStatus, SESSION_SCHEMA,
};
pub use template::{
    build_template_index, check_bundle_binding, compose_templates, pack_template, read_template,
    sign_template, sign_template_file, template_canonical_bytes, verify_template, write_template,
    ExecutionTemplate, TemplateBundleBinding, TemplateIndex, TemplateIndexEntry,
    TemplateVerifyReport,
};
pub use vmsnap::{
    VmGcOptions, VmGcReport, VmSnapshotEntry, VmSnapshotManifest, VmSnapshotStore, VmStoreStats,
    MEM_FILE_NAME, SNAP_FILE_NAME, VMSTATE_FILE_NAME, VM_SNAPSHOT_MANIFEST_FILE,
    VM_SNAPSHOT_MANIFEST_VERSION,
};
#[cfg(target_os = "linux")]
pub use vsock::VsockStream;

/// Executes the internal self-re-exec container init stage (`boxlet __init <config>`).
#[cfg(target_os = "linux")]
pub fn run_internal_init(config_path: &std::path::Path) -> error::Result<()> {
    linux::init::run_init_process(config_path)
}

/// Basic library readiness probe.
pub fn healthcheck() -> &'static str {
    "ok"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test() {
        assert_eq!(healthcheck(), "ok");
    }
}
