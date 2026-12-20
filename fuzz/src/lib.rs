//! Fuzz target bodies, one per untrusted-input entry point (#1611).
//!
//! Each body calls the parser or admission function production uses,
//! unchanged, and ignores its result: an error is the expected outcome for
//! malformed input. A panic, a hang, or an allocation past libFuzzer's RSS
//! limit is the failure.
//!
//! The cargo-fuzz binaries in `fuzz_targets/` call these on nightly. The
//! root crate's `tests/fuzz_corpus.rs` includes this file and replays every
//! file under `corpus/<target>/` and `regressions/<target>/` on stable.

use std::sync::OnceLock;

use tenkai::model_release_evidence::{
    ModelEvaluationEvidence, ModelReleaseIdentity, ModelRuntimeEvidence,
    admit_model_evaluation_evidence,
};
use tenkai::runner_ca::{RunnerCa, RunnerIdentity};

/// A target body: one input, any outcome but a panic.
pub type Target = fn(&[u8]);

/// Every target by its cargo-fuzz binary name.
pub const TARGETS: &[(&str, Target)] = &[
    ("evidence", evidence),
    ("manifest", manifest),
    ("runtime_frames", runtime_frames),
    ("csr", csr),
];

/// Fixed clock for admission: the inputs, not the wall clock, decide.
const NOW_MS: i64 = 1_790_000_000_000;

/// Pushed model evaluation and runtime evidence: parsed, then an evaluation
/// is admitted against a fixed release identity.
pub fn evidence(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = ModelRuntimeEvidence::parse_json(text);
    if let Ok(evaluation) = ModelEvaluationEvidence::parse_json(text) {
        let expected = ModelReleaseIdentity {
            provider: "tenkai".into(),
            model: "fuzz-model".into(),
            profile_version: "1.0.0".into(),
            artifact_digest: format!("sha256:{}", "0".repeat(64)),
            endpoint: "served://fuzz-model".into(),
        };
        let _ = admit_model_evaluation_evidence(Some(&evaluation), &expected, NOW_MS);
    }
}

/// A delivery manifest (`tenkai.toml`), as publish and admission read it.
pub fn manifest(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = tenkai::manifest::parse_raw(text);
    }
}

/// A runtime request body, decoded as every JSON frame the runtime routes
/// accept (axum's `Json` extractor decodes with `serde_json::from_slice`).
pub fn runtime_frames(data: &[u8]) {
    use tenkai::runtime_delivery as frames;
    let _ = serde_json::from_slice::<frames::RuntimeCompletion>(data);
    let _ = serde_json::from_slice::<frames::RuntimeHeartbeat>(data);
    let _ = serde_json::from_slice::<tenkai::runtime_progress::RuntimeProgressReport>(data);
    let _ = serde_json::from_slice::<frames::RuntimeSelfReleaseFile>(data);
    let _ = serde_json::from_slice::<frames::RuntimeReleaseRequest>(data);
    let _ = serde_json::from_slice::<frames::RuntimeCertificateRequest>(data);
    let _ = serde_json::from_slice::<frames::RuntimeInventoryReport>(data);
    let _ = serde_json::from_slice::<tenkai::identity_issuer::IssuerKey>(data);
    let _ = serde_json::from_slice::<frames::RuntimeHostRecordsReport>(data);
    let _ = serde_json::from_slice::<frames::RuntimeCertificatesReport>(data);
    let _ = serde_json::from_slice::<frames::RuntimeHealthReport>(data);
    let _ = serde_json::from_slice::<frames::RuntimeDebugSessionClose>(data);
    let _ = serde_json::from_slice::<frames::RuntimeDebugStreamError>(data);
    let _ = serde_json::from_slice::<frames::RuntimeDebugCommand>(data);
    let _ = serde_json::from_slice::<frames::RuntimeEnrollRequest>(data);
}

/// A runtime's certificate request: a bare PEM CSR, or the JSON body of a
/// certificate or enrollment request with its host attestation. Runs the
/// checks the server runs on it: attestation verification under a required
/// policy, the CSR key fingerprint, and issuance by a runner CA.
pub fn csr(data: &[u8]) {
    use tenkai::runner_attestation::{self, RunnerAttestationPolicy};

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (csr, attestation) =
        match serde_json::from_str::<tenkai::runtime_delivery::RuntimeCertificateRequest>(text) {
            Ok(request) => (request.csr, request.attestation),
            Err(_) => (text.to_string(), None),
        };
    if attestation.is_some() {
        let policy = RunnerAttestationPolicy {
            require_runner_attestation: true,
            require_hardware_backed_key: false,
            max_age_ms: 10 * 60 * 1000,
        };
        let declared = std::collections::BTreeMap::from([("os".to_string(), "linux".to_string())]);
        let _ = runner_attestation::verify(
            attestation.as_ref(),
            &csr,
            "fuzz",
            &declared,
            &policy,
            NOW_MS,
        );
    }
    let _ = runner_attestation::csr_fingerprint(&csr);
    let identity = RunnerIdentity {
        environment: "fuzz".into(),
        runner_id: format!("sha256:{}", "1".repeat(64)),
    };
    let _ = runner_ca().issue(&csr, &identity, NOW_MS / 1000);
}

/// One CA per process: generating a key per input would dominate the run.
fn runner_ca() -> &'static RunnerCa {
    static CA: OnceLock<RunnerCa> = OnceLock::new();
    CA.get_or_init(|| {
        let (cert, key) = RunnerCa::generate("tenkai fuzz runner CA")
            .unwrap_or_else(|error| panic!("generating the fuzz runner CA: {error}"));
        RunnerCa::from_pem(&cert, &key)
            .unwrap_or_else(|error| panic!("loading the fuzz runner CA: {error}"))
    })
}
