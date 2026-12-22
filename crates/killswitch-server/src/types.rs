//! # Request and Response Data Transfer Objects
//!
//! Serialization and deserialization models for all 15 Axum HTTP API endpoints.

use killswitch_types::status::{KillChainHealthProbeReport, KillChainStatus};
use serde::{Deserialize, Serialize};

// =============================================================================
// Containment & Status DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    pub isolated: bool,
    pub containment_level: String,
    pub isolated_at: Option<String>,
    pub isolated_by: Option<String>,
    pub reason: Option<String>,
    pub network_isolated: bool,
    pub processes_frozen_count: usize,
    pub processes_tarpitted_count: usize,
    pub kernel_lockdown_active: bool,
    pub allowlisted_ports: Vec<u16>,
    pub frozen_pids: Vec<u32>,
    pub state_hash_blake3: String,
    pub active_mode: String,
    pub uptime_secs: u64,
    pub version: String,
    #[serde(default)]
    pub trigger_cause: String,
    #[serde(default)]
    pub trigger_source: String,
    #[serde(default)]
    pub trigger_details: String,
    #[serde(default)]
    pub platform_os: String,
    #[serde(default)]
    pub isolation_engine: String,
    #[serde(default = "default_peers_enabled")]
    pub peers_enabled: bool,
    #[serde(default)]
    pub connected_peers_count: usize,
    #[serde(default)]
    pub connected_peer_endpoints: Vec<String>,
    #[serde(default)]
    pub tpm_present: bool,
    #[serde(default)]
    pub tpm_version: String,
    #[serde(default)]
    pub tpm_provider: String,
    #[serde(default)]
    pub tpm_interface_type: String,
    #[serde(default)]
    pub tpm_sealed: bool,
    #[serde(default)]
    pub tpm_integrity_verified: bool,
    #[serde(default)]
    pub tpm_pcr_0_7_sha256: String,
    #[serde(default)]
    pub tpm_anchored_ledger_hash: String,
    #[serde(default)]
    pub tpm_status_detail: String,
}

fn default_peers_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntryDto {
    pub index: usize,
    pub timestamp: String,
    pub action: String,
    pub operator: String,
    pub reason: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub containment_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryResponse {
    pub total_entries: usize,
    pub genesis_hash: String,
    pub latest_hash: String,
    pub chain_valid: bool,
    pub entries: Vec<HistoryEntryDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngageRequest {
    pub operator: String,
    pub reason: String,
    pub token: Option<String>,
    pub level: Option<String>,
    pub caller_pid: Option<u32>,
    /// Optional candidate YARA / detection rule that MUST pass SWE-bench `FAIL_TO_PASS` and
    /// `PASS_TO_PASS` (0 false positives on benign baseline) before engaging the KillSwitch.
    #[serde(default)]
    pub candidate_rule: Option<String>,
    #[serde(default)]
    pub task_instance_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngageResponse {
    pub success: bool,
    pub message: String,
    pub status: KillChainStatus,
    #[serde(default)]
    pub blind_killswitch_prevented: bool,
    #[serde(default)]
    pub swe_bench_report: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisarmRequest {
    pub operator: Option<String>,
    pub reason: Option<String>,
    pub token: Option<String>,
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisarmResponse {
    pub success: bool,
    pub message: String,
    pub status: KillChainStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthProbeRequest {
    pub operator: Option<String>,
    pub force_rollback: Option<bool>,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthProbeResponse {
    pub probe_report: KillChainHealthProbeReport,
    pub early_rollback_executed: bool,
    pub containment_status: KillChainStatus,
}

// =============================================================================
// Orchestrator & Mode DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphStepRequest {
    pub step_input: Option<serde_json::Value>,
    pub force_node: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphStepResponse {
    pub executed_node: String,
    pub next_node: String,
    pub threat_score: f32,
    pub is_isolated: bool,
    pub is_paused: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphStateResponse {
    pub incident_id: String,
    pub current_node: String,
    pub mode: String,
    pub created_at: String,
    pub updated_at: String,
    pub aggregate_threat_score: f32,
    pub active_threats_count: usize,
    pub execution_trace_len: usize,
    pub trace_chain_valid: bool,
    pub vetoed_fraud_proofs_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeRequest {
    pub mode: String,
    pub operator: Option<String>,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeResponse {
    pub success: bool,
    pub previous_mode: String,
    pub current_mode: String,
    pub updated_at: String,
}

// =============================================================================
// Telemetry & Octopus DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OctopusArmsResponse {
    pub total_arms: usize,
    pub master_seed_fingerprint: String,
    pub arms: Vec<serde_json::Value>,
    pub quarantined_arms: serde_json::Value,
}

fn default_event_id() -> String {
    format!("evt-{}", uuid::Uuid::new_v4())
}

fn default_event_kind() -> String {
    "ProcessCreate".to_string()
}

fn default_edr_pid() -> u32 {
    std::process::id()
}

fn default_process_name() -> String {
    "standalone_host_sensor".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrIngestRequest {
    #[serde(default = "default_event_id")]
    pub event_id: String,
    pub timestamp: Option<String>,
    #[serde(default = "default_event_kind")]
    pub event_kind: String,
    #[serde(default = "default_edr_pid")]
    pub pid: u32,
    #[serde(default = "default_process_name")]
    pub process_name: String,
    #[serde(default)]
    pub image_path: String,
    #[serde(default)]
    pub command_line: String,
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub scan_live_host: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrIngestResponse {
    pub ingested: bool,
    pub event_id: String,
    pub correlator_score: f32,
    pub threat_signal_emitted: bool,
    #[serde(default)]
    pub live_processes_scanned: usize,
    #[serde(default)]
    pub critical_anchors_verified: usize,
    #[serde(default)]
    pub standalone_mode: bool,
    #[serde(default)]
    pub summary: String,
}

// =============================================================================
// Native OS Service Lifecycle DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusResponse {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub pid: Option<u32>,
    pub binary_path: String,
    pub is_installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceControlRequest {
    pub action: String,
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceControlResponse {
    pub success: bool,
    pub action: String,
    pub service_name: String,
    pub resulting_status: ServiceStatusResponse,
}

// =============================================================================
// DLP Data Lineage DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageStatusResponse {
    pub total_processes_tracked: usize,
    pub tainted_processes_count: usize,
    pub total_files_tracked: usize,
    pub tainted_files_count: usize,
    pub tainted_processes: Vec<serde_json::Value>,
    pub tainted_files: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageSeedRequest {
    pub path: String,
    pub sha256: String,
    pub classification: String,
    pub policy: String,
    pub inode_or_id: Option<u64>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageSeedResponse {
    pub success: bool,
    pub path: String,
    pub sha256: String,
    pub classification: String,
    pub policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageEvaluateRequest {
    pub pid: u32,
    pub destination_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageEvaluateResponse {
    pub verdict: String,
    pub is_block: bool,
    pub reason: Option<String>,
    pub trace_id: Option<String>,
    pub classification: Option<String>,
    pub policy: Option<String>,
    pub source_hashes: Vec<String>,
    #[serde(default)]
    pub autonomous_killswitch_triggered: bool,
    #[serde(default)]
    pub trigger_cause: Option<String>,
}

// =============================================================================
// SWE-Bench Two-Gate (`FAIL_TO_PASS` + `PASS_TO_PASS`) EDR-Bench DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrBenchEvaluateRequest {
    #[serde(default)]
    pub instance_id: Option<String>,
    /// Candidate YARA / containment rule or preset (`"overbroad_blind"`, `"surgical_verified"`).
    #[serde(default)]
    pub candidate_yara_rule: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    /// Whether to run the compiler-in-the-loop feedback loop to refine false-positive rules.
    #[serde(default)]
    pub auto_refine: Option<bool>,
    #[serde(default)]
    pub max_iterations: Option<usize>,
    /// If true and the rule passes BOTH `FAIL_TO_PASS` and `PASS_TO_PASS` (0 FPs), engage KillSwitch.
    #[serde(default)]
    pub engage_if_promoted: Option<bool>,
}

// =============================================================================
// Connected Peers Control DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeersControlRequest {
    /// Explicit boolean (`true` = enable peers, `false` = disable & disconnect peers)
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional action string (`"disable"`, `"enable"`, `"toggle"`, `"disconnect"`)
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeersStatusResponse {
    pub success: bool,
    pub peers_enabled: bool,
    pub connected_peers_count: usize,
    pub connected_peer_endpoints: Vec<String>,
    pub terminated_connections: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmStatusResponse {
    pub success: bool,
    pub tpm_present: bool,
    pub tpm_version: String,
    pub tpm_provider: String,
    pub tpm_interface_type: String,
    pub tpm_sealed: bool,
    pub tpm_integrity_verified: bool,
    pub pcr_0_7_sha256: String,
    pub pcr_update_counter: u32,
    pub anchored_ledger_hash: String,
    pub anchored_sequence_number: u64,
    pub last_sealed_at: Option<String>,
    pub status_detail: String,
}

// =============================================================================
// NASA JPL F' (F Prime) Flight-Software Command & Telemetry DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FPrimeCommandRequest {
    /// Optional numeric opcode (`0x0100`..`0x0105`).
    #[serde(default)]
    pub opcode: Option<u32>,
    /// Optional mnemonic (`"CMD_NO_OP"`, `"CMD_PING_ALL_COMPONENTS"`, `"CMD_VERIFY_SWEBENCH_GATES"`, `"CMD_ENGAGE_SAFE_MODE"`, `"CMD_EXIT_SAFE_MODE"`).
    #[serde(default)]
    pub mnemonic: Option<String>,
}

// =============================================================================
// Conformal Sequential Detection DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConformalEvaluateRequest {
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub feature_vector: Option<Vec<f64>>,
    #[serde(default)]
    pub is_base_injection: Option<bool>,
    #[serde(default)]
    pub reset_stream: Option<bool>,
}

// =============================================================================
// Research Breakout Ingest & Google LangExtract DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchBreakoutExtraction {
    pub arxiv_id: String,
    pub title: String,
    pub attack_vector: String,
    pub target_boundary: String,
    #[serde(default)]
    pub evasion_technique: Option<String>,
    #[serde(default)]
    pub mitigation: Option<String>,
    #[serde(default)]
    pub source_char_start: Option<usize>,
    #[serde(default)]
    pub source_char_end: Option<usize>,
    #[serde(default)]
    pub source_quote: Option<String>,
    #[serde(default)]
    pub extraction_class: Option<String>,
    #[serde(default)]
    pub target_crate_enhancement: Option<String>,
    #[serde(default)]
    pub novelty_delta_score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchIngestRequest {
    #[serde(default)]
    pub extractions: Vec<ResearchBreakoutExtraction>,
    #[serde(default)]
    pub auto_synthesize_rules: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchCoverageReport {
    pub attack_vector: String,
    pub target_boundary: String,
    pub covered_by_killswitch: bool,
    pub active_gate: String,
    pub details: String,
    #[serde(default)]
    pub live_probe_executed: bool,
    #[serde(default)]
    pub live_probe_blocked: bool,
    #[serde(default)]
    pub execution_latency_us: u64,
    #[serde(default)]
    pub is_novel_to_codebase: bool,
    #[serde(default)]
    pub target_crate_enhancement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchIngestResponse {
    pub success: bool,
    pub ingested_count: usize,
    pub evaluated_against_containment: bool,
    pub coverage_percentage: f64,
    pub containment_coverage: Vec<ResearchCoverageReport>,
    pub timestamp: String,
    #[serde(default)]
    pub all_live_probes_executed: bool,
    #[serde(default)]
    pub novel_enhancement_count: usize,
    #[serde(default)]
    pub calibrated_sources_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LangGraphSwarmRequest {
    #[serde(default)]
    pub arxiv_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub extractions: Vec<ResearchBreakoutExtraction>,
    #[serde(default)]
    pub max_recursion_limit: Option<usize>,
    #[serde(default)]
    pub auto_enroll_conformal_source: Option<bool>,
    #[serde(default)]
    pub only_novel_enhancements: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgenticToolInvocation {
    pub arm_id: usize,
    pub arm_name: String,
    pub tool_name: String,
    pub tool_input: serde_json::Value,
    pub tool_output: serde_json::Value,
    pub execution_latency_us: u64,
    pub containment_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LangGraphEdgeTransition {
    pub step: usize,
    pub from_node: String,
    pub to_node: String,
    pub condition_evaluated: String,
    pub hmac_signature_hex: String,
    pub generation_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LangGraphSwarmResponse {
    pub success: bool,
    pub run_id: String,
    pub stopping_reason: String,
    pub recursion_steps_used: usize,
    pub max_recursion_limit: usize,
    pub visited_nodes: Vec<String>,
    pub edge_transitions: Vec<LangGraphEdgeTransition>,
    pub tool_invocations: Vec<AgenticToolInvocation>,
    pub initial_conformal_sources_k: usize,
    pub final_conformal_sources_k: usize,
    pub enrolled_conformal_sources: Vec<String>,
    pub post_calibration_conformal_verified: bool,
    pub synthesized_cedar_rules: Vec<String>,
    pub ingest_report: ResearchIngestResponse,
    pub timestamp: String,
}

// =============================================================================
// Research Menu & Human-in-the-Loop (HITL) User Approval Gate DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchCandidateDto {
    pub candidate_id: String,
    pub arxiv_id: String,
    pub title: String,
    pub attack_vector: String,
    pub target_boundary: String,
    pub source_quote: String,
    pub source_char_start: usize,
    pub source_char_end: usize,
    pub target_crate_enhancement: String,
    pub rank_score: f64,
    /// "PendingApproval" | "Approved" | "Rejected"
    pub status: String,
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approved_at: Option<String>,
    #[serde(default)]
    pub approval_seal_blake3: Option<String>,
    #[serde(default)]
    pub relevance_score: f64,
    #[serde(default)]
    pub accuracy_score: f64,
    #[serde(default)]
    pub priority_score: f64,
    #[serde(default)]
    pub arxiv_url: String,
    #[serde(default)]
    pub has_code_repo: bool,
    #[serde(default)]
    pub code_repo_url: String,
    #[serde(default)]
    pub indicator_pattern: String,
    #[serde(default)]
    pub cedar_forbid_policy: String,
    #[serde(default)]
    pub generated_code_snippet: String,
    #[serde(default)]
    pub rejection_code: Option<String>,
    #[serde(default)]
    pub rejection_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchMenuResponse {
    pub candidates: Vec<ResearchCandidateDto>,
    pub pending_count: usize,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub active_research_vectors_count: usize,
    pub calibrated_sources_total: usize,
    pub user_approval_required: bool,
    pub timestamp: String,
    #[serde(default)]
    pub active_enforced_research_rules_count: usize,
    #[serde(default)]
    pub active_enforced_research_rules: Vec<killswitch_telemetry::IngestedResearchDefenseRule>,
    #[serde(default)]
    pub paper2agent_accuracy_pct: f64,
    #[serde(default)]
    pub llm_fusion_confidence_bp: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchDiscoverRequest {
    #[serde(default)]
    pub arxiv_id: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub attack_vector: Option<String>,
    #[serde(default)]
    pub target_boundary: Option<String>,
    #[serde(default)]
    pub source_quote: Option<String>,
    #[serde(default)]
    pub target_crate_enhancement: Option<String>,
    #[serde(default)]
    pub code_repo_url: Option<String>,
    #[serde(default)]
    pub indicator_pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchApproveRequest {
    pub candidate_id: String,
    /// "approve" | "reject"
    pub decision: String,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub arxiv_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub attack_vector: Option<String>,
    #[serde(default)]
    pub target_boundary: Option<String>,
    #[serde(default)]
    pub source_quote: Option<String>,
    #[serde(default)]
    pub target_crate_enhancement: Option<String>,
    #[serde(default)]
    pub code_repo_url: Option<String>,
    #[serde(default)]
    pub indicator_pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchApproveResponse {
    pub success: bool,
    pub candidate: ResearchCandidateDto,
    pub active_research_vectors_count: usize,
    pub calibrated_sources_total: usize,
    pub live_probe_verified: bool,
    pub message: String,
    pub timestamp: String,
    #[serde(default)]
    pub active_enforced_research_rules_count: usize,
    #[serde(default)]
    pub acceptance_verdict: Option<killswitch_telemetry::ResearchAcceptanceVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchValidateRequest {
    pub rule: killswitch_telemetry::IngestedResearchDefenseRule,
    #[serde(default)]
    pub novelty_delta_score: Option<f64>,
    #[serde(default)]
    pub allow_in_place_update: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchNoveltyCheckRequest {
    #[serde(default)]
    pub arxiv_ids: Vec<String>,
    #[serde(default)]
    pub extractions: Vec<ResearchBreakoutExtraction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoveltyEvaluationItem {
    pub arxiv_id: String,
    pub is_novel_to_codebase: bool,
    pub status: String,
    pub target_crate_enhancement: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchNoveltyCheckResponse {
    pub success: bool,
    pub evaluations: Vec<NoveltyEvaluationItem>,
    pub total_checked: usize,
    pub novel_count: usize,
    pub already_implemented_count: usize,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResearchClearRequest {
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub arxiv_id: Option<String>,
    #[serde(default)]
    pub clear_all: Option<bool>,
    #[serde(default)]
    pub restore_defaults: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchClearResponse {
    pub success: bool,
    pub message: String,
    pub active_rules_count: usize,
    pub pending_count: usize,
    pub conformal_sources_k: usize,
    pub active_enforced_research_rules: Vec<killswitch_telemetry::IngestedResearchDefenseRule>,
    pub timestamp: String,
}

// =============================================================================
// Continuous EDR Behavioral Anomaly, Process Lineage Tree & Baseline DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EdrBehavioralIngestRequest {
    #[serde(default)]
    pub scenario: Option<String>,
    #[serde(default)]
    pub events: Vec<killswitch_telemetry::EdrSensorTelemetryEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrBehavioralIngestResponse {
    pub success: bool,
    pub events_processed: usize,
    pub narratives_emitted: Vec<killswitch_telemetry::EdrThreatNarrative>,
    pub status: killswitch_telemetry::EdrBehavioralStatusReport,
    pub timestamp: String,
}

// =============================================================================
// 16. OshoosiClaw Migrated Modules: Oso/AWS R1-R5, APC, Tamper Guard & HITL
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OsoAwsWatchdogVerifyRequest {
    #[serde(default)]
    pub simulate_policy_swap: Option<bool>,
    #[serde(default)]
    pub snapshot: Option<killswitch_telemetry::ContainmentEnvironmentSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsoAwsIntersectionEvalRequest {
    pub user_id: String,
    pub tenant_id: String,
    pub user_permissions: Vec<String>,
    pub agent_id: String,
    pub agent_role: String,
    pub task_id: String,
    pub action: String,
    pub resource_id: String,
    pub resource_tenant_id: String,
    #[serde(default)]
    pub requested_rows: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApcEvaluateRequest {
    pub principal_id: String,
    pub actor_id: String,
    pub action: String,
    pub resource: String,
    pub data_classification: String,
    pub task_session_id: String,
    #[serde(default)]
    pub is_irreversible: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlApproveRequestDto {
    pub request_id: String,
    pub operator_id: String,
    pub selected_option_index: usize,
    pub challenge_nonce: String,
    #[serde(default)]
    pub confirmation_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlRejectRequestDto {
    pub request_id: String,
    pub operator_id: String,
    pub reason: String,
}

// =============================================================================
// 17. Google CAGE Governance PEP DTOs (Google CAGE, Tallam 2026 arXiv:2606.12320)
// =============================================================================

pub use killswitch_telemetry::{
    CageEvaluationRequest, CageEvaluationResponse, CageKernelStatusReport,
    CompiledSubstrateArtifact, GovernanceTraceEvent, TraceConformanceReport,
};

/// Flexible ingress payload accepting either a raw JSON array of trace events or `{ "trace": [...] }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CageVerifyTracePayload {
    Array(Vec<killswitch_telemetry::GovernanceTraceEvent>),
    Object {
        trace: Vec<killswitch_telemetry::GovernanceTraceEvent>,
        #[serde(default)]
        requires_warrant: Option<bool>,
    },
}

impl CageVerifyTracePayload {
    pub fn into_trace(self) -> Vec<killswitch_telemetry::GovernanceTraceEvent> {
        match self {
            Self::Array(t) => t,
            Self::Object { trace, .. } => trace,
        }
    }
}

// =============================================================================
// CAGE Substrate Wire DTOs (RFC 8037 JWKS, Quarantine Assertion/Receipt, Attestation)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkKeyDto {
    pub kty: String,   // "OKP"
    pub crv: String,   // "Ed25519"
    pub kid: String,   // 64-hex SHA-256 of public key
    pub x: String,     // base64url-encoded public key (32 bytes, unpadded)
    pub r#use: String, // "sig"
    pub alg: String,   // "EdDSA"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksResponse {
    pub keys: Vec<JwkKeyDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageQuarantineRequest {
    #[serde(alias = "agent_svid")]
    pub workload_id: String,
    #[serde(default)]
    pub target_pid: Option<u32>,
    #[serde(alias = "reason", alias = "trigger_reason")]
    pub trigger_reason: String,
    #[serde(alias = "source_rule_id", default)]
    pub rule_id: Option<String>,
    #[serde(default = "default_enforcement_plane")]
    pub enforcement_plane: String,
    #[serde(alias = "governance_decision_digest", default)]
    pub refusal_proof_hash: Option<String>,
    pub nonce: String,
    #[serde(alias = "issued_at", default)]
    pub timestamp_utc: Option<serde_json::Value>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_enforcement_plane() -> String {
    "HOST_OS_KERNEL".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageQuarantineReceiptResponse {
    pub status: String,            // "QUARANTINED"
    pub quarantined: bool,         // true
    pub enforcement_plane: String, // "HOST_OS_KERNEL"
    pub rule_id: String,
    pub quarantined_at: String, // ISO 8601 / RFC 3339
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_digest: Option<String>,
    pub kid: String,       // KillSwitch Ed25519 public key ID
    pub signature: String, // base64url Ed25519 signature over CAGE_QUARANTINE_RECEIPT_V1:<JCS>
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageQuarantineReleaseRequest {
    #[serde(alias = "agent_svid")]
    pub workload_id: String,
    pub quorum_approval_digest: String,
    pub quorum_count: u32,
    pub nonce: String,
    #[serde(default)]
    pub expected_min_epoch: Option<u64>,
    #[serde(default)]
    pub issued_at: Option<serde_json::Value>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageQuarantineReleaseReceiptResponse {
    pub released: bool,            // true
    pub enforcement_plane: String, // "HOST_OS_KERNEL"
    pub epoch_before: u64,
    pub epoch_after: u64,
    pub outcome: String, // "RELEASED"
    pub released_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_digest: Option<String>,
    pub kid: String,
    pub signature: String, // base64url Ed25519 signature over CAGE_QUARANTINE_RELEASE_RECEIPT_V1:<JCS>
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageAttestationResponse {
    pub attestation_type: String, // "HOST_TPM_PCR"
    pub ring0_posture: String,    // "ACTIVE_WFP_FILTERED" | "ACTIVE_RING0_ENFORCED"
    pub tpm_pcr_quote: String,    // 64-hex SHA-256 quote of PCRs 0..7
    pub pcr_values: std::collections::BTreeMap<String, String>,
    pub timestamp_utc: String, // ISO 8601 / RFC 3339
    pub kid: String,           // KillSwitch Ed25519 public key ID
    pub signature: String,     // base64url Ed25519 signature over CAGE_ATTESTATION_RECEIPT_V1:<JCS>
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageConformalBaselineResponse {
    pub region: String,
    pub alpha: f64,
    pub calibration_size: usize,
    pub nonconformity_threshold: f64,
    pub timestamp_utc: String,
    pub kid: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageConformalValidateRequest {
    pub scores: Vec<f64>,
    #[serde(default)]
    pub alpha: Option<f64>,
    #[serde(default)]
    pub action: Option<String>,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageConformalValidateResponse {
    pub admitted: bool,
    pub p_value: f64,
    pub alpha: f64,
    pub voter_consensus: String,
    pub timestamp_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_digest: Option<String>,
    pub kid: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlLearnRequest {
    pub destination_url: String,
    pub process_name: Option<String>,
    pub payload_taint_level: Option<f64>,
    pub ai_breakout_signal: Option<f64>,
    pub is_legitimate_transaction: bool,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitAllowlistRequest {
    pub destination_host: String,
    pub protocol: Option<String>,
    pub pid: Option<u32>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
    pub operator: Option<String>,
    pub reason: Option<String>,
    pub clear: Option<bool>,
    #[serde(default)]
    pub token: Option<String>,
}

// =============================================================================
// Dynamic AgentSonar SQLite WAL & Shadow-AI Triage DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentSonarEventsQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub min_score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSonarAgentMutationRequest {
    #[serde(default)]
    pub action: Option<String>,
    pub agent: String,
    #[serde(default)]
    pub proc_pattern: Option<String>,
    #[serde(default)]
    pub domain_pattern: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSonarIgnoreMutationRequest {
    #[serde(default)]
    pub action: Option<String>,
    pub domain: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSonarBrowserMutationRequest {
    #[serde(default)]
    pub action: Option<String>,
    pub proc_substring: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSonarHeuristicsUpdateRequest {
    #[serde(flatten)]
    pub patch: killswitch_telemetry::HeuristicWeightsPatch,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSonarTriageRequest {
    pub action: String,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub proc_pattern: Option<String>,
    #[serde(default)]
    pub domain_pattern: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSonarClassifyRequest {
    pub event_jsonl: String,
    #[serde(default)]
    pub external_cmd: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSonarImportRequest {
    #[serde(flatten)]
    pub ruleset: killswitch_telemetry::DynamicRuleSet,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

// =============================================================================
// Harness², Epistemic Accuracy Gate, Dream-RSI & RFC 6962 Merkle Audit DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessRunHttpRequest {
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub mode: Option<killswitch_types::harness::HarnessMode>,
    #[serde(default)]
    pub domain: Option<killswitch_types::harness::SecurityDomain>,
    #[serde(default)]
    pub k: Option<u32>,
    #[serde(default)]
    pub evidence_markdown: Option<String>,
    #[serde(default)]
    pub base_tree: Option<killswitch_types::harness::ArtifactTree>,
    #[serde(default)]
    pub ollama_endpoint: Option<String>,
    #[serde(default)]
    pub dry_run: Option<bool>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessRunHttpResponse {
    pub success: bool,
    pub dry_run: bool,
    pub summary: killswitch_types::harness::HarnessRunSummary,
    pub selection: killswitch_types::harness::BlindSelectionOutcome,
    pub budget: killswitch_telemetry::harness_budget::BudgetSnapshot,
    pub retrieved_experience_ids: Vec<String>,
    pub merkle_root_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessStatusResponse {
    pub total_runs: usize,
    pub recent_runs: Vec<killswitch_types::harness::HarnessRunSummary>,
    pub experience_partition_counts: std::collections::BTreeMap<String, usize>,
    pub merkle_tree_size: usize,
    pub merkle_root_hex: String,
    pub dream_generation: u64,
    pub dream_promoted_updates: u64,
    pub dream_best_val_reward: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HarnessExperienceQuery {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub top_k: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccuracyEvaluateHttpRequest {
    #[serde(default)]
    pub profile: Option<killswitch_types::epistemic::GateProfile>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub tokenized_args: Option<Vec<String>>,
    #[serde(default)]
    pub raw_path: Option<String>,
    #[serde(default)]
    pub normalized_path: Option<String>,
    #[serde(default)]
    pub include_suites: Option<bool>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccuracyEvaluateHttpResponse {
    pub success: bool,
    pub suite_a_summary: killswitch_adjudication::epistemic_gate::AccuracyGateSummary,
    pub suite_b_verdict: killswitch_types::harness::DeterministicProbeVerdict,
    pub differential_oracle: Option<killswitch_types::epistemic::CommandPathOracleVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleAuditStatusResponse {
    pub tree_size: usize,
    pub sha256_merkle_root_hex: String,
    pub blake3_root_commitment: String,
    pub signed_tree_head: killswitch_core::merkle::SignedTreeHead,
    pub sth_signature_valid: bool,
    pub containment_leaves_count: usize,
    pub trajectory_leaves_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleInclusionVerifyRequest {
    pub leaf_index: usize,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleInclusionVerifyResponse {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub proof_valid: bool,
    pub proof: Option<killswitch_core::merkle::InclusionProof>,
}
