//! Shared Harness² Types and Acyclic Cross-Crate Trait Ports.
//!
//! Keeps `killswitch-adjudication`, `killswitch-telemetry`, and `killswitch-orchestrator`
//! strictly acyclic by hosting common DTOs (`HarnessSurfaceSpec`, `ArtifactTree`, `RunView`,
//! `StageResult`, `DeterministicProbeVerdict`, `CandidateArtifact`, `BlindSelectionOutcome`,
//! `HarnessRunSummary`) and trait ports (`ProbeEvaluatorPort`, `BlindTieBreakerPort`,
//! `CandidateProposerPort`) in `killswitch-types`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::epistemic::{EpistemicState, ReproducibilityProof, StatusJustification};
use crate::errors::KillSwitchResult;

/// Recursive Harness² exploration schedule mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessMode {
    ParallelAgg,
    SequentialSeq,
}

impl HarnessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ParallelAgg => "agg",
            Self::SequentialSeq => "seq",
        }
    }
}

/// KillSwitch security target domain for isolated defense surface synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityDomain {
    YaraEdrRules,
    CedarContainmentPolicies,
    AgentSonarHeuristics,
    RustGuardSnippets,
    OfflineAgentEvalConfig,
}

impl SecurityDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::YaraEdrRules => "yara_edr_rules",
            Self::CedarContainmentPolicies => "cedar_containment_policies",
            Self::AgentSonarHeuristics => "agentsonar_heuristics",
            Self::RustGuardSnippets => "rust_guard_snippets",
            Self::OfflineAgentEvalConfig => "offline_agent_eval_config",
        }
    }
}

/// Clean-room representation of the 8 harness surface component slots (`c1..c8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArtifactComponentKind {
    C1SystemPrompt,
    C2Guardrails,
    C3Memory,
    C4ToolGuidance,
    C5Subagents,
    C6Skills,
    C7ScriptsOrRules,
    C8PluginsOrHooks,
}

/// Declarative surface contract constraining which files, sizes, hooks, and scripts an
/// isolated Harness² proposal may inspect or edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSurfaceSpec {
    pub name: String,
    pub domain: SecurityDomain,
    pub always_on_paths: Vec<String>,
    pub always_on_max_bytes: usize,
    pub reject_empty_always_on: bool,
    pub skill_dir: Option<String>,
    pub autotrigger_file: Option<String>,
    pub hooks_file: Option<String>,
    pub allowed_hook_events: Vec<String>,
    pub allow_subagents: bool,
    pub requires_template_single_instruction: bool,
    pub max_artifact_bytes: usize,
    pub reserved_scripts: Vec<String>,
    /// Allowed relative glob prefixes within the isolated workspace (e.g. `"rules/"`, `"policies/"`).
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
}

/// Deterministic ordered map of relative file path -> file UTF-8 text (`Tree` abstraction).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactTree {
    pub files: BTreeMap<String, String>,
}

impl ArtifactTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, rel_path: impl Into<String>, content: impl Into<String>) {
        self.files.insert(rel_path.into(), content.into());
    }

    pub fn total_bytes(&self) -> usize {
        self.files.values().map(|v| v.len()).sum()
    }

    pub fn ast_token_count(&self) -> usize {
        self.files
            .values()
            .map(|v| v.split_whitespace().count())
            .sum()
    }
}

/// Strictly score-free rollout summary (`RunView` invariant: carries zero evaluator scores).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunView {
    pub label: String,
    pub run_id: String,
    pub run_dir: PathBuf,
    pub ok: bool,
    pub delivered: bool,
    pub deliverable_text: Option<String>,
    pub trajectory_excerpt: Option<String>,
    pub cost_micro_usd: u64,
    pub tokens_used: u64,
    pub wall_ms: u64,
    pub error: Option<String>,
}

/// Outcome returned by a proposer or composition stage (`INV`, `DOM`, `AGG`, `COMPOSE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageResult {
    pub label: String,
    pub dim: String,
    pub tree: ArtifactTree,
    pub kept_base: bool,
    pub fell_back: bool,
    pub execution_failed: bool,
    pub attempts: u32,
    pub cached: bool,
    pub cost_micro_usd: u64,
    pub tokens_used: u64,
    pub notes: String,
    pub error: Option<String>,
}

/// Deterministic evaluation verdict produced by probing a candidate `ArtifactTree` against `EdrBench`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicProbeVerdict {
    pub fail_to_pass_passed: u32,
    pub fail_to_pass_total: u32,
    pub pass_to_pass_passed: u32,
    pub pass_to_pass_total: u32,
    pub false_positives: u32,
    pub reproducibility: ReproducibilityProof,
    pub patch_delta_passed: bool,
    pub scan_latency_us: u64,
}

impl DeterministicProbeVerdict {
    pub fn passed_zero_fp_gate(&self) -> bool {
        self.false_positives == 0
            && self.pass_to_pass_passed == self.pass_to_pass_total
            && self.fail_to_pass_total > 0
            && self.fail_to_pass_passed == self.fail_to_pass_total
            && self.reproducibility.is_strictly_reproducible()
            && self.patch_delta_passed
    }
}

/// Candidate entering the two-stage blind selector (deterministic dominance + blind tie-break).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateArtifact {
    pub label: String,
    pub run_view: RunView,
    pub tree: ArtifactTree,
    pub probe_verdict: DeterministicProbeVerdict,
    pub ast_token_count: usize,
    pub total_bytes: usize,
}

/// Selection pool mode (`FinalsAndBase` prevents blind regressions by allowing abstention to `base`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PoolPolicy {
    FinalsAndBase,
    FinalsOnly,
}

/// Output of `BlindCandidateSelector::select`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlindSelectionOutcome {
    pub ok: bool,
    pub chosen_label: Option<String>,
    pub chosen_anon_id: Option<String>,
    pub abstained_to_base: bool,
    pub fallback_used: bool,
    pub dropped_reasons: BTreeMap<String, String>,
    pub id_map: BTreeMap<String, String>,
    pub justification: StatusJustification,
    pub why: String,
    pub error: Option<String>,
}

/// Shared summary DTO stored in `ServerState::harness_runs` and exposed to `killswitch-cli`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessRunSummary {
    pub run_id: String,
    pub task_id: String,
    pub mode: HarnessMode,
    pub domain: SecurityDomain,
    pub k: u32,
    pub rollout_count_r: u32,
    pub proposer_count_p: u32,
    pub abstained_to_base: bool,
    pub promoted: bool,
    pub epistemic_state: EpistemicState,
    pub merkle_root_hex: Option<String>,
}

/// Acyclic port implemented by `EdrBenchHarness` in `killswitch-adjudication`.
pub trait ProbeEvaluatorPort: Send + Sync {
    fn evaluate_tree(
        &self,
        task_id: &str,
        tree: &ArtifactTree,
        n_trials: u32,
    ) -> KillSwitchResult<DeterministicProbeVerdict>;
}

/// Acyclic port for optional anonymized tie-breaking over surviving candidates.
pub trait BlindTieBreakerPort: Send + Sync {
    /// Arguments: `(anon_id, scrubbed_deliverable, total_bytes, ast_tokens, scan_latency_us)`.
    /// Returns: `(chosen_anon_id, rationale, used_llm_without_deterministic_proof)`.
    fn break_tie(
        &self,
        anonymized_candidates: &[(String, String, usize, usize, u64)],
    ) -> KillSwitchResult<(String, String, bool)>;
}

/// Acyclic port implemented by `killswitch-orchestrator` proposers (`DeterministicAstProposer`, `OllamaLocalProposer`).
pub trait CandidateProposerPort: Send + Sync {
    fn propose(
        &self,
        role_dim: &str,
        label: &str,
        base_or_current: &ArtifactTree,
        evidence_markdown: &str,
        repair_feedback: Option<&str>,
    ) -> KillSwitchResult<StageResult>;
}
