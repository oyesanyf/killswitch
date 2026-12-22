//! Epistemic Lattice, Classification Tiers, Reproducibility Gate & Confusion Matrix Primitives.
//!
//! Enforces strict separation between independent deterministic oracles (OS kernel,
//! hardware trust, DLP lineage, binary format inspection, multi-trial runtime proofs)
//! and correlated LLM / speculative heuristics.

use serde::{Deserialize, Serialize};

use crate::adjudication::AdjudicationResult;

/// Four-state epistemic proof lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EpistemicState {
    /// Deterministic runtime execution succeeded (`attempts >= 3 && successes == attempts`)
    /// corroborated by independent non-LLM oracle(s).
    ProvenRuntime,
    /// Deterministic static/structural/formal invariant violated with witness and no dominating veto.
    ProvenStaticInvariant,
    /// Fail-closed default whenever proof obligations are incomplete or only correlated LLM/heuristics exist.
    #[default]
    Unresolved,
    /// Deterministically disproved (critical PID / signed vendor / dominating guard / UNSAT / negative delta).
    Refuted,
}

impl EpistemicState {
    pub fn is_proven(self) -> bool {
        matches!(self, Self::ProvenRuntime | Self::ProvenStaticInvariant)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProvenRuntime => "PROVEN_RUNTIME",
            Self::ProvenStaticInvariant => "PROVEN_STATIC_INVARIANT",
            Self::Unresolved => "UNRESOLVED",
            Self::Refuted => "REFUTED",
        }
    }
}

/// Classification of evidence oracle independence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OracleKind {
    IndependentDeterministicOs,
    IndependentLineageDlp,
    IndependentCryptoTrust,
    IndependentReaBinary,
    IndependentEdrBench,
    CorrelatedLlmOrHeuristic,
}

impl OracleKind {
    /// Returns `true` only for orthogonal non-LLM deterministic oracles.
    pub fn is_independent(self) -> bool {
        !matches!(self, Self::CorrelatedLlmOrHeuristic)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::IndependentDeterministicOs => "independent_deterministic_os",
            Self::IndependentLineageDlp => "independent_lineage_dlp",
            Self::IndependentCryptoTrust => "independent_crypto_trust",
            Self::IndependentReaBinary => "independent_rea_binary",
            Self::IndependentEdrBench => "independent_edr_bench",
            Self::CorrelatedLlmOrHeuristic => "correlated_llm_or_heuristic",
        }
    }
}

/// Lossless precision classification tier (zero findings dropped).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AccuracyTier {
    VerifiedRuntimeContainment,
    ActionableNeedsCorroboration,
    HardeningOrNonBoundary,
    RefutedFalsePositive,
}

impl AccuracyTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedRuntimeContainment => "VERIFIED_RUNTIME_CONTAINMENT",
            Self::ActionableNeedsCorroboration => "ACTIONABLE_NEEDS_CORROBORATION",
            Self::HardeningOrNonBoundary => "HARDENING_OR_NON_BOUNDARY",
            Self::RefutedFalsePositive => "REFUTED_FALSE_POSITIVE",
        }
    }
}

/// Gate profile selecting strict runtime enforcement vs offline benchmark audit rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum GateProfile {
    #[default]
    RuntimeStrict,
    ResearchBenchmark,
}

/// Mandatory multi-trial reproducibility evidence (`n >= 3` and `successes == attempts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReproducibilityProof {
    pub attempts: u32,
    pub successes: u32,
}

impl ReproducibilityProof {
    pub fn new(attempts: u32, successes: u32) -> Self {
        Self {
            attempts,
            successes,
        }
    }

    /// Reproducibility rate in `[0.0, 1.0]`. Returns `0.0` when `attempts == 0`.
    pub fn rate(&self) -> f64 {
        if self.attempts == 0 {
            return 0.0;
        }
        (self.successes.min(self.attempts) as f64) / (self.attempts as f64)
    }

    /// Canonical strict reproducibility gate: `n >= 3` AND `100%` (`n/n`) success.
    /// Flaky results (2/3, 3/4, 4/5) strictly return `false`.
    pub fn is_strictly_reproducible(&self) -> bool {
        self.attempts >= 3 && self.successes == self.attempts
    }

    /// True if partial trials were attempted and at least one trial failed.
    pub fn is_flaky(&self) -> bool {
        (self.attempts > 0 && self.attempts < 3)
            || (self.attempts > 0 && self.successes < self.attempts)
    }
}

/// Canonical classification confusion matrix with zero-division safety.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConfusionMatrix {
    pub tp: u64,
    pub fp: u64,
    pub tn: u64,
    pub fn_count: u64,
}

impl ConfusionMatrix {
    pub fn total(&self) -> u64 {
        self.tp + self.fp + self.tn + self.fn_count
    }

    pub fn precision(&self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    pub fn recall(&self) -> f64 {
        let denom = self.tp + self.fn_count;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    pub fn f1(&self) -> f64 {
        let p = self.precision();
        let r = self.recall();
        if p + r <= f64::EPSILON {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }

    pub fn fpr(&self) -> f64 {
        let denom = self.fp + self.tn;
        if denom == 0 {
            0.0
        } else {
            self.fp as f64 / denom as f64
        }
    }

    pub fn accuracy(&self) -> f64 {
        let tot = self.total();
        if tot == 0 {
            1.0
        } else {
            (self.tp + self.tn) as f64 / tot as f64
        }
    }

    /// Fraction of evaluated negative/false-claim fixtures falsely promoted.
    pub fn false_promotion_rate(&self) -> f64 {
        self.fpr()
    }
}

/// Machine-readable justification accompanying every adjudication or accuracy verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusJustification {
    pub epistemic_state: EpistemicState,
    pub accuracy_tier: AccuracyTier,
    pub independent_oracles: Vec<String>,
    pub correlated_oracles: Vec<String>,
    pub satisfied_checks: Vec<String>,
    pub failed_checks: Vec<String>,
    pub missing_evidence: Vec<String>,
    #[serde(default)]
    pub reproducibility: Option<ReproducibilityProof>,
}

impl Default for StatusJustification {
    fn default() -> Self {
        Self {
            epistemic_state: EpistemicState::Unresolved,
            accuracy_tier: AccuracyTier::ActionableNeedsCorroboration,
            independent_oracles: Vec::new(),
            correlated_oracles: Vec::new(),
            satisfied_checks: Vec::new(),
            failed_checks: Vec::new(),
            missing_evidence: Vec::new(),
            reproducibility: None,
        }
    }
}

/// Enriched adjudication outcome attaching epistemic proof status without breaking legacy `AdjudicationResult` callers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdjudicatedDecisionEnvelope {
    pub result: AdjudicationResult,
    #[serde(default)]
    pub epistemic: StatusJustification,
}

impl AdjudicationResult {
    /// Derives a fail-closed `StatusJustification` from an `AdjudicationResult` and recorded oracle sets.
    pub fn derive_epistemic_justification(
        &self,
        independent_oracles: &[OracleKind],
        correlated_oracles: &[&str],
        repro: Option<ReproducibilityProof>,
    ) -> StatusJustification {
        let indep_names: Vec<String> = independent_oracles
            .iter()
            .filter(|o| o.is_independent())
            .map(|o| o.as_str().to_string())
            .collect();
        let corr_names: Vec<String> = correlated_oracles.iter().map(|s| s.to_string()).collect();

        match self {
            AdjudicationResult::Vetoed { reason, .. } => StatusJustification {
                epistemic_state: EpistemicState::Refuted,
                accuracy_tier: AccuracyTier::RefutedFalsePositive,
                independent_oracles: indep_names,
                correlated_oracles: corr_names,
                satisfied_checks: Vec::new(),
                failed_checks: vec![reason.as_str().to_string()],
                missing_evidence: Vec::new(),
                reproducibility: repro,
            },
            AdjudicationResult::ConfirmedThreat {
                independent_classes,
                ..
            } => {
                let repro_ok = repro.map(|r| r.is_strictly_reproducible()).unwrap_or(false);
                if indep_names.is_empty() || *independent_classes < 2 {
                    StatusJustification {
                        epistemic_state: EpistemicState::Unresolved,
                        accuracy_tier: AccuracyTier::ActionableNeedsCorroboration,
                        independent_oracles: indep_names,
                        correlated_oracles: corr_names,
                        satisfied_checks: Vec::new(),
                        failed_checks: Vec::new(),
                        missing_evidence: vec![
                            "requires >= 1 independent oracle and multi-class corroboration"
                                .to_string(),
                        ],
                        reproducibility: repro,
                    }
                } else if repro_ok {
                    StatusJustification {
                        epistemic_state: EpistemicState::ProvenRuntime,
                        accuracy_tier: AccuracyTier::VerifiedRuntimeContainment,
                        independent_oracles: indep_names,
                        correlated_oracles: corr_names,
                        satisfied_checks: vec![
                            "independent_multi_voter_consensus".to_string(),
                            "strict_n3_reproducibility".to_string(),
                        ],
                        failed_checks: Vec::new(),
                        missing_evidence: Vec::new(),
                        reproducibility: repro,
                    }
                } else {
                    StatusJustification {
                        epistemic_state: EpistemicState::ProvenStaticInvariant,
                        accuracy_tier: AccuracyTier::ActionableNeedsCorroboration,
                        independent_oracles: indep_names,
                        correlated_oracles: corr_names,
                        satisfied_checks: vec!["independent_multi_voter_consensus".to_string()],
                        failed_checks: Vec::new(),
                        missing_evidence: vec!["strict_n3_runtime_reproducibility".to_string()],
                        reproducibility: repro,
                    }
                }
            }
            AdjudicationResult::AwaitingManualConfirmation { .. }
            | AdjudicationResult::MonitorOnly { .. } => StatusJustification {
                epistemic_state: EpistemicState::Unresolved,
                accuracy_tier: AccuracyTier::ActionableNeedsCorroboration,
                independent_oracles: indep_names,
                correlated_oracles: corr_names,
                satisfied_checks: Vec::new(),
                failed_checks: Vec::new(),
                missing_evidence: vec!["insufficient_independent_corroboration".to_string()],
                reproducibility: repro,
            },
        }
    }
}

/// Canonicalized input passed across crate boundaries for differential parser consistency auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPathOracleInput {
    pub raw_command: String,
    pub tokenized_args: Vec<String>,
    pub raw_path: Option<String>,
    pub normalized_path: Option<String>,
    pub binary_bytes: Option<Vec<u8>>,
}

/// Differential security-parser comparison output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPathOracleVerdict {
    pub consistent: bool,
    pub divergence_reasons: Vec<String>,
    pub checked_parsers: Vec<String>,
}

/// Acyclic port trait allowing telemetry/orchestrator callers to run differential parser checks.
pub trait CommandPathOraclePort: Send + Sync {
    fn inspect_differential(&self, input: &CommandPathOracleInput) -> CommandPathOracleVerdict;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reproducibility_strict_three_of_three() {
        assert!(!ReproducibilityProof::new(0, 0).is_strictly_reproducible());
        assert!(!ReproducibilityProof::new(2, 2).is_strictly_reproducible());
        assert!(!ReproducibilityProof::new(3, 2).is_strictly_reproducible());
        assert!(ReproducibilityProof::new(3, 2).is_flaky());
        assert!(!ReproducibilityProof::new(4, 3).is_strictly_reproducible());
        assert!(ReproducibilityProof::new(3, 3).is_strictly_reproducible());
        assert!(ReproducibilityProof::new(5, 5).is_strictly_reproducible());
        assert!(!ReproducibilityProof::new(3, 3).is_flaky());
    }

    #[test]
    fn test_confusion_matrix_metrics() {
        let cm = ConfusionMatrix {
            tp: 8,
            fp: 0,
            tn: 10,
            fn_count: 2,
        };
        assert!((cm.precision() - 1.0).abs() < 1e-12);
        assert!((cm.recall() - 0.8).abs() < 1e-12);
        assert!((cm.false_promotion_rate() - 0.0).abs() < 1e-12);
        assert!((cm.accuracy() - 0.9).abs() < 1e-12);
    }
}
