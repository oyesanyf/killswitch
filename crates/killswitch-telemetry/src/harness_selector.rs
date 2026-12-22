//! Clean-Room Two-Stage Blind Candidate Selector for Harness².
//!
//! Stage 1 (Deterministic Dominance Filter): Filters false-positive, un-reproducible,
//! or negative patch-delta candidates (`FinalsAndBase` abstains cleanly to `"base"` if no
//! non-base candidate satisfies the strict zero-FP + `n >= 3` reproducibility gate), then
//! computes the Pareto-undominated frontier across F2P/P2P accuracy, AST minimalism, and latency.
//! Stage 2 (Anonymized Blind Tie-Breaker): When multiple undominated candidates tie, strips
//! all oracle scores via `KillSwitchAntiLeakFirewall::sanitize_run_view`, assigns anonymized IDs,
//! and delegates only score-free deliverables + structural complexity metrics to `BlindTieBreakerPort`.

use killswitch_types::epistemic::{AccuracyTier, EpistemicState, OracleKind, StatusJustification};
use killswitch_types::errors::KillSwitchResult;
use killswitch_types::harness::{
    BlindSelectionOutcome, BlindTieBreakerPort, CandidateArtifact, PoolPolicy,
};
use std::collections::BTreeMap;

use crate::anti_leak_firewall::KillSwitchAntiLeakFirewall;

/// Deterministic tie-breaker preferring smaller AST token count, fewer bytes, and lower scan latency.
pub struct SurgicalMinimalityTieBreaker;

impl BlindTieBreakerPort for SurgicalMinimalityTieBreaker {
    fn break_tie(
        &self,
        anonymized_candidates: &[(String, String, usize, usize, u64)],
    ) -> KillSwitchResult<(String, String, bool)> {
        let best = anonymized_candidates
            .iter()
            .min_by(|a, b| {
                a.3.cmp(&b.3) // ast_tokens
                    .then_with(|| a.2.cmp(&b.2)) // total_bytes
                    .then_with(|| a.4.cmp(&b.4)) // scan_latency_us
                    .then_with(|| a.0.cmp(&b.0))
            })
            .map(|c| c.0.clone())
            .unwrap_or_else(|| "cand_0".to_string());

        let rationale = format!(
            "SurgicalMinimalityTieBreaker selected '{}' with minimal AST tokens/bytes across {} score-free anonymized candidates",
            best,
            anonymized_candidates.len()
        );
        Ok((best, rationale, false))
    }
}

/// Pure deterministic two-stage selector preventing blind regressions and oracle leaks.
pub struct BlindCandidateSelector;

impl BlindCandidateSelector {
    /// Strict Pareto dominance predicate (`a` strictly dominates `b`).
    pub fn strictly_dominates(a: &CandidateArtifact, b: &CandidateArtifact) -> bool {
        let av = &a.probe_verdict;
        let bv = &b.probe_verdict;

        // 1. Execution / delivery dominance
        if a.run_view.ok && !b.run_view.ok {
            return true;
        }
        if !a.run_view.ok && b.run_view.ok {
            return false;
        }

        // 2. Strict zero-FP dominance
        if av.false_positives < bv.false_positives {
            return true;
        }
        if av.false_positives > bv.false_positives {
            return false;
        }

        // 3. Reproducibility dominance (`n >= 3` strictly beats flaky)
        let a_rep = av.reproducibility.is_strictly_reproducible();
        let b_rep = bv.reproducibility.is_strictly_reproducible();
        if a_rep && !b_rep {
            return true;
        }
        if !a_rep && b_rep {
            return false;
        }

        // 4. Patch-delta dominance
        if av.patch_delta_passed && !bv.patch_delta_passed {
            return true;
        }
        if !av.patch_delta_passed && bv.patch_delta_passed {
            return false;
        }

        // 5. Threat detection (fail_to_pass) & benign preservation (pass_to_pass)
        let at_least_as_good_acc = av.fail_to_pass_passed >= bv.fail_to_pass_passed
            && av.pass_to_pass_passed >= bv.pass_to_pass_passed;
        let strictly_better_acc = av.fail_to_pass_passed > bv.fail_to_pass_passed
            || av.pass_to_pass_passed > bv.pass_to_pass_passed;
        if at_least_as_good_acc && strictly_better_acc {
            return true;
        }

        // 6. Surgical minimality + scan latency dominance when correctness matches identically
        let equal_acc = av.fail_to_pass_passed == bv.fail_to_pass_passed
            && av.pass_to_pass_passed == bv.pass_to_pass_passed;
        equal_acc
            && a.ast_token_count <= b.ast_token_count
            && a.total_bytes <= b.total_bytes
            && av.scan_latency_us <= bv.scan_latency_us
            && (a.ast_token_count < b.ast_token_count
                || a.total_bytes < b.total_bytes
                || av.scan_latency_us < bv.scan_latency_us)
    }

    /// Selects a winning candidate (or abstains back to `"base"` under `FinalsAndBase`).
    pub fn select(
        pool_policy: PoolPolicy,
        candidates: &[CandidateArtifact],
        tie_breaker: Option<&dyn BlindTieBreakerPort>,
    ) -> BlindSelectionOutcome {
        if candidates.is_empty() {
            return BlindSelectionOutcome {
                ok: false,
                chosen_label: None,
                chosen_anon_id: None,
                abstained_to_base: false,
                fallback_used: false,
                dropped_reasons: BTreeMap::new(),
                id_map: BTreeMap::new(),
                justification: StatusJustification {
                    epistemic_state: EpistemicState::Unresolved,
                    accuracy_tier: AccuracyTier::ActionableNeedsCorroboration,
                    missing_evidence: vec!["empty_candidate_pool".to_string()],
                    ..Default::default()
                },
                why: "No candidates entered BlindCandidateSelector".to_string(),
                error: Some("empty_candidate_pool".to_string()),
            };
        }

        let mut dropped_reasons = BTreeMap::new();
        let mut eligible: Vec<&CandidateArtifact> = Vec::new();
        let mut base_candidate: Option<&CandidateArtifact> = None;

        for cand in candidates {
            if cand.label == "base" {
                base_candidate = Some(cand);
            }
            if !cand.run_view.ok {
                dropped_reasons.insert(cand.label.clone(), "rollout_failed".to_string());
                continue;
            }
            if cand.probe_verdict.false_positives > 0 {
                dropped_reasons.insert(
                    cand.label.clone(),
                    format!(
                        "nonzero_false_positives ({})",
                        cand.probe_verdict.false_positives
                    ),
                );
                continue;
            }
            if cand.label != "base" && !cand.probe_verdict.passed_zero_fp_gate() {
                let mut reason_parts = Vec::new();
                if !cand
                    .probe_verdict
                    .reproducibility
                    .is_strictly_reproducible()
                {
                    reason_parts.push(format!(
                        "reproducibility={}/{} (<3 or flaky)",
                        cand.probe_verdict.reproducibility.successes,
                        cand.probe_verdict.reproducibility.attempts
                    ));
                }
                if !cand.probe_verdict.patch_delta_passed {
                    reason_parts.push("patch_delta_failed".to_string());
                }
                if cand.probe_verdict.fail_to_pass_passed < cand.probe_verdict.fail_to_pass_total {
                    reason_parts.push("incomplete_fail_to_pass".to_string());
                }
                if cand.probe_verdict.pass_to_pass_passed < cand.probe_verdict.pass_to_pass_total {
                    reason_parts.push("pass_to_pass_regression".to_string());
                }
                dropped_reasons.insert(cand.label.clone(), reason_parts.join(", "));
                continue;
            }
            eligible.push(cand);
        }

        // If `FinalsAndBase` and only `base` survives (or all non-base proposals failed gate), abstain to base!
        let non_base_eligible_count = eligible.iter().filter(|c| c.label != "base").count();
        if pool_policy == PoolPolicy::FinalsAndBase && non_base_eligible_count == 0 {
            if let Some(base) = base_candidate {
                let mut id_map = BTreeMap::new();
                id_map.insert("cand_base".to_string(), base.label.clone());
                return BlindSelectionOutcome {
                    ok: true,
                    chosen_label: Some(base.label.clone()),
                    chosen_anon_id: Some("cand_base".to_string()),
                    abstained_to_base: true,
                    fallback_used: true,
                    dropped_reasons,
                    id_map,
                    justification: StatusJustification {
                        epistemic_state: EpistemicState::Unresolved,
                        accuracy_tier: AccuracyTier::HardeningOrNonBoundary,
                        independent_oracles: vec![
                            OracleKind::IndependentEdrBench.as_str().to_string(),
                        ],
                        satisfied_checks: vec!["abstained_to_safe_base_prevented_regression".to_string()],
                        reproducibility: Some(base.probe_verdict.reproducibility),
                        ..Default::default()
                    },
                    why: "Abstained to safe 'base' candidate because all mutated candidates failed strict zero-FP / n>=3 reproducibility / patch-delta checks".to_string(),
                    error: None,
                };
            }
        }

        if eligible.is_empty() {
            return BlindSelectionOutcome {
                ok: false,
                chosen_label: None,
                chosen_anon_id: None,
                abstained_to_base: false,
                fallback_used: false,
                dropped_reasons,
                id_map: BTreeMap::new(),
                justification: StatusJustification {
                    epistemic_state: EpistemicState::Refuted,
                    accuracy_tier: AccuracyTier::RefutedFalsePositive,
                    failed_checks: vec!["all_candidates_rejected_by_gate".to_string()],
                    ..Default::default()
                },
                why: "All candidates were dropped by deterministic zero-FP and reproducibility filters".to_string(),
                error: Some("no_eligible_candidates".to_string()),
            };
        }

        // Remove strictly dominated candidates (preferring non-base proven winners over base when eligible)
        let pool_for_frontier: Vec<&CandidateArtifact> = if non_base_eligible_count > 0 {
            eligible.into_iter().filter(|c| c.label != "base").collect()
        } else {
            eligible
        };

        let mut undominated: Vec<&CandidateArtifact> = Vec::new();
        for (i, &cand_i) in pool_for_frontier.iter().enumerate() {
            let is_dominated = pool_for_frontier
                .iter()
                .enumerate()
                .any(|(j, &cand_j)| i != j && Self::strictly_dominates(cand_j, cand_i));
            if is_dominated {
                dropped_reasons.insert(
                    cand_i.label.clone(),
                    "strictly_dominated_on_pareto_frontier".to_string(),
                );
            } else {
                undominated.push(cand_i);
            }
        }

        if undominated.is_empty() {
            undominated.push(pool_for_frontier[0]);
        }

        // Assign anonymized IDs & scrub score signals before tie-breaking
        let mut id_map = BTreeMap::new();
        let mut rev_map: BTreeMap<String, &CandidateArtifact> = BTreeMap::new();
        let mut anonymized_views = Vec::with_capacity(undominated.len());

        for (idx, &cand) in undominated.iter().enumerate() {
            let anon_id = format!("cand_{}", idx);
            id_map.insert(anon_id.clone(), cand.label.clone());
            rev_map.insert(anon_id.clone(), cand);
            let (scrubbed_rv, _) = KillSwitchAntiLeakFirewall::sanitize_run_view(&cand.run_view);
            anonymized_views.push((
                anon_id,
                scrubbed_rv.deliverable_text.unwrap_or_default(),
                cand.total_bytes,
                cand.ast_token_count,
                cand.probe_verdict.scan_latency_us,
            ));
        }

        let (chosen_anon_id, tie_rationale, llm_only) = if anonymized_views.len() == 1 {
            (
                anonymized_views[0].0.clone(),
                "Unique non-dominated candidate selected deterministically".to_string(),
                false,
            )
        } else if let Some(tb) = tie_breaker {
            match tb.break_tie(&anonymized_views) {
                Ok(res) => res,
                Err(_) => SurgicalMinimalityTieBreaker
                    .break_tie(&anonymized_views)
                    .unwrap_or_else(|_| ("cand_0".into(), "fallback".into(), false)),
            }
        } else {
            SurgicalMinimalityTieBreaker
                .break_tie(&anonymized_views)
                .unwrap_or_else(|_| ("cand_0".into(), "fallback".into(), false))
        };

        let winner = rev_map
            .get(&chosen_anon_id)
            .copied()
            .unwrap_or(undominated[0]);

        let epistemic_state = if !llm_only && winner.probe_verdict.passed_zero_fp_gate() {
            EpistemicState::ProvenRuntime
        } else {
            // Blind LLM selection alone without deterministic gate proof never upgrades past Unresolved!
            EpistemicState::Unresolved
        };
        let accuracy_tier = if epistemic_state == EpistemicState::ProvenRuntime {
            AccuracyTier::VerifiedRuntimeContainment
        } else {
            AccuracyTier::ActionableNeedsCorroboration
        };

        BlindSelectionOutcome {
            ok: true,
            chosen_label: Some(winner.label.clone()),
            chosen_anon_id: Some(chosen_anon_id),
            abstained_to_base: winner.label == "base",
            fallback_used: false,
            dropped_reasons,
            id_map,
            justification: StatusJustification {
                epistemic_state,
                accuracy_tier,
                independent_oracles: if !llm_only {
                    vec![OracleKind::IndependentEdrBench.as_str().to_string()]
                } else {
                    Vec::new()
                },
                correlated_oracles: if llm_only {
                    vec!["BlindTieBreakerLlm".to_string()]
                } else {
                    Vec::new()
                },
                satisfied_checks: if epistemic_state == EpistemicState::ProvenRuntime {
                    vec![
                        "zero_false_positive_gate".to_string(),
                        "strict_n3_reproducibility".to_string(),
                        "patch_delta_verified".to_string(),
                    ]
                } else {
                    Vec::new()
                },
                failed_checks: Vec::new(),
                missing_evidence: if llm_only {
                    vec!["deterministic_probe_corroboration".to_string()]
                } else {
                    Vec::new()
                },
                reproducibility: Some(winner.probe_verdict.reproducibility),
            },
            why: tie_rationale,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use killswitch_types::epistemic::ReproducibilityProof;
    use killswitch_types::harness::{ArtifactTree, DeterministicProbeVerdict, RunView};
    use std::path::PathBuf;

    fn make_cand(
        label: &str,
        fp: u32,
        f2p: u32,
        repro: (u32, u32),
        delta: bool,
        tokens: usize,
    ) -> CandidateArtifact {
        let mut tree = ArtifactTree::new();
        tree.insert(
            "rules/r.yar",
            format!("rule {} {{ condition: true }}", label),
        );
        CandidateArtifact {
            label: label.to_string(),
            run_view: RunView {
                label: label.to_string(),
                run_id: format!("run-{}", label),
                run_dir: PathBuf::from("staging"),
                ok: true,
                delivered: true,
                deliverable_text: Some(format!("clean artifact {}", label)),
                trajectory_excerpt: None,
                cost_micro_usd: 10,
                tokens_used: 50,
                wall_ms: 12,
                error: None,
            },
            tree,
            probe_verdict: DeterministicProbeVerdict {
                fail_to_pass_passed: f2p,
                fail_to_pass_total: 2,
                pass_to_pass_passed: if fp == 0 { 2 } else { 1 },
                pass_to_pass_total: 2,
                false_positives: fp,
                reproducibility: ReproducibilityProof::new(repro.0, repro.1),
                patch_delta_passed: delta,
                scan_latency_us: 100,
            },
            ast_token_count: tokens,
            total_bytes: tokens * 6,
        }
    }

    #[test]
    fn test_blind_selector_abstains_to_base_when_candidates_flaky_or_fp() {
        let base = make_cand("base", 0, 1, (3, 3), false, 20);
        let flaky = make_cand("cand_flaky", 0, 2, (3, 2), true, 12);
        let fp_cand = make_cand("cand_fp", 1, 2, (3, 3), true, 12);

        let out = BlindCandidateSelector::select(
            PoolPolicy::FinalsAndBase,
            &[base, flaky, fp_cand],
            Some(&SurgicalMinimalityTieBreaker),
        );
        assert!(out.ok);
        assert!(out.abstained_to_base);
        assert_eq!(out.chosen_label.as_deref(), Some("base"));
    }

    #[test]
    fn test_blind_selector_promotes_minimally_tied_proven_winner() {
        let base = make_cand("base", 0, 1, (3, 3), false, 30);
        let verbose_win = make_cand("verbose", 0, 2, (3, 3), true, 40);
        let surgical_win = make_cand("surgical", 0, 2, (3, 3), true, 14);

        let out = BlindCandidateSelector::select(
            PoolPolicy::FinalsAndBase,
            &[base, verbose_win, surgical_win],
            Some(&SurgicalMinimalityTieBreaker),
        );
        assert!(out.ok);
        assert!(!out.abstained_to_base);
        assert_eq!(out.chosen_label.as_deref(), Some("surgical"));
        assert_eq!(
            out.justification.epistemic_state,
            EpistemicState::ProvenRuntime
        );
    }
}
