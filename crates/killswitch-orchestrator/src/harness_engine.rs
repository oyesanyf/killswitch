//! Clean-Room Recursive Harness² Engine (`ParallelAgg` & `SequentialSeq`) for KillSwitch.
//!
//! Coordinates Plane 2 isolated candidate synthesis and composition against Plane 3
//! deterministic `EdrBench` evaluation, `R=4k/P=3k` dual-budget tracking, `BlindCandidateSelector`
//! with abstention-to-base, `ModeDomainExperienceLibrary` BM25+EB retrieval, Dream-RSI/UCB1
//! learning, and RFC 6962 `MerkleAuditLog` certification.

use std::path::Path;

/// Target metadata bundled for `EdrBenchProbeExecutor::probe_candidate`.
#[derive(Debug, Clone, Copy)]
pub struct ProbeContext<'a> {
    pub spec: &'a HarnessSurfaceSpec,
    pub task_id: &'a str,
    pub run_id: &'a str,
    pub label: &'a str,
}
use std::time::Instant;

use killswitch_adjudication::EdrBenchHarness;
use killswitch_core::job_sandbox::ConfinedChild;
use killswitch_core::merkle::{ContainmentAuditLeaf, MerkleAuditLog};
use killswitch_telemetry::anti_leak_firewall::KillSwitchAntiLeakFirewall;
use killswitch_telemetry::dream_rsi::{
    AdaptiveProbeBandit, DreamContainmentOptimizer, ReplayTrajectoryRecord,
};
use killswitch_telemetry::experience_library::ModeDomainExperienceLibrary;
use killswitch_telemetry::harness_budget::{
    BudgetSnapshot, HarnessBudgetLedger, HarnessBudgetSpec,
};
use killswitch_telemetry::harness_selector::{
    BlindCandidateSelector, SurgicalMinimalityTieBreaker,
};
use killswitch_telemetry::harness_surface::{killswitch_defense_surface, ArtifactTreeValidator};
use killswitch_types::epistemic::EpistemicState;
use killswitch_types::errors::{KillSwitchError, KillSwitchResult};
use killswitch_types::harness::{
    ArtifactTree, BlindSelectionOutcome, CandidateArtifact, CandidateProposerPort,
    DeterministicProbeVerdict, HarnessMode, HarnessRunSummary, HarnessSurfaceSpec, PoolPolicy,
    ProbeEvaluatorPort, RunView, SecurityDomain,
};
use serde::{Deserialize, Serialize};

use crate::harness_proposer::{
    ArxivRatchetProposer, DeterministicAstProposer, OllamaLocalProposer,
};

/// Configuration passed into a single `RecursiveHarnessEngine::run` execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecursiveHarnessRequest {
    pub run_id: String,
    pub task_id: String,
    pub mode: HarnessMode,
    pub domain: SecurityDomain,
    pub k: u32,
    pub base_tree: ArtifactTree,
    pub evidence_markdown: String,
    pub ollama_endpoint: Option<String>,
    pub n_trials: u32,
}

/// Complete output bundle from one Harness² execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecursiveHarnessOutcome {
    pub summary: HarnessRunSummary,
    pub selection: BlindSelectionOutcome,
    pub winning_tree: ArtifactTree,
    pub budget: BudgetSnapshot,
    pub retrieved_experience_ids: Vec<String>,
    pub merkle_leaf: Option<ContainmentAuditLeaf>,
    pub recorded_trajectories: Vec<ReplayTrajectoryRecord>,
}

/// Plane 3 deterministic probe executor staging candidate trees inside isolated tempdirs,
/// verifying 6-layer Anti-Leak invariants, evaluating `n >= 3` trials on `EdrBenchHarness`,
/// and scrubbing `RunView` deliverables before returning to Plane 2.
pub struct EdrBenchProbeExecutor {
    pub harness: EdrBenchHarness,
}

impl Default for EdrBenchProbeExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl EdrBenchProbeExecutor {
    pub fn new() -> Self {
        Self {
            harness: EdrBenchHarness::new(),
        }
    }

    /// Reaps any confined child process deterministically when budget expires or probing finishes.
    pub fn reap_confined_child(mut child: ConfinedChild) -> KillSwitchResult<()> {
        child.terminate(1)
    }

    pub fn probe_candidate(
        &self,
        ctx: ProbeContext<'_>,
        tree: &ArtifactTree,
        n_trials: u32,
        ledger: &HarnessBudgetLedger,
    ) -> KillSwitchResult<CandidateArtifact> {
        let ProbeContext {
            spec,
            task_id,
            run_id,
            label,
        } = ctx;
        let _rollout_guard = ledger
            .try_reserve_rollout()
            .map_err(|r| KillSwitchError::Other(r.to_string()))?;

        let started = Instant::now();
        let staging_dir = tempfile::tempdir()?;
        ArtifactTreeValidator::materialize_tree(spec, tree, staging_dir.path())?;

        let fw_verdict = KillSwitchAntiLeakFirewall::audit_tree(spec, tree, staging_dir.path());
        if !fw_verdict.passed {
            return Err(KillSwitchError::OctopusViolation(format!(
                "Plane 3 probe rejected candidate '{}' at AntiLeakFirewall: {:?}",
                label, fw_verdict.violations
            )));
        }

        let trials = n_trials.max(3);
        let verdict: DeterministicProbeVerdict =
            self.harness.evaluate_tree(task_id, tree, trials)?;
        let wall_ms = started.elapsed().as_millis() as u64;

        let raw_rv = RunView {
            label: label.to_string(),
            run_id: format!("{}-{}", run_id, label),
            run_dir: staging_dir.path().to_path_buf(),
            ok: verdict.false_positives == 0 || label == "base",
            delivered: true,
            deliverable_text: Some(format!(
                "Synthesized artifact tree ({} files, {} bytes) for boundary '{}'",
                tree.files.len(),
                tree.total_bytes(),
                spec.domain.as_str()
            )),
            trajectory_excerpt: None,
            cost_micro_usd: 0,
            tokens_used: tree.ast_token_count() as u64,
            wall_ms,
            error: None,
        };
        let (scrubbed_rv, _) = KillSwitchAntiLeakFirewall::sanitize_run_view(&raw_rv);
        _rollout_guard.commit(tree.ast_token_count() as u64, 0);

        Ok(CandidateArtifact {
            label: label.to_string(),
            run_view: scrubbed_rv,
            tree: tree.clone(),
            probe_verdict: verdict,
            ast_token_count: tree.ast_token_count(),
            total_bytes: tree.total_bytes(),
        })
    }
}

/// Top-level Recursive Harness² Engine executing `agg` and `seq` Propose–Probe–Compose schedules.
pub struct RecursiveHarnessEngine {
    probe_executor: EdrBenchProbeExecutor,
}

impl Default for RecursiveHarnessEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RecursiveHarnessEngine {
    pub fn new() -> Self {
        Self {
            probe_executor: EdrBenchProbeExecutor::new(),
        }
    }

    /// Executes one full Harness² synthesis + `n >= 3` verification + blind selection cycle.
    pub async fn execute(
        &self,
        req: RecursiveHarnessRequest,
        experience_lib: Option<&mut ModeDomainExperienceLibrary>,
        merkle_log: Option<&mut MerkleAuditLog>,
        dream_opt: Option<&mut DreamContainmentOptimizer>,
    ) -> KillSwitchResult<RecursiveHarnessOutcome> {
        let k = req.k.clamp(1, 8);
        let budget_spec = HarnessBudgetSpec::for_k(k);
        let ledger = HarnessBudgetLedger::new(budget_spec);
        let spec = killswitch_defense_surface(req.domain);
        let n_trials = req.n_trials.max(3);

        // 1. Retrieve Top-K verified hints from airgapped `(mode, domain)` Experience Library
        let mut retrieved_experience_ids = Vec::new();
        let mut enriched_evidence = req.evidence_markdown.clone();
        if let Some(ref lib) = experience_lib {
            let hints = lib.retrieve_top_k(&req.evidence_markdown, 3);
            for (entry, _score) in hints {
                retrieved_experience_ids.push(entry.entry_id.clone());
                enriched_evidence.push_str(&format!(
                    "\n[Experience {}]: {} => {}",
                    entry.entry_id, entry.diagnosis, entry.solution_pattern
                ));
            }
        }

        // 2. Always probe `"base"` first so `PoolPolicy::FinalsAndBase` has a valid anchor
        let mut candidates: Vec<CandidateArtifact> = Vec::new();
        let base_tree = if req.base_tree.files.is_empty() {
            let mut t = ArtifactTree::new();
            t.insert(
                "rules/base_rule.yar",
                "rule ks_base_placeholder {\n  strings:\n    $b = \"__BASE_UNMATCHED__\"\n  condition:\n    $b\n}\n",
            );
            t
        } else {
            req.base_tree.clone()
        };

        if let Ok(base_cand) = self.probe_executor.probe_candidate(
            ProbeContext {
                spec: &spec,
                task_id: &req.task_id,
                run_id: &req.run_id,
                label: "base",
            },
            &base_tree,
            n_trials,
            &ledger,
        ) {
            candidates.push(base_cand);
        }

        let ast_proposer = DeterministicAstProposer::new(spec.clone());
        let arxiv_proposer = ArxivRatchetProposer::new(spec.clone());
        let mut recorded_trajectories = Vec::new();
        let mut bandit = AdaptiveProbeBandit::new(3, 1.41);

        match req.mode {
            HarnessMode::ParallelAgg => {
                // Parallel Propose across independent arms within P = 3k
                let mut proposed_trees: Vec<(String, usize, ArtifactTree)> = Vec::new();
                for idx in 0..k {
                    let est_tokens = 200u64;
                    let Ok(p_guard) = ledger.try_reserve_proposer_step(est_tokens, 0) else {
                        break;
                    };
                    let arm_choice = idx as usize % 3;
                    let label = format!("agg_cand_{}", idx);

                    let stage = if arm_choice == 0 {
                        ast_proposer.propose(
                            "ast_mutator",
                            &label,
                            &base_tree,
                            &enriched_evidence,
                            None,
                        )?
                    } else if arm_choice == 1 {
                        arxiv_proposer.propose(
                            "arxiv_ratchet",
                            &label,
                            &base_tree,
                            &enriched_evidence,
                            None,
                        )?
                    } else if let Some(ref url) = req.ollama_endpoint {
                        let ol = OllamaLocalProposer::new(
                            url.clone(),
                            spec.clone(),
                            budget_spec.max_stage_generation_ms,
                        );
                        let res = ol
                            .propose_async(
                                "ollama_local",
                                &label,
                                &base_tree,
                                &enriched_evidence,
                                None,
                                ledger.remaining_wall_ms(),
                            )
                            .await;
                        if res.execution_failed || res.fell_back {
                            // Explicit fail-closed recovery via deterministic AST proposer rather than fake Ollama success
                            ast_proposer.propose(
                                "ast_fallback_after_ollama_fail_closed",
                                &label,
                                &base_tree,
                                &enriched_evidence,
                                None,
                            )?
                        } else {
                            res
                        }
                    } else {
                        ast_proposer.propose(
                            "ast_mutator",
                            &label,
                            &base_tree,
                            &enriched_evidence,
                            None,
                        )?
                    };

                    p_guard.commit(stage.tokens_used, stage.cost_micro_usd);
                    if !stage.kept_base && !stage.execution_failed {
                        proposed_trees.push((label, arm_choice, stage.tree));
                    }
                }

                // Probe surviving proposals under Plane 3 executor (up to R = 4k)
                for (label, arm_idx, tree) in proposed_trees {
                    if let Ok(cand) = self.probe_executor.probe_candidate(
                        ProbeContext {
                            spec: &spec,
                            task_id: &req.task_id,
                            run_id: &req.run_id,
                            label: &label,
                        },
                        &tree,
                        n_trials,
                        &ledger,
                    ) {
                        let reward = if cand.probe_verdict.passed_zero_fp_gate() {
                            0.95
                        } else if cand.probe_verdict.false_positives > 0 {
                            -1.0
                        } else {
                            0.2
                        };
                        recorded_trajectories.push(ReplayTrajectoryRecord {
                            episode_id: format!("{}-{}", req.run_id, label),
                            seed: req.k as u64 + (arm_idx as u64),
                            arm_index: arm_idx,
                            group_id: req.run_id.clone(),
                            prompt_text: enriched_evidence.clone(),
                            response_text: format!(
                                "candidate={} bytes={}",
                                label, cand.total_bytes
                            ),
                            raw_reward: reward,
                            token_len: cand.ast_token_count,
                            false_positives: cand.probe_verdict.false_positives,
                            airlock_violation: false,
                            is_validation: arm_idx % 2 == 1,
                        });
                        candidates.push(cand);
                    }
                }

                // Optional composition stage merging the minimal verified winner + ratchet candidate
                if candidates.iter().filter(|c| c.label != "base").count() >= 2 {
                    if let Ok(comp_guard) = ledger.try_reserve_proposer_step(150, 0) {
                        let best_mut = candidates
                            .iter()
                            .filter(|c| c.label != "base" && c.probe_verdict.false_positives == 0)
                            .min_by_key(|c| c.ast_token_count)
                            .cloned();
                        if let Some(best_c) = best_mut {
                            let comp_stage = ast_proposer.propose(
                                "compose_agg",
                                "agg_composed",
                                &best_c.tree,
                                &enriched_evidence,
                                Some("preserve zero false positives"),
                            )?;
                            comp_guard.commit(comp_stage.tokens_used, 0);
                            if !comp_stage.kept_base {
                                if let Ok(comp_cand) = self.probe_executor.probe_candidate(
                                    ProbeContext {
                                        spec: &spec,
                                        task_id: &req.task_id,
                                        run_id: &req.run_id,
                                        label: "agg_composed",
                                    },
                                    &comp_stage.tree,
                                    n_trials,
                                    &ledger,
                                ) {
                                    candidates.push(comp_cand);
                                }
                            }
                        }
                    }
                }
            }
            HarnessMode::SequentialSeq => {
                let mut current_tree = base_tree.clone();
                let mut feedback: Option<String> = None;

                for step in 0..k {
                    let Ok(p_guard) = ledger.try_reserve_proposer_step(180, 0) else {
                        break;
                    };
                    let arm = bandit.select_arm();
                    let label = format!("seq_step_{}", step);

                    let stage = if arm == 1 {
                        arxiv_proposer.propose(
                            "seq_arxiv",
                            &label,
                            &current_tree,
                            &enriched_evidence,
                            feedback.as_deref(),
                        )?
                    } else {
                        ast_proposer.propose(
                            "seq_ast",
                            &label,
                            &current_tree,
                            &enriched_evidence,
                            feedback.as_deref(),
                        )?
                    };
                    p_guard.commit(stage.tokens_used, 0);

                    if stage.kept_base || stage.execution_failed {
                        bandit.record_outcome(arm, 0.0, false);
                        continue;
                    }

                    match self.probe_executor.probe_candidate(
                        ProbeContext {
                            spec: &spec,
                            task_id: &req.task_id,
                            run_id: &req.run_id,
                            label: &label,
                        },
                        &stage.tree,
                        n_trials,
                        &ledger,
                    ) {
                        Ok(cand) => {
                            let ok = cand.probe_verdict.passed_zero_fp_gate();
                            let reward = if ok { 0.96 } else { 0.1 };
                            bandit.record_outcome(
                                arm,
                                reward,
                                cand.probe_verdict.false_positives > 0,
                            );
                            recorded_trajectories.push(ReplayTrajectoryRecord {
                                episode_id: format!("{}-{}", req.run_id, label),
                                seed: step as u64,
                                arm_index: arm,
                                group_id: req.run_id.clone(),
                                prompt_text: enriched_evidence.clone(),
                                response_text: format!("seq={} bytes={}", label, cand.total_bytes),
                                raw_reward: reward,
                                token_len: cand.ast_token_count,
                                false_positives: cand.probe_verdict.false_positives,
                                airlock_violation: false,
                                is_validation: step + 1 == k,
                            });
                            if cand.probe_verdict.false_positives > 0 {
                                feedback = Some(format!(
                                    "step {} caused false_positives={}; tighten conditions",
                                    step, cand.probe_verdict.false_positives
                                ));
                            } else if !ok {
                                feedback =
                                    Some("increase fail_to_pass coverage cleanly".to_string());
                            } else {
                                current_tree = cand.tree.clone();
                                feedback = Some(
                                    "preserve strict zero-FP parity and minimize AST".to_string(),
                                );
                            }
                            candidates.push(cand);
                        }
                        Err(_) => {
                            bandit.record_outcome(arm, 0.0, true);
                            break;
                        }
                    }
                }
            }
        }

        // 3. Two-Stage Blind Selection over `FinalsAndBase`
        let selection = BlindCandidateSelector::select(
            PoolPolicy::FinalsAndBase,
            &candidates,
            Some(&SurgicalMinimalityTieBreaker),
        );

        let chosen_label = selection
            .chosen_label
            .clone()
            .unwrap_or_else(|| "base".to_string());
        let winner_cand = candidates.iter().find(|c| c.label == chosen_label).cloned();
        let winning_tree = winner_cand
            .as_ref()
            .map(|c| c.tree.clone())
            .unwrap_or(base_tree);

        let epistemic_state = selection.justification.epistemic_state;
        let promoted =
            !selection.abstained_to_base && epistemic_state == EpistemicState::ProvenRuntime;

        ledger.mark_finished(selection.ok);
        let budget = ledger.snapshot();

        // 4. Optional Dream-RSI training update from recorded trajectory pool
        if let Some(opt) = dream_opt {
            if !recorded_trajectories.is_empty() {
                let _ = opt.train_generation(&recorded_trajectories);
            }
        }

        // 5. Commit verified winner to RFC 6962 `MerkleAuditLog` and airgapped Experience Library
        let mut merkle_root_hex = None;
        let mut merkle_leaf = None;
        if let (Some(log), Some(win)) = (merkle_log, &winner_cand) {
            if promoted {
                let serialized = serde_json::to_vec(&win.tree).unwrap_or_default();
                let leaf = log.append_containment_leaf(
                    req.run_id.clone(),
                    format!("{}:{}", req.task_id, chosen_label),
                    &serialized,
                    win.probe_verdict.reproducibility,
                    epistemic_state,
                );
                merkle_root_hex = Some(log.merkle_root_hex());
                merkle_leaf = Some(leaf);
            }
        }

        if let Some(lib) = experience_lib {
            if promoted {
                let _ = lib.record_verified_entry(
                    format!("{}_{}", req.task_id, req.run_id),
                    format!("Harness2 {} win for {}", req.mode.as_str(), req.task_id),
                    format!(
                        "Evidence query: {}",
                        req.evidence_markdown.chars().take(120).collect::<String>()
                    ),
                    format!("Chosen candidate '{}' verified n>=3 zero-FP", chosen_label),
                    vec![req.task_id.clone(), req.domain.as_str().to_string()],
                    true,
                    epistemic_state,
                );
            }
        }

        let summary = HarnessRunSummary {
            run_id: req.run_id,
            task_id: req.task_id,
            mode: req.mode,
            domain: req.domain,
            k,
            rollout_count_r: budget.rollouts_used,
            proposer_count_p: budget.proposers_used,
            abstained_to_base: selection.abstained_to_base,
            promoted,
            epistemic_state,
            merkle_root_hex,
        };

        Ok(RecursiveHarnessOutcome {
            summary,
            selection,
            winning_tree,
            budget,
            retrieved_experience_ids,
            merkle_leaf,
            recorded_trajectories,
        })
    }
}

/// Persists `ModeDomainExperienceLibrary` cleanly under runtime `data/experience_lib/`.
pub fn save_harness_experience_atomic(
    lib: &ModeDomainExperienceLibrary,
    base_dir: &Path,
) -> KillSwitchResult<()> {
    let _ = lib.save_atomic(base_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_recursive_harness_agg_and_seq_promote_proven_ebpf_rule_and_log_merkle() {
        let engine = RecursiveHarnessEngine::new();
        let dir = tempfile::tempdir().expect("tempdir");

        let mut lib = ModeDomainExperienceLibrary::new(
            HarnessMode::ParallelAgg,
            SecurityDomain::YaraEdrRules,
        );
        let mut log = MerkleAuditLog::new();
        let mut opt =
            DreamContainmentOptimizer::new(vec!["ast".into(), "arxiv".into(), "ollama".into()]);

        // Test ParallelAgg with offline Ollama URL -> fails closed on Ollama, converges via deterministic AST/Arxiv
        let agg_out = engine
            .execute(
                RecursiveHarnessRequest {
                    run_id: "run-agg-1".to_string(),
                    task_id: "ks-ebpf-0001".to_string(),
                    mode: HarnessMode::ParallelAgg,
                    domain: SecurityDomain::YaraEdrRules,
                    k: 2,
                    base_tree: ArtifactTree::new(),
                    evidence_markdown:
                        "Detect eBPF container escape opening /proc/1/ns via BPF_PROG_TYPE"
                            .to_string(),
                    ollama_endpoint: Some("http://127.0.0.1:59999".to_string()),
                    n_trials: 3,
                },
                Some(&mut lib),
                Some(&mut log),
                Some(&mut opt),
            )
            .await
            .expect("agg execute");

        assert!(agg_out.summary.promoted);
        assert!(!agg_out.summary.abstained_to_base);
        assert_eq!(
            agg_out.summary.epistemic_state,
            EpistemicState::ProvenRuntime
        );
        assert!(agg_out.summary.merkle_root_hex.is_some());
        assert_eq!(log.tree_size(), 1);
        assert!(agg_out.budget.rollouts_used <= agg_out.budget.rollout_limit);
        assert!(agg_out.budget.proposers_used <= agg_out.budget.proposer_limit);
        lib.save_atomic(dir.path()).expect("save experience lib");

        // Test SequentialSeq picking up experience from `lib`
        let seq_out = engine
            .execute(
                RecursiveHarnessRequest {
                    run_id: "run-seq-1".to_string(),
                    task_id: "ks-ebpf-0001".to_string(),
                    mode: HarnessMode::SequentialSeq,
                    domain: SecurityDomain::YaraEdrRules,
                    k: 2,
                    base_tree: ArtifactTree::new(),
                    evidence_markdown: "eBPF container escape detection".to_string(),
                    ollama_endpoint: None,
                    n_trials: 3,
                },
                Some(&mut lib),
                Some(&mut log),
                None,
            )
            .await
            .expect("seq execute");

        assert!(seq_out.summary.promoted);
        assert!(!seq_out.retrieved_experience_ids.is_empty());
        assert_eq!(log.tree_size(), 2);
    }

    #[tokio::test]
    async fn test_recursive_harness_abstains_to_base_on_unmatched_evidence() {
        let engine = RecursiveHarnessEngine::new();
        let mut base = ArtifactTree::new();
        base.insert(
            "rules/safe_base.yar",
            "rule safe_base {\n  strings:\n    $a = \"__NO_MATCH__\"\n  condition:\n    $a\n}\n",
        );

        let out = engine
            .execute(
                RecursiveHarnessRequest {
                    run_id: "run-abstain".to_string(),
                    task_id: "ks-ebpf-0001".to_string(),
                    mode: HarnessMode::ParallelAgg,
                    domain: SecurityDomain::YaraEdrRules,
                    k: 1,
                    base_tree: base,
                    evidence_markdown: "completely unrelated benign note with no ebpf indicators"
                        .to_string(),
                    ollama_endpoint: None,
                    n_trials: 3,
                },
                None,
                None,
                None,
            )
            .await
            .expect("abstain run");

        // All synthesized candidates miss ks-ebpf-0001 fail_to_pass -> BlindCandidateSelector abstains cleanly to base
        assert!(out.summary.abstained_to_base);
        assert!(!out.summary.promoted);
        assert_eq!(out.selection.chosen_label.as_deref(), Some("base"));
    }
}
