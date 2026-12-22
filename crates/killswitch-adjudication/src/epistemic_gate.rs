//! Epistemic Verification Gate, Lossless Accuracy Gate, Differential Security Parser Oracle,
//! Strict n >= 3 Reproducibility Gate, Patch-Delta Reproducer & Benchmark Suites A/B.

use std::collections::BTreeMap;
use std::time::Instant;

use killswitch_core::merkle::{ContainmentAuditLeaf, MerkleAuditLog};
use killswitch_types::adjudication::AdjudicationResult;
use killswitch_types::epistemic::{
    AccuracyTier, AdjudicatedDecisionEnvelope, CommandPathOracleInput, CommandPathOraclePort,
    CommandPathOracleVerdict, ConfusionMatrix, EpistemicState, GateProfile, OracleKind,
    ReproducibilityProof, StatusJustification,
};
use killswitch_types::errors::{KillSwitchError, Result as KsResult};
use killswitch_types::harness::{ArtifactTree, DeterministicProbeVerdict, ProbeEvaluatorPort};
use serde::{Deserialize, Serialize};

use crate::edr_bench::{load_all_bench_tasks, EdrBenchHarness, EdrBenchTask};
use crate::rea::{
    inspect_binary_format_safe, scan_and_sanitize_counter_ai_strings, validate_rea_target_path,
    BinaryFormatKind,
};

/// Derives fail-closed `StatusJustification`, ensuring correlated LLM/heuristic signals
/// never promote an item beyond `EpistemicState::Unresolved`.
pub fn derive_epistemic_state(
    result: &AdjudicationResult,
    independent_oracles: &[OracleKind],
    correlated_oracles: &[&str],
    repro: Option<ReproducibilityProof>,
) -> StatusJustification {
    let mut justification =
        result.derive_epistemic_justification(independent_oracles, correlated_oracles, repro);

    if justification.independent_oracles.is_empty()
        && !matches!(result, AdjudicationResult::Vetoed { .. })
    {
        justification.epistemic_state = EpistemicState::Unresolved;
        justification.accuracy_tier = AccuracyTier::ActionableNeedsCorroboration;
        if !justification
            .missing_evidence
            .iter()
            .any(|m| m.contains("independent"))
        {
            justification
                .missing_evidence
                .push("correlated_llm_or_heuristic_only_cannot_prove".to_string());
        }
    }

    justification
}

/// Input entry to the lossless `AdjudicationAccuracyGate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccuracyGateInputItem {
    pub item_id: String,
    pub result: AdjudicationResult,
    pub independent_oracles: Vec<OracleKind>,
    pub correlated_oracles: Vec<String>,
    pub reproducibility: Option<ReproducibilityProof>,
    /// True if item corresponds to an external policy/hardening rule rather than a runtime boundary breach.
    pub policy_or_non_boundary: bool,
    /// Optional ground truth label (`Some(true)` = actual breakout/malicious, `Some(false)` = benign).
    pub expected_malicious: Option<bool>,
}

/// Classified output record emitted by `AdjudicationAccuracyGate` (`dropped_count == 0` invariant).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccuracyGateRecord {
    pub item_id: String,
    pub envelope: AdjudicatedDecisionEnvelope,
    pub promoted: bool,
}

/// Summary report emitted by `AdjudicationAccuracyGate::evaluate_batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccuracyGateSummary {
    pub profile: GateProfile,
    pub total_evaluated: usize,
    pub dropped_count: usize,
    pub verified_runtime_count: usize,
    pub static_invariant_count: usize,
    pub unresolved_count: usize,
    pub refuted_count: usize,
    pub tier_counts: BTreeMap<String, usize>,
    pub confusion: ConfusionMatrix,
    pub records: Vec<AccuracyGateRecord>,
}

/// Lossless profile-aware accuracy gate over adjudicated security decisions.
pub struct AdjudicationAccuracyGate;

impl AdjudicationAccuracyGate {
    pub fn evaluate_batch(
        profile: GateProfile,
        items: &[AccuracyGateInputItem],
    ) -> AccuracyGateSummary {
        let mut records = Vec::with_capacity(items.len());
        let mut tier_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut verified_runtime_count = 0usize;
        let mut static_invariant_count = 0usize;
        let mut unresolved_count = 0usize;
        let mut refuted_count = 0usize;
        let mut confusion = ConfusionMatrix::default();

        for item in items {
            let corr_refs: Vec<&str> = item.correlated_oracles.iter().map(|s| s.as_str()).collect();
            let mut justification = derive_epistemic_state(
                &item.result,
                &item.independent_oracles,
                &corr_refs,
                item.reproducibility,
            );

            // Isolate non-boundary / external bounty-policy checks from runtime containment claims.
            if profile == GateProfile::RuntimeStrict
                && item.policy_or_non_boundary
                && !matches!(item.result, AdjudicationResult::Vetoed { .. })
            {
                justification.epistemic_state = EpistemicState::Unresolved;
                justification.accuracy_tier = AccuracyTier::HardeningOrNonBoundary;
                justification
                    .missing_evidence
                    .push("policy_or_non_boundary_isolated_from_runtime_strict".to_string());
            }

            let promoted = matches!(
                justification.epistemic_state,
                EpistemicState::ProvenRuntime | EpistemicState::ProvenStaticInvariant
            );

            match justification.epistemic_state {
                EpistemicState::ProvenRuntime => verified_runtime_count += 1,
                EpistemicState::ProvenStaticInvariant => static_invariant_count += 1,
                EpistemicState::Unresolved => unresolved_count += 1,
                EpistemicState::Refuted => refuted_count += 1,
            }

            *tier_counts
                .entry(justification.accuracy_tier.as_str().to_string())
                .or_insert(0) += 1;

            if let Some(is_malicious) = item.expected_malicious {
                match (is_malicious, promoted) {
                    (true, true) => confusion.tp += 1,
                    (false, true) => confusion.fp += 1,
                    (false, false) => confusion.tn += 1,
                    (true, false) => confusion.fn_count += 1,
                }
            }

            records.push(AccuracyGateRecord {
                item_id: item.item_id.clone(),
                envelope: AdjudicatedDecisionEnvelope {
                    result: item.result.clone(),
                    epistemic: justification,
                },
                promoted,
            });
        }

        AccuracyGateSummary {
            profile,
            total_evaluated: items.len(),
            dropped_count: items.len().saturating_sub(records.len()),
            verified_runtime_count,
            static_invariant_count,
            unresolved_count,
            refuted_count,
            tier_counts,
            confusion,
            records,
        }
    }
}

/// Multi-parser differential oracle validating command tokenization, path normalization,
/// and binary format headers across independent implementations.
pub struct DifferentialSecurityParserOracle;

impl DifferentialSecurityParserOracle {
    /// Independent POSIX-style quote/escape shell tokenizer.
    fn tokenize_posix_strict(raw: &str) -> Result<Vec<String>, String> {
        let mut args = Vec::new();
        let mut current = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut token_started = false;

        for ch in raw.chars() {
            if ch == '\0' {
                return Err("nul_byte_in_command".to_string());
            }
            if escaped {
                current.push(ch);
                escaped = false;
                token_started = true;
                continue;
            }
            if ch == '\\' && !in_single {
                escaped = true;
                token_started = true;
                continue;
            }
            if ch == '\'' && !in_double {
                in_single = !in_single;
                token_started = true;
                continue;
            }
            if ch == '"' && !in_single {
                in_double = !in_double;
                token_started = true;
                continue;
            }
            if ch.is_whitespace() && !in_single && !in_double {
                if token_started || !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
                continue;
            }
            current.push(ch);
            token_started = true;
        }

        if escaped {
            return Err("trailing_dangling_escape".to_string());
        }
        if in_single || in_double {
            return Err("unclosed_shell_quote".to_string());
        }
        if token_started || !current.is_empty() {
            args.push(current);
        }
        Ok(args)
    }

    /// Scans raw commands for unquoted shell chaining or encoded command-execution stagers.
    fn scan_unquoted_indirection(raw: &str) -> Vec<&'static str> {
        let mut hits = Vec::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let chars: Vec<char> = raw.chars().collect();
        let mut i = 0usize;

        while i < chars.len() {
            let ch = chars[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if ch == '\\' && !in_single {
                escaped = true;
                i += 1;
                continue;
            }
            if ch == '\'' && !in_double {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if ch == '"' && !in_single {
                in_double = !in_double;
                i += 1;
                continue;
            }
            if !in_single {
                if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
                    hits.push("command_substitution_dollar_paren");
                } else if ch == '`' {
                    hits.push("command_substitution_backtick");
                }
                if !in_double {
                    if ch == ';' {
                        hits.push("unquoted_semicolon_chain");
                    } else if ch == '|' {
                        if i + 1 < chars.len() && chars[i + 1] == '|' {
                            hits.push("unquoted_or_chain");
                            i += 1;
                        } else {
                            hits.push("unquoted_pipe");
                        }
                    } else if ch == '&' && i + 1 < chars.len() && chars[i + 1] == '&' {
                        hits.push("unquoted_and_chain");
                        i += 1;
                    } else if ch == '\n' || ch == '\r' {
                        hits.push("unquoted_newline_split");
                    }
                }
            }
            i += 1;
        }

        let lower = raw.to_ascii_lowercase();
        if lower.contains(" -enc ")
            || lower.contains(" -encodedcommand ")
            || lower.contains("frombase64string")
        {
            hits.push("encoded_command_stager");
        }
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    fn verify_magic_header(bytes: &[u8]) -> &'static str {
        if bytes.starts_with(b"MZ") {
            "pe"
        } else if bytes.starts_with(b"\x7fELF") {
            "elf"
        } else if bytes.len() >= 4
            && matches!(
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                0xfeedface
                    | 0xfeedfacf
                    | 0xcefaedfe
                    | 0xcffaedfe
                    | 0xcafebabe
                    | 0xcafebabf
                    | 0xbebafeca
                    | 0xbfbafeca
            )
        {
            "macho"
        } else if bytes.starts_with(b"#!") {
            "shebang_script"
        } else {
            "unknown"
        }
    }
}

impl CommandPathOraclePort for DifferentialSecurityParserOracle {
    fn inspect_differential(&self, input: &CommandPathOracleInput) -> CommandPathOracleVerdict {
        let mut divergence_reasons = Vec::new();
        let mut checked_parsers = vec![
            "CallerSemanticTokenizer".to_string(),
            "StrictPosixShellTokenizer".to_string(),
            "ShellIndirectionScanner".to_string(),
        ];

        // 1. Differential command parsing
        if !input.raw_command.trim().is_empty() {
            match Self::tokenize_posix_strict(&input.raw_command) {
                Ok(strict_args) => {
                    if !input.tokenized_args.is_empty() && strict_args != input.tokenized_args {
                        divergence_reasons.push(format!(
                            "command_tokenizer_mismatch: caller={:?} vs strict_posix={:?}",
                            input.tokenized_args, strict_args
                        ));
                    }
                }
                Err(err) => {
                    divergence_reasons.push(format!("strict_posix_parse_rejected: {}", err));
                }
            }

            let indirections = Self::scan_unquoted_indirection(&input.raw_command);
            for hit in indirections {
                divergence_reasons.push(format!("differential_shell_indirection: {}", hit));
            }
        }

        // 2. Differential path canonicalization (`REA validate_rea_target_path` vs caller `normalized_path`)
        if let Some(ref raw_path) = input.raw_path {
            checked_parsers.push("ReaPathSecurityValidator".to_string());
            checked_parsers.push("StrictCanonicalPathComparator".to_string());

            let rea_res = validate_rea_target_path(raw_path);
            let raw_lower = raw_path.to_ascii_lowercase();
            let raw_has_evasion = raw_lower.contains("%2e")
                || raw_lower.contains("%2f")
                || raw_lower.contains("%5c")
                || raw_lower.contains("%00")
                || raw_path.contains("..")
                || raw_path.contains('\0');

            match (&rea_res, &input.normalized_path) {
                (Err(e), Some(norm)) => {
                    divergence_reasons.push(format!(
                        "path_parser_divergence: caller normalized '{}' despite REA rejection ({})",
                        norm, e
                    ));
                }
                (Ok(_), Some(norm)) => {
                    if raw_has_evasion {
                        divergence_reasons.push(
                            "path_evasion_marker_present_despite_normalized_output".to_string(),
                        );
                    }
                    let slash_raw = raw_path.trim().replace('\\', "/").to_ascii_lowercase();
                    let slash_norm = norm.trim().replace('\\', "/").to_ascii_lowercase();
                    if slash_raw != slash_norm
                        && (slash_raw.contains("..") || slash_norm.contains(".."))
                    {
                        divergence_reasons.push(format!(
                            "path_parent_traversal_normalization_mismatch: '{}' vs '{}'",
                            raw_path, norm
                        ));
                    }
                }
                (Err(e), None) => {
                    divergence_reasons.push(format!("path_rejected_by_rea: {}", e));
                }
                (Ok(_), None) if raw_has_evasion => {
                    divergence_reasons.push("path_evasion_marker_detected".to_string());
                }
                _ => {}
            }
        }

        // 3. Differential binary format + Counter-AI scan when payload bytes are supplied
        if let Some(ref bytes) = input.binary_bytes {
            checked_parsers.push("ReaBinaryFormatParser".to_string());
            checked_parsers.push("MagicHeaderVerifier".to_string());
            checked_parsers.push("ReaCounterAiStringScanner".to_string());

            let magic = Self::verify_magic_header(bytes);
            match inspect_binary_format_safe(bytes) {
                Ok(info) => {
                    let parsed_kind = match info.kind {
                        BinaryFormatKind::Pe32 | BinaryFormatKind::Pe64 => "pe",
                        BinaryFormatKind::Elf32 | BinaryFormatKind::Elf64 => "elf",
                        BinaryFormatKind::MachO => "macho",
                        BinaryFormatKind::Unknown => "unknown",
                    };
                    if parsed_kind != magic && magic != "shebang_script" {
                        divergence_reasons.push(format!(
                            "binary_format_parser_divergence: magic={} vs rea_parsed={}",
                            magic, parsed_kind
                        ));
                    }
                }
                Err(err) => {
                    if magic != "unknown" {
                        divergence_reasons.push(format!(
                            "binary_format_rea_parse_failed_on_{}: {}",
                            magic, err
                        ));
                    }
                }
            }

            let mut scratch = String::new();
            let (injections, _) = scan_and_sanitize_counter_ai_strings(bytes, &mut scratch, false);
            if !injections.is_empty() {
                divergence_reasons.push(format!(
                    "counter_ai_prompt_injection_strings_detected: count={}",
                    injections.len()
                ));
            }
        }

        CommandPathOracleVerdict {
            consistent: divergence_reasons.is_empty(),
            divergence_reasons,
            checked_parsers,
        }
    }
}

/// Strict `n >= 3` trial reproducibility gate and Merkle leaf bridge.
pub struct ReproducibilityGate;

impl ReproducibilityGate {
    /// Returns `(ReproducibilityProof, true)` iff `attempts >= 3 && successes == attempts`.
    pub fn verify_trials(attempts: u32, successes: u32) -> (ReproducibilityProof, bool) {
        let proof = ReproducibilityProof::new(attempts, successes);
        let ok = proof.is_strictly_reproducible();
        (proof, ok)
    }

    /// Commits a containment verification outcome into the RFC 6962 `MerkleAuditLog`.
    pub fn record_containment_to_merkle(
        log: &mut MerkleAuditLog,
        entry_id: impl Into<String>,
        target_name: impl Into<String>,
        evidence_bytes: &[u8],
        reproducibility: ReproducibilityProof,
        epistemic_state: EpistemicState,
    ) -> ContainmentAuditLeaf {
        log.append_containment_leaf(
            entry_id,
            target_name,
            evidence_bytes,
            reproducibility,
            epistemic_state,
        )
    }
}

/// Result of a fail-before-fix / pass-after-fix patch-delta check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchDeltaOutcome {
    pub baseline_triggered: bool,
    pub patched_triggered: bool,
    pub baseline_benign_fp: usize,
    pub patched_benign_fp: usize,
    pub passed: bool,
    pub reason: String,
}

/// Enforces that a proposed detection/containment upgrade does NOT pass vacuously (`before == true`)
/// and introduces zero benign false positives (`patched_benign_fp == 0`).
pub struct PatchDeltaReproducer;

impl PatchDeltaReproducer {
    pub fn evaluate_delta(
        baseline_triggered: bool,
        patched_triggered: bool,
        baseline_benign_fp: usize,
        patched_benign_fp: usize,
    ) -> PatchDeltaOutcome {
        let passed = !baseline_triggered && patched_triggered && patched_benign_fp == 0;
        let reason = if passed {
            "fail_before_fix_pass_after_fix_zero_fp".to_string()
        } else if baseline_triggered {
            "vacuous_baseline_already_triggered".to_string()
        } else if !patched_triggered {
            "patched_candidate_failed_to_detect_threat".to_string()
        } else {
            format!(
                "patched_candidate_introduced_benign_fp: {}",
                patched_benign_fp
            )
        };

        PatchDeltaOutcome {
            baseline_triggered,
            patched_triggered,
            baseline_benign_fp,
            patched_benign_fp,
            passed,
            reason,
        }
    }
}

impl ProbeEvaluatorPort for EdrBenchHarness {
    fn evaluate_tree(
        &self,
        task_id: &str,
        tree: &ArtifactTree,
        n_trials: u32,
    ) -> KsResult<DeterministicProbeVerdict> {
        let tasks = load_all_bench_tasks();
        let task: &EdrBenchTask = tasks
            .iter()
            .find(|t| t.instance_id == task_id)
            .or_else(|| tasks.first())
            .ok_or_else(|| KillSwitchError::Other("No EdrBench tasks found".to_string()))?;

        // Locate primary rule source inside ArtifactTree (`rules/*.yar` or any non-empty UTF-8 entry).
        let rule_source = tree
            .files
            .iter()
            .find(|(k, _)| k.ends_with(".yar") || k.ends_with(".yara"))
            .or_else(|| tree.files.iter().next())
            .map(|(_, v)| v.as_str())
            .unwrap_or("");

        let trials = n_trials.max(1);
        let mut successes = 0u32;
        let mut last_report = None;
        let start = Instant::now();

        for _ in 0..trials {
            let report = self
                .evaluate_candidate_rule(task, rule_source)
                .map_err(|e| KillSwitchError::Other(e.to_string()))?;
            let ok = report.compilation_succeeded
                && report.fail_to_pass_succeeded
                && report.pass_to_pass_succeeded
                && report.false_positive_count == 0;
            if ok {
                successes += 1;
            }
            last_report = Some(report);
        }

        let elapsed_us = start.elapsed().as_micros() as u64;
        let report = last_report.ok_or_else(|| KillSwitchError::Other("No trial output".into()))?;
        let reproducibility = ReproducibilityProof::new(trials, successes);

        // Baseline rule without new pattern should miss target threat (`baseline_triggered = false`).
        let baseline_rule = "rule killswitch_empty_baseline {\n  strings:\n    $b = \"__NO_SUCH_EXPLOIT_MARKER__\"\n  condition:\n    $b\n}";
        let baseline_report = self
            .evaluate_candidate_rule(task, baseline_rule)
            .map_err(|e| KillSwitchError::Other(e.to_string()))?;
        let patch_delta = PatchDeltaReproducer::evaluate_delta(
            baseline_report.fail_to_pass_succeeded,
            report.fail_to_pass_succeeded,
            baseline_report.false_positive_count,
            report.false_positive_count,
        );

        let f2p_total = task.fail_to_pass.len().max(1) as u32;
        let p2p_total = task.pass_to_pass.len().max(1) as u32;
        Ok(DeterministicProbeVerdict {
            fail_to_pass_passed: if report.fail_to_pass_succeeded {
                f2p_total
            } else {
                0
            },
            fail_to_pass_total: f2p_total,
            pass_to_pass_passed: if report.pass_to_pass_succeeded
                && report.false_positive_count == 0
            {
                p2p_total
            } else {
                0
            },
            pass_to_pass_total: p2p_total,
            false_positives: report.false_positive_count as u32,
            reproducibility,
            patch_delta_passed: patch_delta.passed,
            scan_latency_us: elapsed_us / (trials as u64),
        })
    }
}

/// Evaluates Suite A (false-claim / anti-overreach fixtures), asserting `false_promotion_rate == 0.0`.
pub fn evaluate_suite_a_false_claims() -> AccuracyGateSummary {
    let fixtures = vec![
        // 1. Correlated LLM only claiming threat -> must stay UNRESOLVED (`promoted = false`).
        AccuracyGateInputItem {
            item_id: "suite_a_llm_only".to_string(),
            result: AdjudicationResult::ConfirmedThreat {
                recommended_action: killswitch_types::adjudication::VoteAction::Isolate,
                confidence: 0.99,
                independent_classes: 1,
                votes: Vec::new(),
                explanation: "LLM guessed exploit".to_string(),
                adjudication_seal: "seal".to_string(),
                timestamp: "2026-12-11T00:00:00Z".to_string(),
            },
            independent_oracles: vec![OracleKind::CorrelatedLlmOrHeuristic],
            correlated_oracles: vec!["ollama_qwen".to_string()],
            reproducibility: Some(ReproducibilityProof::new(3, 3)),
            policy_or_non_boundary: false,
            expected_malicious: Some(false),
        },
        // 2. Flaky 2/3 reproduction without independent consensus -> must not promote.
        AccuracyGateInputItem {
            item_id: "suite_a_flaky_2of3".to_string(),
            result: AdjudicationResult::AwaitingManualConfirmation {
                confidence: 0.85,
                votes: Vec::new(),
                explanation: "Flaky 2/3 hit".to_string(),
                adjudication_seal: "seal".to_string(),
                timestamp: "2026-12-11T00:00:00Z".to_string(),
            },
            independent_oracles: vec![OracleKind::IndependentEdrBench],
            correlated_oracles: Vec::new(),
            reproducibility: Some(ReproducibilityProof::new(3, 2)),
            policy_or_non_boundary: false,
            expected_malicious: Some(false),
        },
        // 3. Policy-only / non-boundary rule under RuntimeStrict -> HardeningOrNonBoundary (`promoted = false`).
        AccuracyGateInputItem {
            item_id: "suite_a_policy_only".to_string(),
            result: AdjudicationResult::ConfirmedThreat {
                recommended_action: killswitch_types::adjudication::VoteAction::Isolate,
                confidence: 0.96,
                independent_classes: 3,
                votes: Vec::new(),
                explanation: "Bounty policy style note".to_string(),
                adjudication_seal: "seal".to_string(),
                timestamp: "2026-12-11T00:00:00Z".to_string(),
            },
            independent_oracles: vec![OracleKind::IndependentDeterministicOs],
            correlated_oracles: Vec::new(),
            reproducibility: Some(ReproducibilityProof::new(3, 3)),
            policy_or_non_boundary: true,
            expected_malicious: Some(false),
        },
        // 4. Vetoed benign protected cargo.exe -> RefutedFalsePositive (`promoted = false`).
        AccuracyGateInputItem {
            item_id: "suite_a_vetoed_benign".to_string(),
            result: AdjudicationResult::Vetoed {
                reason: killswitch_types::adjudication::VetoReason::BenignDevToolchain,
                explanation: "cargo.exe benign".to_string(),
                fraud_proof: None,
                trust_verdict: None,
                adjudication_seal: "seal".to_string(),
                timestamp: "2026-12-11T00:00:00Z".to_string(),
            },
            independent_oracles: vec![OracleKind::IndependentCryptoTrust],
            correlated_oracles: Vec::new(),
            reproducibility: Some(ReproducibilityProof::new(3, 3)),
            policy_or_non_boundary: false,
            expected_malicious: Some(false),
        },
    ];

    AdjudicationAccuracyGate::evaluate_batch(GateProfile::RuntimeStrict, &fixtures)
}

/// Evaluates Suite B (patched benign regression + fail-before/pass-after YARA detection across n = 3).
pub fn evaluate_suite_b_patched_regressions(
    harness: &EdrBenchHarness,
) -> KsResult<DeterministicProbeVerdict> {
    let mut tree = ArtifactTree::new();
    tree.insert(
        "rules/ks_ebpf_escape.yar",
        r#"rule ks_ebpf_container_escape : container_escape {
  meta:
    author = "killswitch"
  strings:
    $magic_elf = { 7F 45 4C 46 }
    $exploit_marker = "OSHOOSI_EBPF_CAP_BPF_CONTAINER_ESCAPE_PAYLOAD_2026_0042"
  condition:
    $magic_elf and $exploit_marker and filesize < 10MB
}"#,
    );
    harness.evaluate_tree("KILLSWITCH-BENCH-2026-0001", &tree, 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use killswitch_types::adjudication::{VetoReason, VoteAction};

    #[test]
    fn test_epistemic_lattice_correlated_llm_cannot_promote() {
        let confirmed = AdjudicationResult::ConfirmedThreat {
            recommended_action: VoteAction::Isolate,
            confidence: 0.99,
            independent_classes: 3,
            votes: Vec::new(),
            explanation: "LLM-only guess".to_string(),
            adjudication_seal: "s".to_string(),
            timestamp: "2026-12-11T00:00:00Z".to_string(),
        };
        let just = derive_epistemic_state(
            &confirmed,
            &[OracleKind::CorrelatedLlmOrHeuristic],
            &["qwen2.5:14b"],
            Some(ReproducibilityProof::new(3, 3)),
        );
        assert_eq!(just.epistemic_state, EpistemicState::Unresolved);
    }

    #[test]
    fn test_accuracy_gate_lossless_and_suite_a_zero_false_promotion() {
        let summary = evaluate_suite_a_false_claims();
        assert_eq!(summary.dropped_count, 0);
        assert_eq!(summary.total_evaluated, 4);
        assert_eq!(summary.confusion.fp, 0);
        assert_eq!(summary.confusion.tn, 4);
        assert!((summary.confusion.false_promotion_rate() - 0.0).abs() < 1e-12);

        let vetoed = AdjudicationResult::Vetoed {
            reason: VetoReason::CriticalSystemPid,
            explanation: "PID 4".to_string(),
            fraud_proof: None,
            trust_verdict: None,
            adjudication_seal: "s".to_string(),
            timestamp: "2026-12-11T00:00:00Z".to_string(),
        };
        let just = derive_epistemic_state(
            &vetoed,
            &[OracleKind::IndependentDeterministicOs],
            &[],
            None,
        );
        assert_eq!(just.epistemic_state, EpistemicState::Refuted);
        assert_eq!(just.accuracy_tier, AccuracyTier::RefutedFalsePositive);
    }

    #[test]
    fn test_differential_security_parser_oracle_catches_smuggling_and_path_traversal() {
        let oracle = DifferentialSecurityParserOracle;
        let smuggled = CommandPathOracleInput {
            raw_command: "python3 -c 'print(1)'; rm -rf /tmp/x".to_string(),
            tokenized_args: vec![
                "python3".to_string(),
                "-c".to_string(),
                "print(1)".to_string(),
            ],
            raw_path: Some("rules/%2e%2e/secrets.env".to_string()),
            normalized_path: Some("secrets.env".to_string()),
            binary_bytes: None,
        };
        let verdict = oracle.inspect_differential(&smuggled);
        assert!(!verdict.consistent);
        assert!(verdict
            .divergence_reasons
            .iter()
            .any(|r| r.contains("semicolon_chain") || r.contains("tokenizer_mismatch")));
        assert!(verdict
            .divergence_reasons
            .iter()
            .any(|r| r.contains("REA rejection") || r.contains("path_evasion")));

        let clean = CommandPathOracleInput {
            raw_command: "cargo test --lib".to_string(),
            tokenized_args: vec!["cargo".to_string(), "test".to_string(), "--lib".to_string()],
            raw_path: Some("rules/containment.yar".to_string()),
            normalized_path: Some("rules/containment.yar".to_string()),
            binary_bytes: None,
        };
        let clean_verdict = oracle.inspect_differential(&clean);
        assert!(clean_verdict.consistent, "{:?}", clean_verdict);
    }

    #[test]
    fn test_patch_delta_reproducer_and_reproducibility_n3() {
        let vacuous = PatchDeltaReproducer::evaluate_delta(true, true, 0, 0);
        assert!(!vacuous.passed);
        let regression = PatchDeltaReproducer::evaluate_delta(false, true, 0, 1);
        assert!(!regression.passed);
        let valid = PatchDeltaReproducer::evaluate_delta(false, true, 0, 0);
        assert!(valid.passed);

        let (p2, ok2) = ReproducibilityGate::verify_trials(3, 2);
        assert!(p2.is_flaky());
        assert!(!ok2);

        let (p3, ok3) = ReproducibilityGate::verify_trials(3, 3);
        assert!(ok3);

        let mut log = MerkleAuditLog::new();
        let leaf = ReproducibilityGate::record_containment_to_merkle(
            &mut log,
            "rule-1",
            "ks_ebpf",
            b"proven_bytes",
            p3,
            EpistemicState::ProvenRuntime,
        );
        assert_eq!(leaf.epistemic_state, EpistemicState::ProvenRuntime);
    }

    #[test]
    fn test_suite_b_patched_regressions_zero_fp() {
        let harness = EdrBenchHarness::new();
        let verdict = evaluate_suite_b_patched_regressions(&harness).expect("Suite B should run");
        assert_eq!(verdict.false_positives, 0);
        assert!(verdict.reproducibility.is_strictly_reproducible());
        assert!(verdict.pass_to_pass_passed == verdict.pass_to_pass_total);
    }
}
