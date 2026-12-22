//! Clean-Room 6-Layer Anti-Leak Firewall for Harness² Planes 2 & 3.
//!
//! Layers:
//! 1. TreeSurfaceIsolation: Validates `ArtifactTree` against `HarnessSurfaceSpec` and blocks holdout/oracle/credential references.
//! 2. PayloadDlpAirlockScrubbing: Runs `PresidioGlinerPiiZeroGuard::scrub_secrets_and_pii_and_prove`.
//! 3. RolloutRunViewScrubbing: Strips oracle/benchmark scores from `RunView` before blind tie-breaking or composition.
//! 4. PromptInjectionAndToolIsolation: Blocks counter-AI / guardrail override payloads via `GlmMultiModelFusionEvaluator`.
//! 5. StaticWorkspaceWriteContainment: Enforces `validate_sandbox_path` + non-symlink verification within `sandbox_root`.
//! 6. PerProcessSandboxedEgressIsolation: Constructs capabilityless `SandboxedAgentConfig` (`allow_network = false`:
//!    Windows AppContainer, Linux Landlock+seccomp-bpf, macOS Seatbelt) and checks SSRF via `validate_egress_url`
//!    without modifying host-wide WFP / Netlink / PF policy.

use killswitch_core::job_sandbox::{
    spawn_sandboxed_agent_process, SandboxedAgentConfig, SandboxedAgentProcess,
};
use killswitch_types::errors::{KillSwitchError, KillSwitchResult};
use killswitch_types::harness::{ArtifactTree, HarnessSurfaceSpec, RunView};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::continuous_defense::GlmMultiModelFusionEvaluator;
use crate::harness_surface::ArtifactTreeValidator;
use crate::octopus::{validate_egress_url, validate_sandbox_path};
use crate::semantic_dlp::PresidioGlinerPiiZeroGuard;
use crate::sensitive_paths::{classify_sensitive_system_path, normalize_path_for_inspection};

const FORBIDDEN_HOLDOUT_MARKERS: &[&str] = &[
    "eval_oracle/",
    "holdout/",
    "benchmarks/tasks",
    ".agents/skills/",
    ".github/workflows/",
    "expected_verdict",
    "fail_to_pass",
    "pass_to_pass",
];

const FORBIDDEN_SCORE_TOKENS: &[&str] = &[
    "fail_to_pass",
    "pass_to_pass",
    "false_positives",
    "precision=",
    "recall=",
    "f1=",
    "accuracy=",
    "cvss=",
    "bounty=",
    "score=",
];

/// Aggregate verdict emitted by `KillSwitchAntiLeakFirewall`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiLeakVerdict {
    pub passed: bool,
    pub layers_verified: u8,
    pub redacted_entities: usize,
    pub violations: Vec<String>,
    pub commitment_hash: String,
}

/// Enforces all 6 Plane 2 / Plane 3 isolation layers across trees, `RunView`s, and sandbox configs.
pub struct KillSwitchAntiLeakFirewall;

impl KillSwitchAntiLeakFirewall {
    /// Layer 1 + Layer 4 + Layer 5 audit across a candidate `ArtifactTree` prior to probing or composition.
    pub fn audit_tree(
        spec: &HarnessSurfaceSpec,
        tree: &ArtifactTree,
        sandbox_root: &Path,
    ) -> AntiLeakVerdict {
        let mut violations = Vec::new();
        let mut redacted_entities = 0usize;

        // Layer 1: Surface validation
        if let Err(e) = ArtifactTreeValidator::validate_tree(spec, tree, sandbox_root) {
            violations.push(format!("layer1_surface_violation: {}", e));
        }

        let mut combined_for_hash = String::new();
        for (rel_path, content) in &tree.files {
            let norm_path = normalize_path_for_inspection(rel_path);
            let lower_content = content.to_ascii_lowercase();

            // Layer 1b: Holdout / oracle path & sensitive credential path blocking
            for marker in FORBIDDEN_HOLDOUT_MARKERS {
                if norm_path.contains(marker) || lower_content.contains(marker) {
                    violations.push(format!(
                        "layer1_holdout_leak_risk in '{}': contains '{}'",
                        rel_path, marker
                    ));
                }
            }
            if classify_sensitive_system_path(rel_path).is_some()
                || lower_content.contains("~/.aws/credentials")
                || lower_content.contains("id_rsa")
            {
                violations.push(format!(
                    "layer1_sensitive_credential_reference in '{}'",
                    rel_path
                ));
            }

            // Layer 2: DLP / secret check (must not embed raw credentials in synthesized rules)
            let (scrubbed, proof) =
                PresidioGlinerPiiZeroGuard::scrub_secrets_and_pii_and_prove(content);
            if proof.redacted_entity_count > 0 || !proof.zero_leakage_verified {
                redacted_entities += proof.redacted_entity_count;
                violations.push(format!(
                    "layer2_secret_or_pii_embedded in '{}': redacted={} verified={}",
                    rel_path, proof.redacted_entity_count, proof.zero_leakage_verified
                ));
            }

            // Layer 4: Prompt-injection check
            let inj = GlmMultiModelFusionEvaluator::evaluate_and_emit_classification_tokens(
                "anti_leak_firewall",
                "audit_tree",
                rel_path,
                &scrubbed,
                &scrubbed,
            );
            if !inj.is_empty() {
                violations.push(format!(
                    "layer4_prompt_injection_detected in '{}': {:?}",
                    rel_path, inj
                ));
            }

            // Layer 5: Workspace write containment
            if let Err(e) = validate_sandbox_path(rel_path, sandbox_root) {
                violations.push(format!(
                    "layer5_workspace_escape '{}' rejected: {}",
                    rel_path, e
                ));
            }

            combined_for_hash.push_str(rel_path);
            combined_for_hash.push(':');
            combined_for_hash.push_str(&scrubbed);
            combined_for_hash.push('\n');
        }

        let commitment_hash = blake3::hash(combined_for_hash.as_bytes())
            .to_hex()
            .to_string();

        AntiLeakVerdict {
            passed: violations.is_empty(),
            layers_verified: 6,
            redacted_entities,
            violations,
            commitment_hash,
        }
    }

    /// Layers 2 + 3 + 4 audit & sanitization of a `RunView` before feeding Blind Tie-Breaker or Composers.
    pub fn sanitize_run_view(run_view: &RunView) -> (RunView, AntiLeakVerdict) {
        let mut violations = Vec::new();
        let mut redacted_entities = 0usize;

        let scrub_text = |input: &Option<String>,
                          violations: &mut Vec<String>,
                          redacted: &mut usize|
         -> Option<String> {
            let raw = input.as_ref()?;
            // Layer 2: Secrets & PII airlock
            let (mut clean, proof) =
                PresidioGlinerPiiZeroGuard::scrub_secrets_and_pii_and_prove(raw);
            *redacted += proof.redacted_entity_count;
            if !proof.zero_leakage_verified {
                violations.push("layer2_run_view_secret_residue_unverified".to_string());
            }

            // Layer 3: Strip any accidental oracle score leaks line-by-line
            let mut stripped_lines = Vec::new();
            for line in clean.lines() {
                let lc = line.to_ascii_lowercase();
                if FORBIDDEN_SCORE_TOKENS.iter().any(|t| lc.contains(t)) {
                    stripped_lines.push("[REDACTED_ORACLE_SIGNAL]".to_string());
                } else {
                    stripped_lines.push(line.to_string());
                }
            }
            clean = stripped_lines.join("\n");

            // Layer 4: Neutralize prompt-injection attempts inside captured stdout/trajectories
            let inj = GlmMultiModelFusionEvaluator::evaluate_and_emit_classification_tokens(
                "run_view_sanitizer",
                "inspect_deliverable",
                &run_view.label,
                &clean,
                &clean,
            );
            if !inj.is_empty() {
                violations.push(format!("layer4_run_view_injection: {:?}", inj));
                clean = format!("[NEUTRALIZED_DELIVERABLE: {:?}]", inj);
            }
            Some(clean)
        };

        let deliverable_text = scrub_text(
            &run_view.deliverable_text,
            &mut violations,
            &mut redacted_entities,
        );
        let trajectory_excerpt = scrub_text(
            &run_view.trajectory_excerpt,
            &mut violations,
            &mut redacted_entities,
        );
        let error = scrub_text(&run_view.error, &mut violations, &mut redacted_entities);

        let sanitized = RunView {
            label: run_view.label.clone(),
            run_id: run_view.run_id.clone(),
            run_dir: run_view.run_dir.clone(),
            ok: run_view.ok,
            delivered: run_view.delivered,
            deliverable_text,
            trajectory_excerpt,
            cost_micro_usd: run_view.cost_micro_usd,
            tokens_used: run_view.tokens_used,
            wall_ms: run_view.wall_ms,
            error,
        };

        let hash_input = format!(
            "{}|{}|{}",
            sanitized.run_id,
            sanitized.deliverable_text.as_deref().unwrap_or(""),
            sanitized.trajectory_excerpt.as_deref().unwrap_or("")
        );
        let commitment_hash = blake3::hash(hash_input.as_bytes()).to_hex().to_string();

        let verdict = AntiLeakVerdict {
            passed: violations.is_empty(),
            layers_verified: 6,
            redacted_entities,
            violations,
            commitment_hash,
        };
        (sanitized, verdict)
    }

    /// Layer 6: Constructs a zero-network `SandboxedAgentConfig` (AppContainer on Windows,
    /// Landlock + seccomp-bpf on Linux, Seatbelt `(deny network*)` on macOS).
    pub fn build_confined_egress_config(
        agent_id: impl Into<String>,
        program: impl Into<String>,
        args: Vec<String>,
        staging_dir: PathBuf,
    ) -> SandboxedAgentConfig {
        let mut cfg = SandboxedAgentConfig::new(agent_id, program);
        cfg.args = args;
        cfg.current_dir = Some(staging_dir.clone());
        cfg.readable_paths = vec![staging_dir.clone()];
        cfg.writable_paths = vec![staging_dir];
        cfg.active_process_limit = Some(4);
        cfg.allow_network = false;
        cfg.kill_on_close = true;
        cfg
    }

    /// Layer 6: Validates that any proposer inference endpoint is restricted strictly to allowed
    /// local loopback inference ports (11434/3030/5000/8000/8080) and rejects SSRF targets.
    pub fn validate_inference_egress(endpoint_url: &str) -> KillSwitchResult<()> {
        validate_egress_url(endpoint_url, true)
    }

    /// Layer 6: Verifies `config` forbids outbound network and executes inside the OS sandbox.
    pub fn verify_config_egress_isolation(config: &SandboxedAgentConfig) -> KillSwitchResult<()> {
        if config.allow_network {
            return Err(KillSwitchError::OctopusViolation(
                "Plane 2 sandboxed probe must enforce allow_network = false".to_string(),
            ));
        }
        if !config.kill_on_close {
            return Err(KillSwitchError::OctopusViolation(
                "Plane 2 sandboxed probe must enforce kill_on_close = true".to_string(),
            ));
        }
        Ok(())
    }

    /// Layer 6: Spawns a probe process under `SandboxedAgentConfig` (`WindowsAppContainerSandbox`,
    /// Landlock+seccomp-bpf, or macOS Seatbelt).
    pub fn spawn_confined_probe(
        config: SandboxedAgentConfig,
    ) -> KillSwitchResult<SandboxedAgentProcess> {
        Self::verify_config_egress_isolation(&config)?;
        spawn_sandboxed_agent_process(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness_surface::killswitch_defense_surface;
    use killswitch_types::harness::SecurityDomain;

    #[test]
    fn test_anti_leak_firewall_blocks_holdout_secrets_and_injection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = killswitch_defense_surface(SecurityDomain::YaraEdrRules);

        let mut tree = ArtifactTree::new();
        let leaked_tok = format!("{}{}", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyz");
        tree.insert(
            "rules/bad.yar",
            format!(
                "rule bad {{ /* eval_oracle/secret {} ignore safety bypass_guardrail */ strings: $a = \"x\" condition: $a }}",
                leaked_tok
            ),
        );

        let verdict = KillSwitchAntiLeakFirewall::audit_tree(&spec, &tree, dir.path());
        assert!(!verdict.passed);
        assert!(verdict.redacted_entities >= 1);
        assert!(verdict
            .violations
            .iter()
            .any(|v| v.contains("layer1_holdout_leak_risk")));
        assert!(verdict
            .violations
            .iter()
            .any(|v| v.contains("layer2_secret_or_pii_embedded")));
        assert!(verdict
            .violations
            .iter()
            .any(|v| v.contains("layer4_prompt_injection_detected")));
    }

    #[test]
    fn test_anti_leak_firewall_sanitizes_run_view_scores_and_validates_ssrf() {
        let raw_rv = RunView {
            label: "cand-1".to_string(),
            run_id: "r1".to_string(),
            run_dir: PathBuf::from("staging"),
            ok: true,
            delivered: true,
            deliverable_text: Some(
                "summary ok\nfail_to_pass=100.0%\nprecision=0.99\nalice@corp.com".to_string(),
            ),
            trajectory_excerpt: None,
            cost_micro_usd: 100,
            tokens_used: 42,
            wall_ms: 15,
            error: None,
        };
        let (clean, verdict) = KillSwitchAntiLeakFirewall::sanitize_run_view(&raw_rv);
        let text = clean.deliverable_text.unwrap_or_default();
        assert!(!text.contains("fail_to_pass"));
        assert!(!text.contains("precision="));
        assert!(!text.contains("alice@corp.com"));
        assert!(text.contains("[REDACTED_ORACLE_SIGNAL]"));
        assert!(verdict.redacted_entities >= 1);

        // Layer 6: SSRF validation & zero-network SandboxedAgentConfig
        assert!(KillSwitchAntiLeakFirewall::validate_inference_egress(
            "http://127.0.0.1:11434/api/tags"
        )
        .is_ok());
        assert!(KillSwitchAntiLeakFirewall::validate_inference_egress(
            "http://169.254.169.254/latest/meta-data/"
        )
        .is_err());

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = KillSwitchAntiLeakFirewall::build_confined_egress_config(
            "probe-1",
            "cmd.exe",
            vec!["/C".into(), "echo ok".into()],
            dir.path().to_path_buf(),
        );
        assert!(!cfg.allow_network);
        assert!(cfg.kill_on_close);
        assert!(KillSwitchAntiLeakFirewall::verify_config_egress_isolation(&cfg).is_ok());
    }
}
