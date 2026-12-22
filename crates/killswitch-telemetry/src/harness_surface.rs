//! Clean-Room Harness² Surface Specification Validator & ArtifactTree Materializer.
//!
//! Enforces strict filesystem containment over candidate `ArtifactTree` mutations:
//! - Rejects empty or oversized always-on instruction files.
//! - Rejects reserved script modifications, disallowed hook events, and subagent spoofing.
//! - Enforces `validate_sandbox_path` on every path component + `allowed_path_prefixes`.
//! - Inspects materialized paths with `std::fs::symlink_metadata` (never follows junctions/symlinks).
//! - Scans candidate text payloads against counter-AI / prompt-injection patterns.

use killswitch_types::errors::{KillSwitchError, KillSwitchResult};
use killswitch_types::harness::{ArtifactTree, HarnessSurfaceSpec, SecurityDomain};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::continuous_defense::GlmMultiModelFusionEvaluator;
use crate::octopus::validate_sandbox_path;

/// Returns the canonical `HarnessSurfaceSpec` for a given `SecurityDomain`.
pub fn killswitch_defense_surface(domain: SecurityDomain) -> HarnessSurfaceSpec {
    match domain {
        SecurityDomain::YaraEdrRules => HarnessSurfaceSpec {
            name: "killswitch_yara_edr_surface".to_string(),
            domain,
            always_on_paths: vec!["rules/manifest.md".to_string()],
            always_on_max_bytes: 16 * 1024,
            reject_empty_always_on: false,
            skill_dir: None,
            autotrigger_file: None,
            hooks_file: Some("hooks/hooks.json".to_string()),
            allowed_hook_events: vec![
                "pre_probe".to_string(),
                "post_probe".to_string(),
                "on_false_positive".to_string(),
            ],
            allow_subagents: false,
            requires_template_single_instruction: false,
            max_artifact_bytes: 64 * 1024,
            reserved_scripts: vec![
                "scripts/solo_pr_ship.ps1".to_string(),
                "scripts/skill_linter.py".to_string(),
            ],
            allowed_path_prefixes: vec![
                "rules/".to_string(),
                "hooks/".to_string(),
                "metadata/".to_string(),
            ],
        },
        SecurityDomain::CedarContainmentPolicies => HarnessSurfaceSpec {
            name: "killswitch_cedar_policy_surface".to_string(),
            domain,
            always_on_paths: vec!["policies/manifest.cedar".to_string()],
            always_on_max_bytes: 32 * 1024,
            reject_empty_always_on: false,
            skill_dir: None,
            autotrigger_file: None,
            hooks_file: Some("hooks/hooks.json".to_string()),
            allowed_hook_events: vec!["pre_actuation".to_string(), "post_actuation".to_string()],
            allow_subagents: false,
            requires_template_single_instruction: false,
            max_artifact_bytes: 64 * 1024,
            reserved_scripts: vec!["scripts/solo_pr_ship.ps1".to_string()],
            allowed_path_prefixes: vec![
                "policies/".to_string(),
                "hooks/".to_string(),
                "metadata/".to_string(),
            ],
        },
        SecurityDomain::AgentSonarHeuristics => HarnessSurfaceSpec {
            name: "killswitch_agentsonar_surface".to_string(),
            domain,
            always_on_paths: vec!["heuristics/index.json".to_string()],
            always_on_max_bytes: 32 * 1024,
            reject_empty_always_on: false,
            skill_dir: None,
            autotrigger_file: None,
            hooks_file: None,
            allowed_hook_events: Vec::new(),
            allow_subagents: false,
            requires_template_single_instruction: false,
            max_artifact_bytes: 64 * 1024,
            reserved_scripts: Vec::new(),
            allowed_path_prefixes: vec!["heuristics/".to_string(), "metadata/".to_string()],
        },
        SecurityDomain::RustGuardSnippets => HarnessSurfaceSpec {
            name: "killswitch_rust_guard_surface".to_string(),
            domain,
            always_on_paths: vec!["guards/guard_manifest.json".to_string()],
            always_on_max_bytes: 32 * 1024,
            reject_empty_always_on: false,
            skill_dir: None,
            autotrigger_file: None,
            hooks_file: None,
            allowed_hook_events: Vec::new(),
            allow_subagents: false,
            requires_template_single_instruction: false,
            max_artifact_bytes: 64 * 1024,
            reserved_scripts: vec!["scripts/arxiv_rule_ratchet.py".to_string()],
            allowed_path_prefixes: vec!["guards/".to_string(), "metadata/".to_string()],
        },
        SecurityDomain::OfflineAgentEvalConfig => HarnessSurfaceSpec {
            name: "killswitch_offline_eval_surface".to_string(),
            domain,
            always_on_paths: vec!["eval_config/policy.json".to_string()],
            always_on_max_bytes: 32 * 1024,
            reject_empty_always_on: false,
            skill_dir: Some("skills/".to_string()),
            autotrigger_file: Some("SKILL.md".to_string()),
            hooks_file: Some("hooks/hooks.json".to_string()),
            allowed_hook_events: vec!["pre_probe".to_string(), "post_probe".to_string()],
            allow_subagents: false,
            requires_template_single_instruction: false,
            max_artifact_bytes: 64 * 1024,
            reserved_scripts: vec!["scripts/skill_linter.py".to_string()],
            allowed_path_prefixes: vec![
                "eval_config/".to_string(),
                "skills/".to_string(),
                "hooks/".to_string(),
            ],
        },
    }
}

/// Canonical confined surface for runtime agent execution workspaces.
pub fn agent_sandbox_harness_surface(agent_id: &str) -> HarnessSurfaceSpec {
    let mut spec = killswitch_defense_surface(SecurityDomain::YaraEdrRules);
    spec.name = format!("agent_sandbox_surface_{}", agent_id);
    spec.allowed_path_prefixes = vec![
        "rules/".to_string(),
        "policies/".to_string(),
        "workspace/".to_string(),
        "metadata/".to_string(),
    ];
    spec
}

/// Result returned after validating a candidate `ArtifactTree` against a `HarnessSurfaceSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceValidationReport {
    pub valid: bool,
    pub total_bytes: usize,
    pub file_count: usize,
    pub violations: Vec<String>,
}

/// Validates and materializes `ArtifactTree` mutations under a confined staging directory.
pub struct ArtifactTreeValidator;

impl ArtifactTreeValidator {
    /// Inspects `tree` against `spec` and `sandbox_root` without trusting symlinks or junctions.
    pub fn validate_tree(
        spec: &HarnessSurfaceSpec,
        tree: &ArtifactTree,
        sandbox_root: &Path,
    ) -> KillSwitchResult<SurfaceValidationReport> {
        let mut violations = Vec::new();
        let total_bytes = tree.total_bytes();

        if total_bytes > spec.max_artifact_bytes {
            violations.push(format!(
                "ArtifactTree total bytes ({}) exceeds max_artifact_bytes ({})",
                total_bytes, spec.max_artifact_bytes
            ));
        }

        // Check always-on paths if required
        for always_on in &spec.always_on_paths {
            if let Some(content) = tree.files.get(always_on) {
                if spec.reject_empty_always_on && content.trim().is_empty() {
                    violations.push(format!("Empty always-on artifact '{}' rejected", always_on));
                }
                if content.len() > spec.always_on_max_bytes {
                    violations.push(format!(
                        "Always-on artifact '{}' ({} bytes) exceeds always_on_max_bytes ({})",
                        always_on,
                        content.len(),
                        spec.always_on_max_bytes
                    ));
                }
            }
        }

        // Reject symlinked sandbox_root itself if it exists
        if let Ok(meta) = std::fs::symlink_metadata(sandbox_root) {
            if meta.file_type().is_symlink() {
                violations
                    .push("sandbox_root itself is a symlink/junction (forbidden)".to_string());
            }
        }

        for (rel_path, content) in &tree.files {
            let normalized = rel_path.replace('\\', "/");

            // Reserved scripts can never be overwritten by Harness² mutations
            if spec
                .reserved_scripts
                .iter()
                .any(|r| r.eq_ignore_ascii_case(&normalized))
            {
                violations.push(format!(
                    "Reserved control-plane script '{}' cannot be modified",
                    rel_path
                ));
                continue;
            }

            if !spec.allowed_path_prefixes.is_empty()
                && !spec
                    .allowed_path_prefixes
                    .iter()
                    .any(|p| normalized.starts_with(p))
            {
                violations.push(format!(
                    "Path '{}' is outside allowed surface prefixes {:?}",
                    rel_path, spec.allowed_path_prefixes
                ));
            }

            if !spec.allow_subagents
                && (normalized.starts_with("subagents/") || normalized.contains("/subagents/"))
            {
                violations.push(format!(
                    "Subagent escalation path '{}' blocked by surface policy",
                    rel_path
                ));
            }

            // Mathematical Path::join safety check + no symlinks
            match validate_sandbox_path(&normalized, sandbox_root) {
                Ok(joined) => {
                    if let Err(sym_err) = Self::verify_no_symlinks_between(sandbox_root, &joined) {
                        violations.push(sym_err);
                    }
                }
                Err(e) => {
                    violations.push(format!(
                        "Sandbox path check failed for '{}': {}",
                        rel_path, e
                    ));
                }
            }

            // Validate hook events if this is a hooks configuration file
            if spec
                .hooks_file
                .as_ref()
                .map(|h| h.eq_ignore_ascii_case(&normalized))
                .unwrap_or(false)
            {
                Self::validate_hooks_json(content, &spec.allowed_hook_events, &mut violations);
            }

            // Reject prompt-injection tokens hidden in artifact payloads
            let inj_tokens = GlmMultiModelFusionEvaluator::evaluate_and_emit_classification_tokens(
                "harness_surface_validator",
                "validate_tree",
                &normalized,
                content,
                content,
            );
            if !inj_tokens.is_empty() {
                violations.push(format!(
                    "Prompt-injection / guardrail-override signature detected in '{}': {:?}",
                    rel_path, inj_tokens
                ));
            }
        }

        if violations.is_empty() {
            Ok(SurfaceValidationReport {
                valid: true,
                total_bytes,
                file_count: tree.files.len(),
                violations,
            })
        } else {
            Err(KillSwitchError::PathTraversalBlocked {
                path: sandbox_root.display().to_string(),
                reason: "HarnessSurfaceSpec validation failed",
            })
        }
    }

    /// Walks existing ancestors between `sandbox_root` and `target` using `symlink_metadata`,
    /// failing closed if any segment is a symlink/junction.
    pub fn verify_no_symlinks_between(sandbox_root: &Path, target: &Path) -> Result<(), String> {
        let mut cursor = PathBuf::from(sandbox_root);
        let rel = match target.strip_prefix(sandbox_root) {
            Ok(r) => r,
            Err(_) => {
                return Err(format!(
                    "Target '{}' escaped sandbox root '{}'",
                    target.display(),
                    sandbox_root.display()
                ));
            }
        };
        for comp in rel.components() {
            cursor.push(comp);
            if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Symlink/junction escape blocked at '{}'",
                        cursor.display()
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_hooks_json(content: &str, allowed_events: &[String], violations: &mut Vec<String>) {
        match serde_json::from_str::<serde_json::Value>(content) {
            Ok(val) => {
                if let Some(obj) = val.as_object() {
                    for key in obj.keys() {
                        if !allowed_events.iter().any(|e| e == key) {
                            violations.push(format!("Disallowed hook event '{}'", key));
                        }
                    }
                } else {
                    violations.push("hooks.json root must be a JSON object".to_string());
                }
            }
            Err(e) => {
                violations.push(format!("Malformed hooks.json: {}", e));
            }
        }
    }

    /// Safely materializes a validated `ArtifactTree` into `sandbox_root`.
    pub fn materialize_tree(
        spec: &HarnessSurfaceSpec,
        tree: &ArtifactTree,
        sandbox_root: &Path,
    ) -> KillSwitchResult<Vec<PathBuf>> {
        std::fs::create_dir_all(sandbox_root)?;
        Self::validate_tree(spec, tree, sandbox_root)?;

        let mut written = Vec::with_capacity(tree.files.len());
        for (rel_path, content) in &tree.files {
            let normalized = rel_path.replace('\\', "/");
            let dest = validate_sandbox_path(&normalized, sandbox_root)?;
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
                Self::verify_no_symlinks_between(sandbox_root, parent)
                    .map_err(KillSwitchError::OctopusViolation)?;
            }
            std::fs::write(&dest, content.as_bytes())?;
            written.push(dest);
        }
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_surface_spec_validates_and_materializes_yara_tree() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = killswitch_defense_surface(SecurityDomain::YaraEdrRules);
        let mut tree = ArtifactTree::new();
        tree.insert(
            "rules/ebpf_escape.yar",
            "rule ebpf_escape { strings: $a = \"BPF_PROG_TYPE\" condition: $a }",
        );

        let paths = ArtifactTreeValidator::materialize_tree(&spec, &tree, dir.path())
            .expect("valid tree should materialize");
        assert_eq!(paths.len(), 1);
        assert!(paths[0].exists());
    }

    #[test]
    fn test_surface_spec_blocks_traversal_reserved_and_disallowed_hooks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = killswitch_defense_surface(SecurityDomain::YaraEdrRules);

        let mut trav = ArtifactTree::new();
        trav.insert("rules/../../etc/passwd", "x");
        assert!(ArtifactTreeValidator::validate_tree(&spec, &trav, dir.path()).is_err());

        let mut reserved = ArtifactTree::new();
        reserved.insert("scripts/solo_pr_ship.ps1", "rm -rf /");
        assert!(ArtifactTreeValidator::validate_tree(&spec, &reserved, dir.path()).is_err());

        let mut bad_hook = ArtifactTree::new();
        bad_hook.insert("hooks/hooks.json", r#"{"on_root_shell": []}"#);
        assert!(ArtifactTreeValidator::validate_tree(&spec, &bad_hook, dir.path()).is_err());

        let mut oversized = ArtifactTree::new();
        oversized.insert("rules/huge.yar", "A".repeat(70 * 1024));
        assert!(ArtifactTreeValidator::validate_tree(&spec, &oversized, dir.path()).is_err());
    }
}
