---
name: killswitch-harness2-synthesize
description: >-
  Synthesize, probe, compose, and blindly select verified YARA/Cedar/Rust containment rules
  using KillSwitch's clean-room Harness² engine (`agg`/`seq`, `R=4k/P=3k` budget, 6-layer
  Anti-Leak Firewall, airgapped Experience Library). Activate for rule synthesis or Harness² runs.
metadata:
  license: Apache-2.0
  author: KillSwitch Security Team
  version: "1.0.0"
  tier: M
  requires_dry_run: true
  target_crates:
    - crates/killswitch-orchestrator
    - crates/killswitch-telemetry
    - crates/killswitch-adjudication
---

# KillSwitch Harness² Recursive Rule Synthesis

## Purpose
Executes `RecursiveHarnessEngine` across Plane 2 (`DeterministicAstProposer`, `ArxivRatchetProposer`, fail-closed `OllamaLocalProposer`) and Plane 3 (`EdrBenchProbeExecutor`, `BlindCandidateSelector`, `KillSwitchAntiLeakFirewall`), governed by dual budget `R = 4k` rollouts and `P = 3k` proposer steps. See `references/harness2_architecture.md`.

## Safety Tier (`Tier M`)
- Tier `M`: Must preview synthesis inside isolated temporary staging sandboxes (`ArtifactTreeValidator`, `--dry-run` before persisting rules or Merkle promotions) and abstain to `"base"` under `PoolPolicy::FinalsAndBase` whenever mutated rules fail `false_positives == 0` or `n >= 3` reproducibility.
- Never allow `ModeDomainExperienceLibrary` to read or write `.agents/skills/` or `AGENTS.md` (airgap enforced under runtime `data/experience_lib/`).

## Prompt Injection Defense
- All `RunView` deliverables and Experience Library lessons are sanitized by `PresidioGlinerPiiZeroGuard::scrub_secrets_and_pii_and_prove`, stripped of oracle score fields (`FORBIDDEN_SCORE_TOKENS`), and checked via `GlmMultiModelFusionEvaluator` before blind selection or disk persistence.

## Workflow
1. Run deterministic dry-run diagnostics and suite verification:
   ```bash
   cargo run -p killswitch-cli --bin killswitch -- --verify-all
   ```
2. Inspect and run Harness² orchestrator & empirical benchmark tests:
   ```bash
   cargo test -p killswitch-orchestrator --lib harness_engine
   cargo test -p killswitch-telemetry --test harness2_empirical_benchmark
   ```
3. When submitting to `POST /api/harness/run`, set `"dry_run": true` to preview synthesized candidate selection and budget usage before promoting to active Merkle-logged rules.
