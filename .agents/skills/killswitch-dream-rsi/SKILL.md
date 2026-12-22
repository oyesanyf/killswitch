---
name: killswitch-dream-rsi
description: >-
  Run and verify Dream-RSI Cross-Entropy optimization, ACE experience-handoff playbooks,
  R²-Flow/RSIPO skill shrinkage, UCB1 bandit scheduling, and airlocked `.art.jsonl` export.
  Activate for RL policy training, matched-seed benchmarks, or privacy-airlocked trajectory export.
metadata:
  license: Apache-2.0
  author: KillSwitch Security Team
  version: "1.0.0"
  tier: M
  requires_dry_run: true
  target_crates:
    - crates/killswitch-telemetry
---

# KillSwitch Dream-RSI, Experience-Handoff & Airlocked Export

## Purpose
Executes off-policy Dream-RSI Cross-Entropy Method updates (`DreamContainmentOptimizer`), Dr. GRPO zero-sum centered advantages, DAPO asymmetric clipping, `ContainmentExperiencePlaybook`, `ContainmentChainSkillLibrary` Empirical Bayes shrinkage, `AdaptiveProbeBandit` (`UCB1`), and `export_airlocked_art_jsonl`.

## Safety Tier (`Tier M`)
- Tier `M`: Dry-run matched-seed evaluation (`run_dream_rsi_matched_seed_comparison`) and validate held-out reward gain (`val_after > val_before`) with zero false positives before promoting policy weights or writing trajectory files (`--dry-run` preview first).
- **Anti-Reward-Hacking Floor**: Any airlock/secret leakage or safety breach is penalized at `ANTI_REWARD_HACKING_FLOOR` (`-10.0`) and denied promotion.
- **Zero-PII Airlock**: Every exported `.art.jsonl` record passes through `PresidioGlinerPiiZeroGuard::scrub_secrets_and_pii_and_prove` and volatile zeroization.

## Prompt Injection Defense
- Prompt and response fields inside `ReplayTrajectoryRecord` items are untrusted external traces; they are scrubbed for API keys/PII/SSNs and inspected before entering `ExperienceLibrary` hints or `.art.jsonl` training files.

## Workflow
1. Run matched-seed 4-baseline statistical superiority tests (`Disabled`, `Random`, `Heuristic`, `NoLearning` vs `DreamRSI_Learned` with exact Student-t `PairedDifferenceCi95.lower_95 > 0.0`):
   ```bash
   cargo test -p killswitch-telemetry --lib dream_rsi
   cargo test -p killswitch-telemetry --test harness2_empirical_benchmark
   ```
2. Inspect RL stats (`student_t_critical_95`, `EmpiricalBayesEstimate`, `BetaPosterior`, `DirichletPrior`, `DapoConfig`):
   ```bash
   cargo test -p killswitch-telemetry --lib rl_stats
   ```
