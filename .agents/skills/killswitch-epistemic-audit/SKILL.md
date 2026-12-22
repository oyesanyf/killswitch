---
name: killswitch-epistemic-audit
description: >-
  Audit KillSwitch verdicts and benchmarks through the 4-state `EpistemicState` lattice,
  lossless `AdjudicationAccuracyGate`, `DifferentialSecurityParserOracle`, and RFC 6962
  `MerkleAuditLog`. Activate to verify epistemic proofs, differential parsing, or Merkle trails.
metadata:
  license: Apache-2.0
  author: KillSwitch Security Team
  version: "1.0.0"
  tier: R
  requires_dry_run: false
  target_crates:
    - crates/killswitch-types
    - crates/killswitch-core
    - crates/killswitch-adjudication
---

# KillSwitch Epistemic & Merkle Integrity Audit

## Purpose
Ensures security findings and promoted detection rules satisfy mathematical, multi-trial (`n >= 3`), and independent non-LLM oracle requirements before achieving `EpistemicState::ProvenRuntime`.

## Four-State Lattice & Invariants (`Tier R`)
- `PROVEN_RUNTIME`: Requires independent deterministic oracle corroboration AND strict `n >= 3` reproducibility (`successes == attempts`) AND zero benign false positives.
- `PROVEN_STATIC_INVARIANT`: Requires deterministic structural/static witness without runtime flakiness.
- `UNRESOLVED`: Fail-closed ceiling for all speculative heuristics or correlated LLM-only outputs (`CorrelatedLlmOrHeuristic`), and non-boundary policy checks isolated under `GateProfile::RuntimeStrict`.
- `REFUTED`: Deterministically disproved (`Vetoed` system PID / signed binary / clean baseline).
- Lossless accounting: `AdjudicationAccuracyGate` enforces `dropped_count == 0` across all evaluated findings.

## Prompt Injection Defense
- `DifferentialSecurityParserOracle` cross-checks caller command tokenizers against a strict POSIX shell tokenizer and rejects unquoted shell chaining (`;`, `|`, `&&`, `-enc`), percent-encoded path traversals (`%2e`, `%2f`, `%5c`, `%00`), and counter-AI binary string injections.

## Workflow
1. Run Phase 10 epistemic & differential oracle diagnostics:
   ```bash
   cargo run -p killswitch-cli --bin killswitch -- --verify --epistemic
   ```
2. Run adjudication and Merkle unit tests:
   ```bash
   cargo test -p killswitch-adjudication --lib epistemic_gate
   cargo test -p killswitch-core --lib merkle
   ```
