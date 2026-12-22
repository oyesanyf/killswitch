# Ratchet Verification Gates

- **Pre-Check**: Requires `>= 2` technical tokens (`>= 4` chars each), zero `FORBIDDEN_SINGLE_TOKEN_MOCKS`, balanced `{}` / `()` / `[]`, and valid Python AST when modifying Python blocks.
- **Suite A (False-Claim Suppression)**: Tests benign developer workloads and LLM-only claims, enforcing `false_promotion_rate == 0.0`.
- **Suite B (Patch-Delta & Reproducibility)**: Verifies baseline misses (`baseline_triggered == false`), candidate catches threat (`patched_triggered == true`), `patched_fp == 0`, and `attempts >= 3 && successes == attempts`.
- **Monotonic Hill-Climb**: `monotonic_ratchet_hillclimb` rejects any mutation whose score does not strictly exceed incumbent score.
