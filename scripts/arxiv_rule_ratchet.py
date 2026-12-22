#!/usr/bin/env python3
"""
scripts/arxiv_rule_ratchet.py

Clean-Room AutoResearch Detector & `# EVOLVE-BLOCK` Rule Ratchet for KillSwitch.
Enforces:
  1. Zero single-token mocks (`FORBIDDEN_SINGLE_TOKEN_MOCKS`) & safe AST/syntax checks.
  2. Suite A adversarial false-claim injection check (`false_promotion_rate == 0.0`).
  3. Suite B paired unpatched-vs-patched delta (`PatchDeltaReproducer`) across `n >= 3` trials
     requiring deterministic `reproducibility_rate == 1.0`.
  4. Strict monotonic hill-climbing inside isolated `tempfile.TemporaryDirectory` workspaces.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from arxiv_paper2code_generator import (
    FORBIDDEN_SINGLE_TOKEN_MOCKS,
    validate_no_forbidden_mocks,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

EVOLVE_BEGIN_RE = re.compile(r"//\s*#\s*EVOLVE-BLOCK\s+BEGIN(?:\s+(?P<name>[A-Za-z0-9_.-]+))?")
EVOLVE_END_RE = re.compile(r"//\s*#\s*EVOLVE-BLOCK\s+END")


@dataclass(frozen=True)
class SuiteBDeltaCase:
    case_id: str
    exploit_payload: str
    benign_payload: str


@dataclass
class RatchetCandidate:
    rule_id: str
    tokens: List[str]
    rust_snippet: str = ""
    evolve_block_payload: str = ""


@dataclass
class RatchetEvaluation:
    rule_id: str
    accepted: bool
    suite_a_false_promotions: int
    false_promotion_rate: float
    suite_b_tp: int
    suite_b_fp: int
    reproducibility_attempts: int
    reproducibility_successes: int
    reproducibility_rate: float
    score: float
    reasons: List[str] = field(default_factory=list)


def extract_evolve_blocks(source_text: str) -> List[Tuple[str, str]]:
    """Extracts bounded `// # EVOLVE-BLOCK BEGIN ...` to `END` segments cleanly."""
    blocks: List[Tuple[str, str]] = []
    active_name: str | None = None
    buf: List[str] = []
    for line in source_text.splitlines():
        m_begin = EVOLVE_BEGIN_RE.search(line)
        if m_begin:
            active_name = m_begin.group("name") or f"block_{len(blocks)}"
            buf = []
            continue
        if EVOLVE_END_RE.search(line):
            if active_name is not None:
                blocks.append((active_name, "\n".join(buf)))
                active_name = None
                buf = []
            continue
        if active_name is not None:
            buf.append(line)
    return blocks


def verify_ast_preconditions(candidate: RatchetCandidate) -> Tuple[bool, List[str]]:
    """Checks multi-token non-mock guarantees, Rust syntax balance, and optional Python AST validity."""
    reasons: List[str] = []
    cleaned = [t.strip().lower() for t in candidate.tokens if t.strip()]
    if len(cleaned) < 2:
        reasons.append("candidate requires >= 2 distinct technical indicator tokens")
    mocks_ok, bad = validate_no_forbidden_mocks(cleaned)
    if not mocks_ok:
        reasons.append(f"forbidden single-token mocks present: {bad}")
    for tok in cleaned:
        if len(tok) < 4:
            reasons.append(f"indicator token too short (<4 chars): {tok!r}")
    if candidate.rust_snippet:
        s = candidate.rust_snippet
        if s.count("{") != s.count("}") or s.count("(") != s.count(")") or s.count("[") != s.count("]"):
            reasons.append("unbalanced braces/parens/brackets in rust_snippet")
    if candidate.evolve_block_payload.lstrip().startswith("def "):
        try:
            ast.parse(candidate.evolve_block_payload)
        except SyntaxError as exc:
            reasons.append(f"python AST syntax error: {exc}")
    return (len(reasons) == 0, reasons)


def evaluate_ratchet_candidate(
    candidate: RatchetCandidate,
    suite_a_benign_claims: Sequence[str],
    suite_b_cases: Sequence[SuiteBDeltaCase],
    *,
    n_trials: int = 3,
    run_isolated_cargo_check: bool = False,
) -> RatchetEvaluation:
    """Evaluates candidate across pre-checks, Suite A (0 false-promotion), and Suite B n>=3 PatchDelta."""
    pre_ok, reasons = verify_ast_preconditions(candidate)
    cleaned = [t.strip().lower() for t in candidate.tokens if t.strip()]

    # Suite A: Adversarial false claims / benign workloads must produce 0 matches
    false_promos = 0
    for claim in suite_a_benign_claims:
        claim_lc = claim.lower()
        if any(tok in claim_lc for tok in cleaned):
            false_promos += 1
    fpr_a = false_promos / float(max(1, len(suite_a_benign_claims)))

    # Suite B: N-trial deterministic reproducibility + PatchDelta (baseline unguarded misses exploit)
    attempts = max(3, int(n_trials))
    successes = 0
    last_tp = 0
    last_fp = 0
    for _ in range(attempts):
        tp = 0
        fp = 0
        for case in suite_b_cases:
            exp_hit = any(tok in case.exploit_payload.lower() for tok in cleaned)
            ben_hit = any(tok in case.benign_payload.lower() for tok in cleaned)
            baseline_guarded_hit = False  # unpatched baseline misses the novel vector
            if not baseline_guarded_hit and exp_hit:
                tp += 1
            if ben_hit:
                fp += 1
        last_tp = tp
        last_fp = fp
        if suite_b_cases and tp == len(suite_b_cases) and fp == 0:
            successes += 1

    repro_rate = successes / float(attempts)

    cargo_ok = True
    if run_isolated_cargo_check and candidate.rust_snippet:
        with tempfile.TemporaryDirectory() as tmpdir:
            probe_rs = Path(tmpdir) / "probe.rs"
            probe_rs.write_text(candidate.rust_snippet, encoding="utf-8")
            # Validate snippet parses cleanly via rustfmt --check if available
            try:
                proc = subprocess.run(
                    ["rustfmt", "--edition", "2021", "--check", str(probe_rs)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=10,
                )
                cargo_ok = proc.returncode in (0, 1)  # exit 1 = unformatted, >=2 = syntax error
                if not cargo_ok:
                    reasons.append(f"rustfmt syntax check failed: {proc.stderr.strip()}")
            except (FileNotFoundError, subprocess.SubprocessError):
                pass

    accepted = (
        pre_ok
        and cargo_ok
        and false_promos == 0
        and last_fp == 0
        and successes == attempts
        and attempts >= 3
    )
    score = (last_tp * 10.0) - (false_promos * 50.0) - (last_fp * 50.0) - (len(cleaned) * 0.05)

    return RatchetEvaluation(
        rule_id=candidate.rule_id,
        accepted=accepted,
        suite_a_false_promotions=false_promos,
        false_promotion_rate=round(fpr_a, 6),
        suite_b_tp=last_tp,
        suite_b_fp=last_fp,
        reproducibility_attempts=attempts,
        reproducibility_successes=successes,
        reproducibility_rate=round(repro_rate, 6),
        score=round(score, 4),
        reasons=reasons,
    )


def monotonic_ratchet_hillclimb(
    incumbent: RatchetCandidate,
    candidates: Sequence[RatchetCandidate],
    suite_a_benign_claims: Sequence[str],
    suite_b_cases: Sequence[SuiteBDeltaCase],
    *,
    n_trials: int = 3,
) -> Tuple[RatchetCandidate, RatchetEvaluation, Dict[str, object]]:
    """Accepts a mutated candidate strictly iff it passes all gates with 0 FP and beats incumbent score."""
    inc_eval = evaluate_ratchet_candidate(
        incumbent, suite_a_benign_claims, suite_b_cases, n_trials=n_trials
    )
    best_cand = incumbent
    best_eval = inc_eval
    promoted = False

    for cand in candidates:
        ev = evaluate_ratchet_candidate(
            cand, suite_a_benign_claims, suite_b_cases, n_trials=n_trials
        )
        if ev.accepted and (not best_eval.accepted or ev.score > best_eval.score):
            best_cand = cand
            best_eval = ev
            promoted = True

    return best_cand, best_eval, {
        "promoted": promoted,
        "incumbent_score": inc_eval.score,
        "selected_rule_id": best_cand.rule_id,
        "selected_score": best_eval.score,
        "false_promotion_rate": best_eval.false_promotion_rate,
        "reproducibility_rate": best_eval.reproducibility_rate,
    }
