#!/usr/bin/env python3
"""Unit tests for the KillSwitch arXiv Discovery, LangExtract, Paper2Code & Ratchet pipeline."""

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import arxiv_langextract_feed as feed
import arxiv_paper2code_generator as p2c
import arxiv_rule_ratchet as ratchet


class ArxivPipelineTests(unittest.TestCase):
    def test_repo_scoped_novelty_and_killswitch_crate_mapping(self) -> None:
        paper = feed.fetch_paper_by_id("2603.02277")
        self.assertIsNotNone(paper)
        extractions, _ = feed.extract_grounded_breakouts(paper)
        rank = feed.compute_article_rank(paper, extractions)
        self.assertTrue(rank["is_novel_to_codebase"])
        self.assertTrue(rank["enhances_codebase"])
        for crate in rank["target_crates_enhanced"]:
            self.assertNotIn("crates/osoosi-", crate)

        impl_paper = feed.fetch_paper_by_id("2610.09167") or {
            "arxiv_id": "2610.09167v1",
            "title": "Conformal Jailbreak Detection",
            "summary": "Multi-source conformal jailbreak defense.",
            "published_year": 2026,
        }
        impl_ext, _ = feed.extract_grounded_breakouts(impl_paper)
        impl_rank = feed.compute_article_rank(impl_paper, impl_ext)
        self.assertFalse(impl_rank["is_novel_to_codebase"])
        self.assertEqual(impl_rank["novelty_delta_score"], 0.0)

    def test_llm_fusion_consensus_caps_epistemic_state_at_unresolved(self) -> None:
        paper = feed.fetch_paper_by_id("2603.02277")
        extractions, _ = feed.extract_grounded_breakouts(paper)
        consensus = feed.compute_llm_fusion_consensus(paper, extractions)
        self.assertEqual(consensus["epistemic_state"], "UNRESOLVED")
        self.assertIn("llm_fusion_arms", consensus)
        self.assertEqual(len(consensus["llm_fusion_arms"]), 3)

    def test_ingest_into_killswitch_handles_closed_port_gracefully(self) -> None:
        paper = feed.fetch_paper_by_id("2603.02277")
        extractions, _ = feed.extract_grounded_breakouts(paper)
        res = feed.ingest_into_killswitch(extractions, server_url="http://127.0.0.1:59997")
        self.assertTrue(res.get("success"))
        self.assertEqual(res.get("ingestion_mode"), "local_paper2code_synthesis_and_containment_verification")

    def test_paper2code_anti_mock_and_syntax_guard(self) -> None:
        ok_bad, bad = p2c.validate_no_forbidden_mocks(["powershell.exe", "curl.exe"])
        self.assertFalse(ok_bad)
        self.assertTrue(len(bad) >= 1)

        ok_good, bad_good = p2c.validate_no_forbidden_mocks(["BPF_PROG_TYPE", "/proc/1/ns"])
        self.assertTrue(ok_good)
        self.assertEqual(bad_good, [])

        self.assertTrue(
            p2c.verify_guard_syntax_balance(
                'fn f() { const INDICATORS: &[&str] = &["BPF_PROG_TYPE"]; }'
            )
        )
        self.assertFalse(
            p2c.verify_guard_syntax_balance(
                'fn f() { const INDICATORS: &[&str] = &["BPF_PROG_TYPE";'
            )
        )

    def test_rule_ratchet_evolve_block_and_monotonic_hillclimb(self) -> None:
        src = (
            "// # EVOLVE-BLOCK BEGIN ebpf_guard\n"
            "pub const TOKENS: &[&str] = &[\"BPF_PROG_TYPE\", \"/proc/1/ns\"];\n"
            "// # EVOLVE-BLOCK END\n"
        )
        blocks = ratchet.extract_evolve_blocks(src)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0][0], "ebpf_guard")

        suite_a = [
            "cargo test --workspace --lib",
            "git status --short",
            "rustc --version",
        ]
        suite_b = [
            ratchet.SuiteBDeltaCase(
                case_id="ebpf-ns",
                exploit_payload="BPF_PROG_TYPE open /proc/1/ns",
                benign_payload="cargo build --release",
            )
        ]

        weak = ratchet.RatchetCandidate(rule_id="weak", tokens=["unrelated_zzz", "other_zzz"])
        mock_cand = ratchet.RatchetCandidate(rule_id="mock", tokens=["powershell.exe", "cargo.exe"])
        good = ratchet.RatchetCandidate(
            rule_id="good",
            tokens=["BPF_PROG_TYPE", "/proc/1/ns"],
            rust_snippet="fn check(s: &str) -> bool { s.contains(\"BPF_PROG_TYPE\") }",
        )

        best, ev, report = ratchet.monotonic_ratchet_hillclimb(
            weak, [mock_cand, good], suite_a, suite_b, n_trials=3
        )
        self.assertEqual(best.rule_id, "good")
        self.assertTrue(report["promoted"])
        self.assertTrue(ev.accepted)
        self.assertEqual(ev.false_promotion_rate, 0.0)
        self.assertEqual(ev.reproducibility_rate, 1.0)
        self.assertEqual(ev.suite_b_fp, 0)


if __name__ == "__main__":
    unittest.main()
