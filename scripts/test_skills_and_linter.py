#!/usr/bin/env python3
"""Tests for KillSwitch Agent Skills, `scripts/skill_linter.py`, `validate_readonly_sql.py`, and plugin manifests."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import skill_linter
import validate_readonly_sql as sql_val


class SkillsAndLinterTests(unittest.TestCase):
    def test_validate_readonly_sql_guards(self) -> None:
        ok, errs = sql_val.validate_readonly_sql(
            "SELECT pid, name, cmdline FROM processes WHERE name != 'DROP TABLE foo' LIMIT 10"
        )
        self.assertTrue(ok, errs)

        for bad_sql in [
            "",
            "DROP TABLE processes;",
            "SELECT * FROM processes; DELETE FROM edr_threats;",
            "SELECT * FROM processes -- comment",
            "SELECT * FROM unknown_arbitrary_table",
            "INSERT INTO processes VALUES (1)",
        ]:
            bad_ok, _ = sql_val.validate_readonly_sql(bad_sql)
            self.assertFalse(bad_ok, f"Expected SQL validator to reject: {bad_sql!r}")

    def test_plugin_manifests_are_valid_json_and_portable(self) -> None:
        manifests = [
            REPO_ROOT / ".agents" / "plugins" / "marketplace.json",
            REPO_ROOT / ".claude-plugin" / "marketplace.json",
            REPO_ROOT / ".codex-plugin" / "marketplace.json",
            REPO_ROOT / "plugins" / "killswitch-core" / "plugin.json",
            REPO_ROOT / "plugins" / "killswitch-core" / ".claude-plugin" / "plugin.json",
            REPO_ROOT / "plugins" / "killswitch-core" / ".codex-plugin" / "plugin.json",
            REPO_ROOT / "plugins" / "killswitch-core" / ".antigravity-plugin" / "com.google.antigravity" / "mcp_config.json",
            REPO_ROOT / "plugins" / "killswitch-core" / "gemini-extension.json",
            REPO_ROOT / "plugins" / "killswitch-core" / ".mcp.json",
        ]
        for mf in manifests:
            self.assertTrue(mf.is_file(), f"Missing manifest: {mf}")
            raw = mf.read_text(encoding="utf-8")
            self.assertNotIn("C:\\Users\\", raw)
            self.assertNotIn("D:\\harfile\\", raw)
            data = json.loads(raw)
            self.assertIsInstance(data, dict)

    def test_linter_rejects_broken_tier_m_or_hardcoded_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = Path(tmp) / "broken-skill"
            bad_dir.mkdir(parents=True)
            (bad_dir / "SKILL.md").write_text(
                "---\n"
                "name: wrong-name\n"
                "description: bad\n"
                "metadata:\n"
                "  license: Apache-2.0\n"
                "  author: test\n"
                "  version: 1.0.0\n"
                "  tier: M\n"
                "  target_crates:\n"
                "    - crates/killswitch-core\n"
                "---\n\n"
                "# Body without prompt injection section or dry-run\n"
                "Use D:\\\\harfile\\\\killswitch\\n",
                encoding="utf-8",
            )
            _, errs = skill_linter.lint_skill_dir(bad_dir, strict=True)
            self.assertTrue(any("!= directory name" in e for e in errs), errs)
            self.assertTrue(any("requires_dry_run" in e for e in errs), errs)
            self.assertTrue(any("Prompt Injection Defense" in e for e in errs), errs)
            self.assertTrue(any("hardcoded" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
