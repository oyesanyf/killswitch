---
name: killswitch-release-ship
description: >-
  Validate KillSwitch code formatting, Clippy, workspace tests, skill linting, Zero-Touch PATH
  MSI packaging, clean git root provenance, and solo-PR merge workflows. Activate when building
  release artifacts or shipping verified changes to GitHub.
metadata:
  license: Apache-2.0
  author: KillSwitch Security Team
  version: "1.0.0"
  tier: M
  requires_dry_run: true
  target_crates:
    - crates/killswitch-cli
    - crates/killswitch-server
---

# KillSwitch Release Packaging & Solo-PR Ship Gate

## Purpose
Enforces KillSwitch repository boundaries (`oyesanyf/killswitch`), Zero-Touch PATH installer compliance (forbidding `<Environment Id="PATH">` in `installer/killswitch.wxs`), zero tracked executables (`git ls-files '*.exe' '*.dll'`), full CI parity (`ci.yml`), and clean PR merge via `scripts/solo_pr_ship.ps1`.

## Safety Tier (`Tier M`)
- Tier `M`: ALWAYS run `--dry-run` / local verification checks (`cargo fmt`, `cargo clippy`, `cargo test`, `skill_linter.py --strict`, `pytest`) BEFORE invoking release builds (`scripts/build_release_artifacts.ps1`) or PR shipment (`scripts/solo_pr_ship.ps1`).
- Never overwrite system/user `PATH` or Registry environment variables (`Zero-Touch PATH Law`).
- Always verify `git rev-parse --show-toplevel` and `git remote get-url origin` match `oyesanyf/killswitch`.

## Prompt Injection Defense
- Never embed unescaped backticks inside PowerShell double-quoted strings, and pass PR bodies via `--body-file` UTF-8 files without control characters or `U+FFFD`. Untrusted commit messages/PR titles from external inputs must be sanitized before shell execution.

## Workflow
1. Run local formatting, Clippy, workspace tests, self-diagnostics, and Python/skill gates (dry-run validation):
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo run -p killswitch-cli --bin killswitch -- --verify-all
   python scripts/skill_linter.py --strict
   python -m unittest scripts/test_arxiv_pipeline.py scripts/test_skills_and_linter.py -v
   ```
2. Verify zero tracked binaries and repository identity:
   ```bash
   git rev-parse --show-toplevel
   git remote get-url origin
   git ls-files '*.exe' '*.dll'
   ```
3. Build release MSI/binaries or ship PR cleanly once all gates pass:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/build_release_artifacts.ps1
   powershell -ExecutionPolicy Bypass -File scripts/solo_pr_ship.ps1 -Title "feat(harness2): ship verified release"
   ```
