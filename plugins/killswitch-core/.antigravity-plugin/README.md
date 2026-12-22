# KillSwitch Core Antigravity Plugin

Bundles KillSwitch's 10 operational and research security skills alongside portable MCP access to `scripts/arxiv_langextract_mcp_server.py`.

## Included Skills
- `arxiv-langextract`
- `killswitch-harness2-synthesize`
- `killswitch-edr-triage`
- `killswitch-rule-ratchet`
- `killswitch-kernel-patcher`
- `killswitch-siquery-hunting`
- `killswitch-isolation-verify`
- `killswitch-epistemic-audit`
- `killswitch-dream-rsi`
- `killswitch-release-ship`

## Invariants
- Tier M (`requires_dry_run: true`) skills always execute dry-run validation before mutation.
- Runtime Harness² Experience Library stays airgapped in `data/experience_lib/`, separate from `.agents/skills/`.
- All read-only Siquery hunts are checked with `scripts/validate_readonly_sql.py`.
