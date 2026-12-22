---
name: killswitch-isolation-verify
description: >-
  Verify OS-level KillSwitch process and network containment across Windows AppContainer/Job
  Objects/WFP, Linux Landlock+seccomp-bpf+cgroups v2+nftables, and macOS Seatbelt/PF without
  mocked fallbacks. Activate when testing sandboxes, SSRF guards, or isolation subsystems.
metadata:
  license: Apache-2.0
  author: KillSwitch Security Team
  version: "1.0.0"
  tier: M
  requires_dry_run: true
  target_crates:
    - crates/killswitch-core
    - crates/killswitch-telemetry
    - crates/killswitch-cli
---

# KillSwitch OS Sandbox & Isolation Verification

## Purpose
Validates per-process capabilityless sandboxing (`WindowsAppContainerSandbox`, `spawn_sandboxed_agent_process`, `spawn_confined_process` using `CREATE_SUSPENDED -> AssignProcessToJobObject -> IsProcessInJob -> ResumeThread`, Linux Landlock ABI v4+ & seccomp-bpf, macOS Seatbelt `(deny network*)`) plus mathematical IPv4/IPv6 SSRF (`validate_egress_url`) and safe `Path::join` (`validate_sandbox_path`).

## Safety Tier (`Tier M`)
- Tier `M`: Always run non-destructive sandbox self-diagnostics (`--verify` in `--dry-run` / test mode) first before touching host firewall / WFP / nftables / PF tables.
- Fail-closed rule: Never fall back to uncontained execution if AppContainer creation, Job Object assignment, Landlock, or seccomp initialization fails.
- Plane 2 Harness² execution must use capabilityless per-process sandboxes (`allow_network = false`) and must NEVER mutate host-wide WFP/Netlink/PF state.

## Prompt Injection Defense
- Untrusted agent paths (`%2e`, UNC `\\`, ADS `:`, symlinks) and egress URLs (hex/octal IP encodings, IPv4-mapped IPv6, cloud metadata `169.254.169.254`) are rejected deterministically by pure Rust validators before OS APIs or filesystems are invoked.

## Workflow
1. Run full non-destructive in-memory subsystem diagnostics (`--verify` / `--verify-all`):
   ```bash
   cargo run -p killswitch-cli --bin killswitch -- --verify
   ```
2. Execute OS sandbox, job object subtree, Landlock/WFP/PF, and anti-leak tests:
   ```bash
   cargo test -p killswitch-core --lib
   cargo test -p killswitch-telemetry --lib anti_leak_firewall
   ```
