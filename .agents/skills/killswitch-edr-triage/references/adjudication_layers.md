# KillSwitch 5-Layer Zero-False-Positive Adjudication

1. **System PID Protection**: Critical kernel/OS PIDs (`System` PID 4, immutable kernel threads) veto immediately (`VetoReason::CriticalSystemPid`).
2. **Protected Binary BLAKE3 Hash Inventory**: Locally protected toolchain hashes veto when no active LOTL/exploit indicators are attached.
3. **Authenticode & Catalog Trust**: WinTrust/catalog signing vetoes benign executables unless active LOLBin/exfiltration telemetry is present (`powershell -enc`, `python3 -c`, credential access).
4. **Autonomous REA 4-Layer Engine**: Binary format + path traversal + counter-AI string sanitization (`inspect_binary_format_safe`, `validate_rea_target_path`, `scan_and_sanitize_counter_ai_strings`).
5. **Multi-Voter Consensus & Epistemic Gate**: `MultiVoterConsensusEngine` requires multi-class corroboration (`independent_classes >= 3` and high consensus confidence) for `ConfirmedThreat`, wrapped via `adjudicate_with_epistemic_gate` in `AdjudicatedDecisionEnvelope`.
