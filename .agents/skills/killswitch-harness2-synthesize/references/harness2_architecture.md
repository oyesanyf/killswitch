# Harness² Plane Separation & Invariants

1. **Plane 1 (Inline Firewall)**: Runs on real-time endpoints; `400ms` Ollama fallback keeps runtime non-blocking.
2. **Plane 2 (Propose & Compose)**: Proposers receive ONLY score-free `ArtifactTree`, evidence markdown, and `ModeDomainExperienceLibrary` Top-K BM25+Empirical-Bayes hints. `OllamaLocalProposer` keeps a `400ms` `/api/tags` probe and fails closed (`execution_failed: true`, `kept_base: true`) when offline.
3. **Plane 3 (Isolated Probe & Blind Selection)**:
   - `ArtifactTreeValidator::materialize_tree` checks `validate_sandbox_path` + `symlink_metadata`.
   - `KillSwitchAntiLeakFirewall` strips PII/secrets, strips oracle score strings from `RunView`, blocks holdout paths, and binds any confined subprocesses with `SandboxedAgentConfig { allow_network: false }`.
   - `BlindCandidateSelector` filters out `false_positives > 0`, `!reproducibility.is_strictly_reproducible()` (`n < 3` or flaky), or `!patch_delta_passed`, abstaining cleanly back to `"base"` on `PoolPolicy::FinalsAndBase`.
