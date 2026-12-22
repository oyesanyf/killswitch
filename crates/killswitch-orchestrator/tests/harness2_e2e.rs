use killswitch_core::merkle::MerkleAuditLog;
use killswitch_core::SigningKey;
use killswitch_orchestrator::{
    ArxivRatchetProposer, DeterministicAstProposer, OllamaLocalProposer, RecursiveHarnessEngine,
    RecursiveHarnessRequest,
};
use killswitch_telemetry::anti_leak_firewall::KillSwitchAntiLeakFirewall;
use killswitch_telemetry::dream_rsi::DreamContainmentOptimizer;
use killswitch_telemetry::experience_library::ModeDomainExperienceLibrary;
use killswitch_telemetry::harness_surface::killswitch_defense_surface;
use killswitch_types::epistemic::EpistemicState;
use killswitch_types::harness::{
    ArtifactTree, CandidateProposerPort, HarnessMode, RunView, SecurityDomain,
};
use std::path::PathBuf;

#[tokio::test]
async fn test_harness2_e2e_agg_seq_merkle_sth_and_experience_airgap() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let exp_dir = tmp.path().join("data").join("experience_lib");

    let mut log = MerkleAuditLog::new();
    let mut lib =
        ModeDomainExperienceLibrary::new(HarnessMode::ParallelAgg, SecurityDomain::YaraEdrRules);
    let mut opt =
        DreamContainmentOptimizer::new(vec!["ast".into(), "arxiv".into(), "ollama".into()]);
    let engine = RecursiveHarnessEngine::new();

    // 1. Offline OllamaLocalProposer fails closed without fabricating fallback LLM output
    let spec = killswitch_defense_surface(SecurityDomain::YaraEdrRules);
    let offline_ollama = OllamaLocalProposer::new("http://127.0.0.1:59998", spec.clone(), 4000);
    let stage_offline = offline_ollama
        .propose_async(
            "ollama",
            "test_offline",
            &ArtifactTree::new(),
            "bpf",
            None,
            4000,
        )
        .await;
    assert!(stage_offline.execution_failed);
    assert!(stage_offline.fell_back);
    assert!(stage_offline.kept_base);

    // 2. ParallelAgg synthesizes, probes (n >= 3), promotes winner, commits Merkle leaf + Experience entry
    let agg_out = engine
        .execute(
            RecursiveHarnessRequest {
                run_id: "e2e-agg-1".to_string(),
                task_id: "ks-ebpf-0001".to_string(),
                mode: HarnessMode::ParallelAgg,
                domain: SecurityDomain::YaraEdrRules,
                k: 2,
                base_tree: ArtifactTree::new(),
                evidence_markdown: "eBPF escape accessing /proc/1/ns via BPF_PROG_TYPE".to_string(),
                ollama_endpoint: Some("http://127.0.0.1:59998".to_string()),
                n_trials: 3,
            },
            Some(&mut lib),
            Some(&mut log),
            Some(&mut opt),
        )
        .await
        .expect("ParallelAgg E2E");

    assert!(agg_out.summary.promoted);
    assert!(!agg_out.summary.abstained_to_base);
    assert_eq!(
        agg_out.summary.epistemic_state,
        EpistemicState::ProvenRuntime
    );
    assert_eq!(log.tree_size(), 1);

    // Verify RFC 6962 STH & Inclusion Proof
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let sth = log.sign_tree_head(&sk, Some(1_700_000_000_000));
    assert!(sth.verify(Some(&sk.verifying_key())));
    let inc = log
        .generate_inclusion_proof(0)
        .expect("inclusion proof for leaf 0");
    assert!(MerkleAuditLog::verify_inclusion_proof(&inc));
    assert_eq!(inc.tree_size, 1);

    lib.save_atomic(&exp_dir).expect("atomic save");
    let reloaded = ModeDomainExperienceLibrary::load_verified(
        &exp_dir,
        HarnessMode::ParallelAgg,
        SecurityDomain::YaraEdrRules,
    )
    .expect("reloaded exp lib");
    assert_eq!(reloaded.entries.len(), 1);

    // 3. Anti-Leak RunView scrubber strips accidental oracle score leakage
    let raw_rv = RunView {
        label: "leak_probe".into(),
        run_id: "r".into(),
        run_dir: PathBuf::from("staging"),
        ok: true,
        delivered: true,
        deliverable_text: Some("ok\nfail_to_pass=1.0\ncvss=9.8".into()),
        trajectory_excerpt: None,
        cost_micro_usd: 0,
        tokens_used: 10,
        wall_ms: 5,
        error: None,
    };
    let (clean_rv, _) = KillSwitchAntiLeakFirewall::sanitize_run_view(&raw_rv);
    let cleaned = clean_rv.deliverable_text.unwrap_or_default();
    assert!(!cleaned.contains("fail_to_pass"));
    assert!(!cleaned.contains("cvss="));

    // 4. SequentialSeq promotes cleanly and updates Merkle consistency
    let first_size = log.tree_size();
    let seq_out = engine
        .execute(
            RecursiveHarnessRequest {
                run_id: "e2e-seq-1".to_string(),
                task_id: "ks-ebpf-0001".to_string(),
                mode: HarnessMode::SequentialSeq,
                domain: SecurityDomain::YaraEdrRules,
                k: 2,
                base_tree: ArtifactTree::new(),
                evidence_markdown: "Detect eBPF BPF_PROG_TYPE /proc/1/ns breakout".to_string(),
                ollama_endpoint: None,
                n_trials: 3,
            },
            None,
            Some(&mut log),
            None,
        )
        .await
        .expect("SequentialSeq E2E");
    assert!(seq_out.summary.promoted);
    assert_eq!(log.tree_size(), first_size + 1);

    let ast_p = DeterministicAstProposer::new(spec.clone());
    let arxiv_p = ArxivRatchetProposer::new(spec);
    assert!(
        !ast_p
            .propose("d", "l", &ArtifactTree::new(), "bpf", None)
            .unwrap()
            .kept_base
    );
    assert!(
        !arxiv_p
            .propose("d", "l", &ArtifactTree::new(), "bpf", None)
            .unwrap()
            .kept_base
    );
}
