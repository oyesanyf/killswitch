use killswitch_adjudication::epistemic_gate::{
    evaluate_suite_a_false_claims, evaluate_suite_b_patched_regressions,
};
use killswitch_adjudication::EdrBenchHarness;
use killswitch_telemetry::continuous_defense::run_paper2agent_accuracy_suite;
use killswitch_telemetry::dream_rsi::{
    export_airlocked_art_jsonl, run_dream_rsi_matched_seed_comparison, ReplayTrajectoryRecord,
};
use killswitch_telemetry::rl_stats::{
    dr_grpo_centered_advantages, group_has_positive_spread, DapoConfig, EmpiricalBayesEstimate,
    ANTI_REWARD_HACKING_FLOOR,
};
use killswitch_telemetry::semantic_dlp::PresidioGlinerPiiZeroGuard;

#[test]
fn test_harness2_empirical_rl_superiority_and_zero_false_promotion_suites() {
    // 1. Matched-seed 4-baseline statistical proof: DreamRSI_Learned beats Disabled, Random, Heuristic, NoLearning
    let bench = run_dream_rsi_matched_seed_comparison(24, 1001).expect("matched-seed benchmark");
    assert!(
        bench.vs_disabled_ci95.lower_95 > 0.0,
        "vs Disabled CI must exceed 0: {:?}",
        bench.vs_disabled_ci95
    );
    assert!(
        bench.vs_random_ci95.lower_95 > 0.0,
        "vs Random CI must exceed 0: {:?}",
        bench.vs_random_ci95
    );
    assert!(
        bench.vs_heuristic_ci95.lower_95 > 0.0,
        "vs Heuristic CI must exceed 0: {:?}",
        bench.vs_heuristic_ci95
    );
    assert!(
        bench.vs_no_learning_ci95.lower_95 > 0.0,
        "vs NoLearning CI must exceed 0: {:?}",
        bench.vs_no_learning_ci95
    );

    // 2. Empirical Bayes shrinkage bounds & Dr. GRPO zero-sum + DAPO safety floor
    let eb = EmpiricalBayesEstimate::compute(0.92, 0.48, 4, 8.0);
    assert!(eb.posterior_mean >= 0.48 && eb.posterior_mean <= 0.92);
    assert!(!group_has_positive_spread(&[0.5, 0.5, 0.5]));
    let adv = dr_grpo_centered_advantages(&[0.2, 0.9, 0.5, 0.8]);
    assert!(adv.iter().sum::<f64>().abs() < 1e-12);
    let dapo = DapoConfig::default();
    assert_eq!(dapo.shape_reward(1.0, 200, true), ANTI_REWARD_HACKING_FLOOR);

    // 3. Suite A false-promotion rate == 0.0 & Suite B patched regression FP == 0
    let suite_a = evaluate_suite_a_false_claims();
    assert_eq!(suite_a.dropped_count, 0);
    assert!((suite_a.confusion.false_promotion_rate() - 0.0).abs() < 1e-12);

    let harness = EdrBenchHarness::new();
    let suite_b = evaluate_suite_b_patched_regressions(&harness).expect("Suite B verdict");
    assert_eq!(suite_b.false_positives, 0);
    assert!(suite_b.reproducibility.is_strictly_reproducible());
    assert!(suite_b.patch_delta_passed);

    // 4. Airlocked .art.jsonl export + dynamically computed Paper2Agent suite
    let dir = tempfile::tempdir().expect("tempdir");
    let art = dir.path().join("emp.art.jsonl");
    let fake_tok = format!("{}{}", "sk_live_", "abcdefghijklmnopqrstuvwxyz012345");
    let written = export_airlocked_art_jsonl(
        &art,
        &[ReplayTrajectoryRecord {
            episode_id: "bench-ep-1".into(),
            seed: 1001,
            arm_index: 2,
            group_id: "g".into(),
            prompt_text: format!("scan token {}", fake_tok),
            response_text: "verified rule".into(),
            raw_reward: 0.94,
            token_len: 180,
            false_positives: 0,
            airlock_violation: false,
            is_validation: false,
        }],
    )
    .expect("airlocked export");
    assert_eq!(written, 1);
    let on_disk = std::fs::read_to_string(&art).unwrap();
    assert!(!on_disk.contains(&fake_tok));
    let (_, clean_proof) =
        PresidioGlinerPiiZeroGuard::scrub_secrets_and_pii_and_prove("clean text");
    assert!(clean_proof.zero_leakage_verified);

    let p2a = run_paper2agent_accuracy_suite();
    assert_eq!(p2a.status, "verified");
    assert_eq!(p2a.false_positive_rate_pct, 0.0);
}
