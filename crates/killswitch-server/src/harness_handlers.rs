//! HTTP API handlers for Recursive Harness², Epistemic Accuracy Gate,
//! Dream-RSI Matched-Seed Benchmarking, and RFC 6962 Merkle Audit Trail.

use axum::extract::{ConnectInfo, Query, State};
use axum::Json;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use killswitch_adjudication::epistemic_gate::{
    evaluate_suite_a_false_claims, evaluate_suite_b_patched_regressions,
    DifferentialSecurityParserOracle,
};
use killswitch_adjudication::EdrBenchHarness;
use killswitch_core::merkle::MerkleAuditLog;
use killswitch_orchestrator::{
    save_harness_experience_atomic, RecursiveHarnessEngine, RecursiveHarnessRequest,
};
use killswitch_telemetry::dream_rsi::{
    run_dream_rsi_matched_seed_comparison, DreamRsiMatchedSeedBenchmarkReport,
};
use killswitch_telemetry::experience_library::ModeDomainExperienceLibrary;
use killswitch_telemetry::semantic_command::tokenize_command;
use killswitch_telemetry::sensitive_paths::normalize_path_for_inspection;
use killswitch_types::epistemic::{CommandPathOracleInput, CommandPathOraclePort};
use killswitch_types::harness::{ArtifactTree, HarnessMode, SecurityDomain};

use crate::auth::verify_control_plane_auth;
use crate::error::ServerError;
use crate::middleware::ControlPlaneAuthVerified;
use crate::server::ServerState;
use crate::types::{
    AccuracyEvaluateHttpRequest, AccuracyEvaluateHttpResponse, HarnessExperienceQuery,
    HarnessRunHttpRequest, HarnessRunHttpResponse, HarnessStatusResponse,
    MerkleAuditStatusResponse, MerkleInclusionVerifyRequest, MerkleInclusionVerifyResponse,
};

/// POST /api/harness/run
pub async fn post_harness_run(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    verified: Option<axum::Extension<ControlPlaneAuthVerified>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<HarnessRunHttpRequest>,
) -> Result<Json<HarnessRunHttpResponse>, ServerError> {
    if verified.is_none() {
        let _auth = verify_control_plane_auth(
            &state,
            &headers,
            req.token.as_deref(),
            req.caller_pid,
            connect_info.as_ref(),
            "/api/harness/run",
        )?;
    }

    let mode = req.mode.unwrap_or(HarnessMode::ParallelAgg);
    let domain = req.domain.unwrap_or(SecurityDomain::YaraEdrRules);
    let k = req.k.unwrap_or(2).clamp(1, 8);
    let dry_run = req.dry_run.unwrap_or(true);
    let run_id = format!("h2-{}", uuid::Uuid::new_v4());
    let task_id = req.task_id.unwrap_or_else(|| "ks-ebpf-0001".to_string());
    let evidence_markdown = req.evidence_markdown.unwrap_or_else(|| {
        "Detect eBPF container escape accessing /proc/1/ns with BPF_PROG_TYPE".to_string()
    });

    let h_req = RecursiveHarnessRequest {
        run_id: run_id.clone(),
        task_id,
        mode,
        domain,
        k,
        base_tree: req.base_tree.unwrap_or_else(ArtifactTree::new),
        evidence_markdown,
        ollama_endpoint: req.ollama_endpoint,
        n_trials: 3,
    };

    // Clone scratch copies for dry-run preview or mutate live state when committed
    let mut lib = {
        let guard = state.experience_libraries.read().await;
        guard
            .get(&(mode, domain))
            .cloned()
            .unwrap_or_else(|| ModeDomainExperienceLibrary::new(mode, domain))
    };
    let mut opt = state.dream_optimizer.read().await.clone();
    let mut merkle_tmp = if dry_run {
        state.merkle_audit_log.read().await.clone()
    } else {
        MerkleAuditLog::new()
    };

    let out = if dry_run {
        RecursiveHarnessEngine::new()
            .execute(h_req, Some(&mut lib), Some(&mut merkle_tmp), Some(&mut opt))
            .await
            .map_err(|e| ServerError::Internal(format!("Harness² dry-run failed: {}", e)))?
    } else {
        let mut merkle_guard = state.merkle_audit_log.write().await;
        let out = state
            .harness_engine
            .execute(
                h_req,
                Some(&mut lib),
                Some(&mut *merkle_guard),
                Some(&mut opt),
            )
            .await
            .map_err(|e| ServerError::Internal(format!("Harness² execution failed: {}", e)))?;
        drop(merkle_guard);

        {
            let mut exp_guard = state.experience_libraries.write().await;
            exp_guard.insert((mode, domain), lib.clone());
        }
        *state.dream_optimizer.write().await = opt;
        state.harness_runs.write().await.push(out.summary.clone());
        let _ = save_harness_experience_atomic(&lib, &state.experience_storage_dir);
        out
    };

    let root_hex = out.summary.merkle_root_hex.clone();
    Ok(Json(HarnessRunHttpResponse {
        success: out.selection.ok,
        dry_run,
        summary: out.summary,
        selection: out.selection,
        budget: out.budget,
        retrieved_experience_ids: out.retrieved_experience_ids,
        merkle_root_hex: root_hex,
    }))
}

/// GET /api/harness/status
pub async fn get_harness_status(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<HarnessStatusResponse>, ServerError> {
    let runs = state.harness_runs.read().await.clone();
    let total_runs = runs.len();
    let recent_runs: Vec<_> = runs.into_iter().rev().take(20).collect();

    let mut partition_counts = BTreeMap::new();
    {
        let exp_guard = state.experience_libraries.read().await;
        for ((mode, domain), lib) in exp_guard.iter() {
            partition_counts.insert(
                format!("{}:{}", mode.as_str(), domain.as_str()),
                lib.entries.len(),
            );
        }
    }

    let dream = state.dream_optimizer.read().await.clone();
    let merkle = state.merkle_audit_log.read().await;

    Ok(Json(HarnessStatusResponse {
        total_runs,
        recent_runs,
        experience_partition_counts: partition_counts,
        merkle_tree_size: merkle.tree_size(),
        merkle_root_hex: merkle.merkle_root_hex(),
        dream_generation: dream.generation,
        dream_promoted_updates: dream.promoted_updates,
        dream_best_val_reward: dream.best_val_reward,
    }))
}

/// GET /api/harness/runs
pub async fn get_harness_runs(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let runs = state.harness_runs.read().await.clone();
    Ok(Json(serde_json::json!({
        "total": runs.len(),
        "runs": runs,
    })))
}

/// GET /api/harness/experience
pub async fn get_harness_experience(
    State(state): State<Arc<ServerState>>,
    Query(q): Query<HarnessExperienceQuery>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let mode = match q.mode.as_deref() {
        Some("seq") | Some("sequential_seq") => HarnessMode::SequentialSeq,
        _ => HarnessMode::ParallelAgg,
    };
    let domain = match q.domain.as_deref() {
        Some("cedar_containment_policies") => SecurityDomain::CedarContainmentPolicies,
        Some("agentsonar_heuristics") => SecurityDomain::AgentSonarHeuristics,
        Some("rust_guard_snippets") => SecurityDomain::RustGuardSnippets,
        Some("offline_agent_eval_config") => SecurityDomain::OfflineAgentEvalConfig,
        _ => SecurityDomain::YaraEdrRules,
    };

    let guard = state.experience_libraries.read().await;
    let query_str = q.query.unwrap_or_default();
    let top_k = q.top_k.unwrap_or(10).clamp(1, 50);

    if let Some(lib) = guard.get(&(mode, domain)) {
        let items: Vec<serde_json::Value> = if query_str.trim().is_empty() {
            lib.entries
                .iter()
                .take(top_k)
                .map(|e| serde_json::to_value(e).unwrap_or(serde_json::Value::Null))
                .collect()
        } else {
            lib.retrieve_top_k(&query_str, top_k)
                .into_iter()
                .map(|(e, score)| {
                    serde_json::json!({
                        "score": score,
                        "entry": e,
                    })
                })
                .collect()
        };
        Ok(Json(serde_json::json!({
            "mode": mode.as_str(),
            "domain": domain.as_str(),
            "count": items.len(),
            "entries": items,
        })))
    } else {
        Ok(Json(serde_json::json!({
            "mode": mode.as_str(),
            "domain": domain.as_str(),
            "count": 0,
            "entries": [],
        })))
    }
}

/// POST /api/accuracy/evaluate
pub async fn post_accuracy_evaluate(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    verified: Option<axum::Extension<ControlPlaneAuthVerified>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<AccuracyEvaluateHttpRequest>,
) -> Result<Json<AccuracyEvaluateHttpResponse>, ServerError> {
    if verified.is_none() {
        let _auth = verify_control_plane_auth(
            &state,
            &headers,
            req.token.as_deref(),
            req.caller_pid,
            connect_info.as_ref(),
            "/api/accuracy/evaluate",
        )?;
    }

    let suite_a_summary = evaluate_suite_a_false_claims();
    *state.accuracy_gate_latest.write().await = Some(suite_a_summary.clone());

    let harness = EdrBenchHarness::new();
    let suite_b_verdict = evaluate_suite_b_patched_regressions(&harness)
        .map_err(|e| ServerError::Internal(format!("Suite B failed: {}", e)))?;

    let differential_oracle = if let Some(cmd) = req.command_line.as_ref() {
        let oracle = DifferentialSecurityParserOracle;
        let caller_tokens = req.tokenized_args.unwrap_or_else(|| tokenize_command(cmd));
        let norm_path = req
            .normalized_path
            .or_else(|| req.raw_path.as_deref().map(normalize_path_for_inspection));
        Some(oracle.inspect_differential(&CommandPathOracleInput {
            raw_command: cmd.clone(),
            tokenized_args: caller_tokens,
            raw_path: req.raw_path,
            normalized_path: norm_path,
            binary_bytes: None,
        }))
    } else {
        None
    };

    Ok(Json(AccuracyEvaluateHttpResponse {
        success: suite_a_summary.dropped_count == 0
            && (suite_a_summary.confusion.false_promotion_rate() - 0.0).abs() < 1e-12
            && suite_b_verdict.false_positives == 0,
        suite_a_summary,
        suite_b_verdict,
        differential_oracle,
    }))
}

/// GET /api/accuracy/merkle
pub async fn get_accuracy_merkle(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<MerkleAuditStatusResponse>, ServerError> {
    let merkle = state.merkle_audit_log.read().await;
    let sth = merkle.sign_tree_head(&state.signing_key, None);
    let sth_signature_valid = sth.verify(Some(&state.signing_key.verifying_key()));

    Ok(Json(MerkleAuditStatusResponse {
        tree_size: merkle.tree_size(),
        sha256_merkle_root_hex: merkle.merkle_root_hex(),
        blake3_root_commitment: merkle.blake3_root_commitment(),
        signed_tree_head: sth,
        sth_signature_valid,
        containment_leaves_count: merkle.containment_leaves.len(),
        trajectory_leaves_count: merkle.trajectory_leaves.len(),
    }))
}

/// POST /api/accuracy/merkle/verify
pub async fn post_accuracy_verify_inclusion(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    verified: Option<axum::Extension<ControlPlaneAuthVerified>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<MerkleInclusionVerifyRequest>,
) -> Result<Json<MerkleInclusionVerifyResponse>, ServerError> {
    if verified.is_none() {
        let _auth = verify_control_plane_auth(
            &state,
            &headers,
            req.token.as_deref(),
            req.caller_pid,
            connect_info.as_ref(),
            "/api/accuracy/merkle/verify",
        )?;
    }

    let merkle = state.merkle_audit_log.read().await;
    let proof = merkle.generate_inclusion_proof(req.leaf_index).ok();
    let proof_valid = proof
        .as_ref()
        .map(MerkleAuditLog::verify_inclusion_proof)
        .unwrap_or(false);

    Ok(Json(MerkleInclusionVerifyResponse {
        leaf_index: req.leaf_index,
        tree_size: merkle.tree_size(),
        proof_valid,
        proof,
    }))
}

/// POST /api/rl/dream-rsi-benchmark
pub async fn post_dream_rsi_benchmark(
    State(state): State<Arc<ServerState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    verified: Option<axum::Extension<ControlPlaneAuthVerified>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<DreamRsiMatchedSeedBenchmarkReport>, ServerError> {
    if verified.is_none() {
        let body_tok = body.get("token").and_then(|v| v.as_str());
        let caller_pid = body
            .get("caller_pid")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok());

        let _auth = verify_control_plane_auth(
            &state,
            &headers,
            body_tok,
            caller_pid,
            connect_info.as_ref(),
            "/api/rl/dream-rsi-benchmark",
        )?;
    }

    let num_seeds = body
        .get("num_seeds")
        .and_then(|v| v.as_u64())
        .unwrap_or(20)
        .clamp(12, 100) as usize;
    let seed_offset = body
        .get("seed_offset")
        .and_then(|v| v.as_u64())
        .unwrap_or(42);

    let report =
        run_dream_rsi_matched_seed_comparison(num_seeds, seed_offset).ok_or_else(|| {
            ServerError::Internal("Dream-RSI matched-seed comparison failed".to_string())
        })?;
    Ok(Json(report))
}
