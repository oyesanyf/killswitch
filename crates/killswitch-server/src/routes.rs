//! # Axum Router Assembly & Middleware Stacking
//!
//! Exposes all dedicated endpoints with layered security middleware.

use axum::routing::{get, post};
use axum::Router;
use std::sync::Arc;

use crate::cage_substrate;
use crate::handlers;
use crate::middleware;
use crate::server::ServerState;

pub fn build_router(state: Arc<ServerState>) -> Router {
    let active_port = state
        .active_bound_port
        .load(std::sync::atomic::Ordering::SeqCst);
    let effective_port = if active_port != 0 {
        active_port
    } else {
        state.config.port
    };

    Router::new()
        // 0. Interactive WebUI Dashboard
        .route("/", get(crate::webui::get_webui_dashboard))
        .route("/ui", get(crate::webui::get_webui_dashboard))
        // 1. Containment & Status
        .route("/status", get(handlers::get_status))
        .route("/history", get(handlers::get_history))
        .route("/engage", post(handlers::post_engage))
        .route("/disarm", post(handlers::post_disarm))
        .route("/health-probe", post(handlers::post_health_probe))
        // 2. Orchestrator & Mode
        .route("/graph/step", post(handlers::post_graph_step))
        .route("/graph/state", get(handlers::get_graph_state))
        .route("/mode", post(handlers::post_mode))
        // 3. Telemetry & Octopus
        .route("/octopus/arms", get(handlers::get_octopus_arms))
        .route("/edr/ingest", post(handlers::post_edr_ingest))
        // 4. Native OS Service Lifecycle
        .route("/service/status", get(handlers::get_service_status))
        .route("/api/service/status", get(handlers::get_service_status))
        .route("/service/control", post(handlers::post_service_control))
        .route("/api/service/control", post(handlers::post_service_control))
        // 5. DLP Data Lineage Engine
        .route("/lineage/status", get(handlers::get_lineage_status))
        .route("/lineage/seed", post(handlers::post_lineage_seed))
        .route("/lineage/evaluate", post(handlers::post_lineage_evaluate))
        // 6. SWE-Bench Two-Gate (`FAIL_TO_PASS` + `PASS_TO_PASS`) Anti-Blind-KillSwitch Harness
        .route("/api/edr-bench/tasks", get(handlers::get_edr_bench_tasks))
        .route("/edr-bench/tasks", get(handlers::get_edr_bench_tasks))
        .route(
            "/api/killswitch-bench/tasks",
            get(handlers::get_edr_bench_tasks),
        )
        .route(
            "/api/edr-bench/evaluate",
            post(handlers::post_edr_bench_evaluate),
        )
        .route(
            "/edr-bench/evaluate",
            post(handlers::post_edr_bench_evaluate),
        )
        .route(
            "/api/killswitch-bench/evaluate",
            post(handlers::post_edr_bench_evaluate),
        )
        .route(
            "/api/edr-bench/ingest",
            post(handlers::post_edr_bench_evaluate),
        )
        .route("/edr-bench/ingest", post(handlers::post_edr_bench_evaluate))
        // 7. Connected Peers Inspection & 1-Click Disable/Enable Control
        .route("/peers/status", get(handlers::get_peers_status))
        .route("/api/peers/status", get(handlers::get_peers_status))
        .route("/peers/control", post(handlers::post_peers_control))
        .route("/api/peers/control", post(handlers::post_peers_control))
        // 8. Native TPM 2.0 Hardware Security & PCR Attestation
        .route("/tpm/status", get(handlers::get_tpm_status))
        .route("/api/tpm/status", get(handlers::get_tpm_status))
        .route("/tpm/seal", post(handlers::post_tpm_seal))
        .route("/api/tpm/seal", post(handlers::post_tpm_seal))
        // 9. NASA JPL F' (F Prime) Flight-Software Component & Rate-Group Supervision
        .route("/fprime/status", get(handlers::get_fprime_status))
        .route("/api/fprime/status", get(handlers::get_fprime_status))
        .route("/fprime/dispatch", post(handlers::post_fprime_dispatch))
        .route("/api/fprime/dispatch", post(handlers::post_fprime_dispatch))
        // 10. Dynamic OS-Query + Reinforcement Learning (RL) Traffic Learner & OpenAI/Anthropic Breakout Gate
        .route("/rl/status", get(handlers::get_rl_status))
        .route("/api/rl/status", get(handlers::get_rl_status))
        .route("/rl/learn", post(handlers::post_rl_learn))
        .route("/api/rl/learn", post(handlers::post_rl_learn))
        .route("/rl/benchmark", get(handlers::get_rl_benchmark))
        .route("/api/rl/benchmark", get(handlers::get_rl_benchmark))
        .route("/octopus/breakout", post(handlers::post_octopus_breakout))
        .route(
            "/api/octopus/breakout",
            post(handlers::post_octopus_breakout),
        )
        // 11. Adapted EDR Multi-Protocol Rate-Limit Backoff, RETE 3-Voter Ensemble & Agent Velocity Gate
        .route("/rate-limit/status", get(handlers::get_rate_limit_status))
        .route(
            "/api/rate-limit/status",
            get(handlers::get_rate_limit_status),
        )
        .route(
            "/rate-limit/evaluate",
            post(handlers::post_rate_limit_evaluate),
        )
        .route(
            "/api/rate-limit/evaluate",
            post(handlers::post_rate_limit_evaluate),
        )
        .route(
            "/rate-limit/allowlist",
            post(handlers::post_rate_limit_allowlist),
        )
        .route(
            "/api/rate-limit/allowlist",
            post(handlers::post_rate_limit_allowlist),
        )
        // 12. Continuous Security Architecture (Oyesanya 2026 Taxonomy, Vassilev Sisyphean Bound & MTTD/MTTR)
        .route("/resilience/status", get(handlers::get_resilience_status))
        .route(
            "/api/resilience/status",
            get(handlers::get_resilience_status),
        )
        .route(
            "/octopus/inspect-boundary",
            post(handlers::post_inspect_boundary),
        )
        .route(
            "/api/octopus/inspect-boundary",
            post(handlers::post_inspect_boundary),
        )
        // 13. Conformal Sequential Jailbreak Detection (Persist-L, SR-DKW, LayeredGuardrail)
        .route("/conformal/status", get(handlers::get_conformal_status))
        .route("/api/conformal/status", get(handlers::get_conformal_status))
        .route(
            "/conformal/evaluate",
            post(handlers::post_conformal_evaluate),
        )
        .route(
            "/api/conformal/evaluate",
            post(handlers::post_conformal_evaluate),
        )
        // 14. Research Breakout Ingestion, Verification, 4-Arm LangGraph Swarm & User Approval Menu
        .route("/research/status", get(handlers::get_research_status))
        .route("/api/research/status", get(handlers::get_research_status))
        .route(
            "/research/active-rules",
            get(handlers::get_research_active_rules),
        )
        .route(
            "/api/research/active-rules",
            get(handlers::get_research_active_rules),
        )
        .route(
            "/research/verify-accuracy",
            post(handlers::post_research_verify_accuracy),
        )
        .route(
            "/api/research/verify-accuracy",
            post(handlers::post_research_verify_accuracy),
        )
        .route(
            "/api/v1/research/verify-accuracy",
            post(handlers::post_research_verify_accuracy),
        )
        .route("/research/validate", post(handlers::post_research_validate))
        .route(
            "/api/research/validate",
            post(handlers::post_research_validate),
        )
        .route(
            "/research/novelty-check",
            post(handlers::post_research_novelty_check),
        )
        .route(
            "/api/research/novelty-check",
            post(handlers::post_research_novelty_check),
        )
        .route("/research/clear", post(handlers::post_research_clear))
        .route("/api/research/clear", post(handlers::post_research_clear))
        .route("/research/ingest", post(handlers::post_research_ingest))
        .route("/api/research/ingest", post(handlers::post_research_ingest))
        .route(
            "/research/langgraph-swarm",
            post(handlers::post_research_langgraph_swarm),
        )
        .route(
            "/api/research/langgraph-swarm",
            post(handlers::post_research_langgraph_swarm),
        )
        .route(
            "/research/candidates",
            get(handlers::get_research_candidates),
        )
        .route(
            "/api/research/candidates",
            get(handlers::get_research_candidates),
        )
        .route("/research/discover", post(handlers::post_research_discover))
        .route(
            "/api/research/discover",
            post(handlers::post_research_discover),
        )
        .route("/research/approve", post(handlers::post_research_approve))
        .route(
            "/api/research/approve",
            post(handlers::post_research_approve),
        )
        // 15. Continuous EDR Behavioral Anomaly, Stateful Process Lineage Tree & Statistical Baseline
        .route(
            "/edr/behavioral/status",
            get(handlers::get_edr_behavioral_status),
        )
        .route(
            "/api/edr/behavioral/status",
            get(handlers::get_edr_behavioral_status),
        )
        .route(
            "/edr/behavioral/ingest",
            post(handlers::post_edr_behavioral_ingest),
        )
        .route(
            "/api/edr/behavioral/ingest",
            post(handlers::post_edr_behavioral_ingest),
        )
        .route(
            "/edr/behavioral/scan-host",
            post(handlers::post_edr_behavioral_scan_host),
        )
        .route(
            "/api/edr/behavioral/scan-host",
            post(handlers::post_edr_behavioral_scan_host),
        )
        // 16. OshoosiClaw Migrated Modules: Oso/AWS R1-R5, APC, Tamper Guard & Cognitive Red-Team HITL
        .route(
            "/oso-aws-containment/status",
            get(handlers::get_oso_aws_containment_status),
        )
        .route(
            "/api/oso-aws-containment/status",
            get(handlers::get_oso_aws_containment_status),
        )
        .route(
            "/oso-aws-containment/watchdog-verify",
            post(handlers::post_oso_aws_watchdog_verify),
        )
        .route(
            "/api/oso-aws-containment/watchdog-verify",
            post(handlers::post_oso_aws_watchdog_verify),
        )
        .route(
            "/oso-aws-containment/evaluate-intersection",
            post(handlers::post_oso_aws_evaluate_intersection),
        )
        .route(
            "/api/oso-aws-containment/evaluate-intersection",
            post(handlers::post_oso_aws_evaluate_intersection),
        )
        .route("/apc/status", get(handlers::get_apc_status))
        .route("/api/apc/status", get(handlers::get_apc_status))
        .route("/apc/evaluate", post(handlers::post_apc_evaluate))
        .route("/api/apc/evaluate", post(handlers::post_apc_evaluate))
        .route(
            "/tamper-guard/status",
            get(handlers::get_tamper_guard_status_handler),
        )
        .route(
            "/api/tamper-guard/status",
            get(handlers::get_tamper_guard_status_handler),
        )
        .route("/hitl/status", get(handlers::get_hitl_status))
        .route("/api/hitl/status", get(handlers::get_hitl_status))
        .route("/hitl/pending", get(handlers::get_hitl_pending))
        .route("/api/hitl/pending", get(handlers::get_hitl_pending))
        .route("/hitl/evaluate", post(handlers::post_hitl_evaluate))
        .route("/api/hitl/evaluate", post(handlers::post_hitl_evaluate))
        .route("/hitl/approve", post(handlers::post_hitl_approve))
        .route("/api/hitl/approve", post(handlers::post_hitl_approve))
        .route("/hitl/reject", post(handlers::post_hitl_reject))
        .route("/api/hitl/reject", post(handlers::post_hitl_reject))
        // 17. Google Cybernetic Agent Governance Engine (CAGE, Tallam 2026 arXiv:2606.12320)
        .route("/cage/status", get(handlers::get_cage_status))
        .route("/api/cage/status", get(handlers::get_cage_status))
        .route("/cage/evaluate", post(handlers::post_cage_evaluate))
        .route("/api/cage/evaluate", post(handlers::post_cage_evaluate))
        .route(
            "/cage/compile-substrate",
            post(handlers::post_cage_compile_substrate),
        )
        .route(
            "/api/cage/compile-substrate",
            post(handlers::post_cage_compile_substrate),
        )
        .route("/cage/verify-trace", post(handlers::post_cage_verify_trace))
        .route(
            "/api/cage/verify-trace",
            post(handlers::post_cage_verify_trace),
        )
        // CAGE Interoperability Substrate & Cryptographic Quarantine Receipts
        .route("/.well-known/jwks.json", get(cage_substrate::handle_jwks))
        .route(
            "/v1/cage/quarantine",
            post(cage_substrate::handle_cage_quarantine),
        )
        .route(
            "/api/v1/cage/quarantine",
            post(cage_substrate::handle_cage_quarantine),
        )
        .route(
            "/v1/cage/release",
            post(cage_substrate::handle_cage_release),
        )
        .route(
            "/api/v1/cage/release",
            post(cage_substrate::handle_cage_release),
        )
        .route("/v1/cage/attest", get(cage_substrate::handle_cage_attest))
        .route(
            "/api/v1/cage/attest",
            get(cage_substrate::handle_cage_attest),
        )
        .route(
            "/v1/cage/normative-baseline/:region",
            get(cage_substrate::handle_conformal_baseline),
        )
        .route(
            "/api/v1/cage/normative-baseline/:region",
            get(cage_substrate::handle_conformal_baseline),
        )
        .route(
            "/v1/cage/conformal/validate",
            post(cage_substrate::handle_conformal_validate),
        )
        .route(
            "/api/v1/cage/conformal/validate",
            post(cage_substrate::handle_conformal_validate),
        )
        // 18. Signed Ring-0 Kernel Driver Loader (ELAM / Minifilter / eBPF) & Distributed Raft/Valkey Consensus
        .route("/ring0/status", get(handlers::get_ring0_status))
        .route("/api/ring0/status", get(handlers::get_ring0_status))
        .route(
            "/ring0/verify-driver",
            post(handlers::post_ring0_verify_driver),
        )
        .route(
            "/api/ring0/verify-driver",
            post(handlers::post_ring0_verify_driver),
        )
        .route("/consensus/status", get(handlers::get_consensus_status))
        .route("/api/consensus/status", get(handlers::get_consensus_status))
        .route("/consensus/propose", post(handlers::post_consensus_propose))
        .route(
            "/api/consensus/propose",
            post(handlers::post_consensus_propose),
        )
        // 19. Universal Protocol Isolation Catalog & 16-Domain Quarantine Matrix
        .route("/protocol-catalog", get(handlers::get_protocol_catalog))
        .route("/api/protocol-catalog", get(handlers::get_protocol_catalog))
        .route(
            "/api/protocols/catalog",
            get(handlers::get_protocol_catalog),
        )
        .route(
            "/protocol-catalog/domain",
            get(handlers::get_protocol_catalog_domain),
        )
        .route(
            "/api/protocol-catalog/domain",
            get(handlers::get_protocol_catalog_domain),
        )
        // 20. Siquery Relational SQL Discovery & Active EDR Audit Engine (R8 / SEC-5)
        .route("/siquery/query", post(handlers::post_siquery_query))
        .route("/api/siquery/query", post(handlers::post_siquery_query))
        .route("/siquery/tables", get(handlers::get_siquery_tables))
        .route("/api/siquery/tables", get(handlers::get_siquery_tables))
        .route("/siquery/edr-status", get(handlers::get_siquery_edr_status))
        .route(
            "/api/siquery/edr-status",
            get(handlers::get_siquery_edr_status),
        )
        .route(
            "/siquery/protect-sweep",
            post(handlers::post_siquery_protect_sweep),
        )
        .route(
            "/api/siquery/protect-sweep",
            post(handlers::post_siquery_protect_sweep),
        )
        .route(
            "/siquery/protection-sweep",
            post(handlers::post_siquery_protect_sweep),
        )
        .route(
            "/api/siquery/protection-sweep",
            post(handlers::post_siquery_protect_sweep),
        )
        // 21. Dynamic AgentSonar SQLite WAL Network Traffic-Shape & Shadow-AI Triage
        .route("/agentsonar/status", get(handlers::get_agentsonar_status))
        .route(
            "/api/agentsonar/status",
            get(handlers::get_agentsonar_status),
        )
        .route("/agentsonar/events", get(handlers::get_agentsonar_events))
        .route(
            "/api/agentsonar/events",
            get(handlers::get_agentsonar_events),
        )
        .route(
            "/agentsonar/agents",
            get(handlers::get_agentsonar_agents).post(handlers::post_agentsonar_agents),
        )
        .route(
            "/api/agentsonar/agents",
            get(handlers::get_agentsonar_agents).post(handlers::post_agentsonar_agents),
        )
        .route(
            "/agentsonar/ignore",
            get(handlers::get_agentsonar_ignore).post(handlers::post_agentsonar_ignore),
        )
        .route(
            "/api/agentsonar/ignore",
            get(handlers::get_agentsonar_ignore).post(handlers::post_agentsonar_ignore),
        )
        .route(
            "/agentsonar/browsers",
            get(handlers::get_agentsonar_browsers).post(handlers::post_agentsonar_browsers),
        )
        .route(
            "/api/agentsonar/browsers",
            get(handlers::get_agentsonar_browsers).post(handlers::post_agentsonar_browsers),
        )
        .route(
            "/agentsonar/heuristics",
            get(handlers::get_agentsonar_heuristics).post(handlers::post_agentsonar_heuristics),
        )
        .route(
            "/api/agentsonar/heuristics",
            get(handlers::get_agentsonar_heuristics).post(handlers::post_agentsonar_heuristics),
        )
        .route(
            "/agentsonar/triage",
            get(handlers::get_agentsonar_triage).post(handlers::post_agentsonar_triage),
        )
        .route(
            "/api/agentsonar/triage",
            get(handlers::get_agentsonar_triage).post(handlers::post_agentsonar_triage),
        )
        .route(
            "/agentsonar/classify",
            post(handlers::post_agentsonar_classify),
        )
        .route(
            "/api/agentsonar/classify",
            post(handlers::post_agentsonar_classify),
        )
        .route("/agentsonar/export", get(handlers::get_agentsonar_export))
        .route(
            "/api/agentsonar/export",
            get(handlers::get_agentsonar_export),
        )
        .route("/agentsonar/import", post(handlers::post_agentsonar_import))
        .route(
            "/api/agentsonar/import",
            post(handlers::post_agentsonar_import),
        )
        .route(
            "/agentsonar/osquery-schema",
            get(handlers::get_agentsonar_osquery_schema),
        )
        .route(
            "/api/agentsonar/osquery-schema",
            get(handlers::get_agentsonar_osquery_schema),
        )
        .route("/agentsonar/sample", post(handlers::post_agentsonar_sample))
        .route(
            "/api/agentsonar/sample",
            post(handlers::post_agentsonar_sample),
        )
        // 22. Recursive Harness², Epistemic Accuracy Gate, Dream-RSI & RFC 6962 Merkle Trail
        .route(
            "/api/harness/run",
            post(crate::harness_handlers::post_harness_run),
        )
        .route(
            "/api/harness/status",
            get(crate::harness_handlers::get_harness_status),
        )
        .route(
            "/api/harness/runs",
            get(crate::harness_handlers::get_harness_runs),
        )
        .route(
            "/api/harness/experience",
            get(crate::harness_handlers::get_harness_experience),
        )
        .route(
            "/api/accuracy/evaluate",
            post(crate::harness_handlers::post_accuracy_evaluate),
        )
        .route(
            "/api/accuracy/merkle",
            get(crate::harness_handlers::get_accuracy_merkle),
        )
        .route(
            "/api/accuracy/merkle/verify",
            post(crate::harness_handlers::post_accuracy_verify_inclusion),
        )
        .route(
            "/api/rl/dream-rsi-benchmark",
            post(crate::harness_handlers::post_dream_rsi_benchmark),
        )
        // Middleware Layers (applied bottom-up)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::control_plane_post_auth_middleware,
        ))
        .layer(axum::middleware::from_fn(middleware::rate_limit_middleware))
        .layer(middleware::cors_layer_for_port(effective_port))
        .layer(middleware::body_limit_layer(state.config.max_body_bytes))
        .layer(middleware::trace_layer())
        .with_state(state)
}
