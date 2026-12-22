//! # `killswitch-telemetry`
//!
//! Enterprise EDR Telemetry, Nonlinear Phase-Lock Lyapunov Divergence Monitor,
//! Causal and Attack Graphs, Canaries/Watchdog/Honeytokens, Octopus Multi-Ring
//! Agent Containment, Oso 3-Way Intersection + AWS R1-R5 Containment KillSwitch,
//! Bounded Agents APC (`arXiv:2608.15888`), Tamper Guard, Cognitive Red-Team HITL,
//! Signed Ring-0 Kernel Driver Loader (`ELAM / Minifilter / eBPF`), Distributed
//! Multi-Node Raft/Valkey Consensus Storage, and 100% OpenTelemetry & OpenLineage
//! DLP Data Lineage Engine.

pub mod agent_hooks;
pub mod agentsonar;
pub mod attack;
pub mod bounded_agents_apc;
pub mod cage_governance;
pub mod canary;
pub mod causal;
pub mod circumvention;
pub mod continuous_defense;
pub mod correlator;
pub mod distributed_consensus;
pub mod edr_behavioral;
pub mod honeytokens;
pub mod jcs;
pub mod octopus;
pub mod oso_aws_containment;
pub mod otel_lineage;
pub mod phaselock;
pub mod rate_limit_backoff;
pub mod ring0_driver_loader;
pub mod rl_traffic;
pub mod semantic_command;
pub mod semantic_dlp;
pub mod sensitive_paths;
pub mod siquery;
pub mod tamper_and_process_killswitch;
pub mod watchdog;

// Re-exports for clean ergonomics
pub use agent_hooks::{
    clear_interceptions, evaluate_hook_synchronously, extract_wire_agent_id,
    extract_wire_arguments, extract_wire_command, extract_wire_cwd, extract_wire_exit_code,
    extract_wire_file_path, extract_wire_session_id, extract_wire_source_agent_id,
    extract_wire_stderr, extract_wire_tool_name, extract_wire_tool_response,
    format_claude_response, format_copilot_response, format_cursor_response,
    format_mcp_error_response, format_opencode_response, get_recent_interceptions,
    install_agent_hooks, parse_claude_request, parse_copilot_request, parse_cursor_request,
    parse_mcp_call_request, parse_opencode_request, record_interception_event,
    snapshot_interceptions, AgentInterceptionRecord, HookEvaluationDecision, HookEventType,
    NormalizedHookRequest, SupportedAgentKind, AGENT_INTERCEPTION_CAPACITY,
    AGENT_INTERCEPTION_EVENTS, GLOBAL_CORRELATOR,
};
pub use agentsonar::{
    default_agentsonar_db_path, domain_matches_pattern, extract_dns_qname, extract_tls_sni,
    generate_osquery_atc_schema, glob_match_case_insensitive, global_agentsonar_engine,
    init_agentsonar_db, parse_tcp_packet, resolve_safe_db_path, run_external_classifier,
    ActiveFlow, AgentRule, AgentSonarEngine, AgentSonarStatusReport, DynamicRuleSet, FlowEvent,
    FlowKey, HeuristicWeights, HeuristicWeightsPatch, ParsedTcpSegment, ProcSocketResolver,
    TriageCandidate, TriageDecision, GLOBAL_AGENTSONAR_ENGINE,
};
pub use attack::{
    AttackGraphMatcher, AttackPattern, AttackSequenceEvaluation, AttackStage, ProcessTimelineEvent,
};
pub use bounded_agents_apc::{
    bounded_agents_apc_cedar_policies, classify_action_class, compute_action_hash,
    compute_hmac_sha256_hex, default_enterprise_apc_scope, global_apc_pdp,
    resource_pattern_matches, ApcActionRequest, ApcDecision, ApcPolicyDecisionPoint, ApcScope,
    ApcStatusSummary, ApprovalToken, AuthorizationEnvelope, BudgetState, CompositionChecker,
    DelegationBudgetSpec, EnvelopeSealedError, EvidenceRecord, EvidenceSink, ExecutedActionEvent,
    IntentEnforcementMode, IntentSpec, KTupleRestriction, KTupleStep, PairwiseRestriction,
};
pub use cage_governance::{
    export_cage_governance_trace_v1, global_cage_kernel, AtomicFiscalBarrier, CageDecisionReceipt,
    CageEvaluationRequest, CageEvaluationResponse, CageEvidenceEntry, CageEvidenceWriter,
    CageGovernanceKernel, CageKernelStatusReport, CageTier, CageTraceVerifier, CageVerdict,
    CageWarrantToken, CompiledSubstrateArtifact, Cumulative24hTracker, FinanceBoundingBarrier,
    GovernanceTraceEvent, GovernanceTraceEventType, HealthcareDoseBarrier, HitlConsensusApproval,
    KeyedCumulative24hTracker, SubstrateCompiler, SubstrateFormat, SubstrateNorm,
    TraceConformanceReport, CTRL_CBF_DOSE_001, CTRL_CBF_FINANCE_001, CTRL_CONF_001,
    CTRL_CONSENSUS_REQUIRED, CTRL_FTRA_001, CTRL_OPA_005, CTRL_STPA_UCA1, CTRL_STPA_UCA2,
    CTRL_STPA_UCA3, CTRL_STPA_UCA4, CTRL_WARRANT_INVALID, CTRL_WARRANT_REQUIRED,
    FISCAL_CAP_EXCEEDED,
};
pub use canary::{CanaryAuditReport, CanaryDecoyFile, CanaryManager};
pub use causal::{CausalEdge, CausalEdgeKind, CausalNodeType, CausalSecurityGraph};
pub use circumvention::{
    classify_denial_pattern, evaluate_denial_outcome, is_cross_boundary_invocation, observe_denial,
    CircumventionAlert, DenialPatternKind, DynamicDenialSignal, TemporalCircumventionCorrelator,
    TemporalCircumventionEngine,
};
pub use continuous_defense::{
    canonical_research_rule_id, clear_all_ingested_research_rules,
    detect_verified_code_repo_from_texts, global_continuous_defense, is_current_research_arxiv_id,
    list_ingested_research_rules, normalize_base_arxiv_id, register_ingested_research_rule,
    remove_ingested_research_rule, restore_default_research_rules, run_paper2agent_accuracy_suite,
    safe_arxiv_abs_url, synthesize_rust_guard_snippet, validate_research_rule_acceptance,
    BoundaryDirection, BoundaryInspectionVerdict, BoundaryViolationIncident,
    BreakoutTaxonomyCategory, ContinuousDefenseEngine, IngestedResearchDefenseRule,
    LlmFusionArmReport, OperationalResilienceReport, OperationalResilienceTracker,
    Paper2AgentAccuracySuiteResult, ResearchAcceptanceVerdict, RuleAccuracyReport,
    CODE_REPO_PRIORITY_BOOST,
};
pub use correlator::{EventCorrelator, ProcessCorrelationContext};
pub use distributed_consensus::{
    command_to_resp_tokens, encode_resp_command, global_consensus_cluster,
    ClusterLineageTaintRecord, ConsensusCommand, ConsensusProposalOutcome,
    DistributedConsensusStatus, QuorumNodeVote, RaftClusterCoordinator, RaftLogEntry, RaftPeerNode,
    RaftRole, RequestVoteRequest, RequestVoteResponse, CLUSTER_FISCAL_CAP_EXCEEDED,
};
pub use edr_behavioral::{
    evaluate_deterministic_mitre_ioas, global_edr_behavioral_engine, AccountRole,
    BaselineAnomalyDeviation, EdrBehavioralEngine, EdrBehavioralStatusReport, EdrContainmentAction,
    EdrSensorTelemetryEvent, EdrThreatNarrative, LineageChainViolation, MitreIoaFinding,
    OsSensorMechanism, ProcessLineageNode, StatefulProcessLineageTree, WelfordBaselineMetric,
};
pub use honeytokens::{HoneytokenManager, HoneytokenRecord, HoneytokenType, NativeEphemeralTrap};
pub use jcs::{canonicalize_jcs, canonicalize_jcs_string, JcsError};
pub use octopus::{
    validate_egress_url, validate_sandbox_path, ArmContainmentRing, ArmRingConfig, ArmRingRegistry,
    ArmState, BehavioralBreakoutVerdict, BreakoutDefenseCoordinator, CapabilityToken,
    DataBreakoutVerdict, HomologicalAuditReport, HomologicalBoundaryAuditor, MeshGuard,
    MeshWatchOutSignal, OperationalContainmentVerdict, TechnicalBreakoutVerdict,
    UnifiedBreakoutEvaluation, VerifiedMeshMessage,
};
pub use oso_aws_containment::{
    action_requires_hitl_step_up, default_compliant_containment_snapshot,
    global_oso_aws_containment, issue_hitl_step_up_ticket, role_static_capabilities,
    verify_hitl_step_up_ticket, AgentClusterServiceState, ContainmentEnvironmentSnapshot,
    DelegatingUserContext, HitlStepUpTicket, KillSwitchTerminationReport, OsoAuthzDecision,
    OsoAwsContainmentEngine, OsoAwsContainmentStatusReport, RagDocumentChunk, RagFilterResult,
    RouteTableEntry, SecurityGroupEgressRule, TaskScopeEnvelope, WatchdogAssessmentReport,
};
pub use otel_lineage::{
    DatasetRole, DlpClassification, DlpPolicy, EgressVerdict, EndpointLineageEngine, FileKey,
    FileTaintState, LineageEngineConfig, OpenLineageDataset, OpenLineageDatasetFacets, ProcessKey,
    ProcessTaintState, TaintBaggage, W3cTraceContext,
};
pub use phaselock::{
    compute_shannon_entropy, compute_syscall_phase_metric, PerPidPhaseLockMonitor,
    PhaseLockManager, PhaseSpaceConfig, PhaseSpaceVerdict,
};
pub use rate_limit_backoff::{
    calculate_exponential_backoff_ms, global_agent_velocity_limiter, global_rate_limit_ensemble,
    global_rete_engine, rfc6298_next_rto_ms, rfc6298_rto_after_attempts_ms, rfc9002_next_pto_ms,
    AgentCallRecord, AgentSessionWindow, AgentVelocityRateLimiter, AgentVelocityVerdict,
    BackoffEvaluationReport, CorrelatedEvidenceBundle, CurveFitResult, DeterministicPhysicsVoter,
    EdrAction, GenerativeLlmVoter, GoogleApiBackoffAnalyzer, HarEntrySample, HarFlowFact,
    NetworkProtocol, OpenJevDecisionVoter, OsqueryProcessFact, RateLimitAllowlist,
    RateLimitReleaseEntry, RateLimitVoterEnsemble, ReaBinaryFact, ReteEngine, VoterConsensus,
    VoterVerdict,
};
pub use ring0_driver_loader::{
    build_canonical_ebpf_elf_object, build_canonical_signed_pe_sys_image, compute_sha256_hex,
    global_ring0_manager, query_live_host_ring0_inventory, verify_linux_ebpf_elf_binary,
    verify_windows_pe_sys_binary, EbpfElfVerificationReport, EdrArchitectureClassification,
    HostKernelDriverInventory, PeSysVerificationReport, Ring0DeploymentManager,
    Ring0DriverStatusReport, Ring0KernelEventFrame, Ring0Posture, KILLSWITCH_BPFFS_PIN_ROOT,
    KILLSWITCH_MINIFILTER_ALTITUDE, KILLSWITCH_MINIFILTER_PORT,
};
pub use rl_traffic::{
    query_live_os_process_sockets, run_empirical_rl_benchmark, ConfidenceInterval95,
    LearnedDestinationProfile, OsQueryProcessSocketRow, PolicyEvaluationMetrics,
    RlEmpiricalBenchmarkReport, RlPolicyPersistenceSnapshot, RlTrafficAction, RlTrafficDecision,
    RlTrafficLearner, TrafficFeatureVector, RL_ENVIRONMENT_BACKEND_LABEL,
};
pub use semantic_command::{
    parse_semantic_command, parse_semantic_command_with_probe, tokenize_command,
    DynamicBinaryMetadataProbe, ElevationRequirement, PrivilegeEquivalenceClass, SemanticCommand,
};
pub use semantic_dlp::{
    luhn_check, query_recent_semantic_events, record_semantic_event,
    scan_payload_for_semantic_entities, volatile_scrub_bytes, GlinerSpanMatch, GlinerSpanNerEngine,
    PresidioGlinerPiiZeroGuard, RedactXStructuredValidator, SemanticDlpClassification,
    SemanticDlpEngine, SemanticDlpEntity, SemanticDlpRecord, SemanticDlpVerdict,
    SemanticEntityKind, SemanticEntityMatch, SemanticSensitivityLevel, ZkBftQuarantineProof,
    LIVE_SEMANTIC_DLP_EVENTS, MAX_LIVE_SEMANTIC_EVENTS,
};
pub use sensitive_paths::{
    classify_sensitive_system_path, normalize_path_for_inspection, scan_for_sensitive_system_path,
    scan_json_for_sensitive_path, SensitiveCredentialStoreKind,
};
pub use siquery::{
    record_live_file_event, register_lineage_file_events_hook, register_lineage_open_files_hook,
    FileEventRecord, LineageFileEventsHook, LineageOpenFilesHook, SiqueryEngine, SiqueryRow,
    LIVE_FILE_EVENTS, SIQUERY_LAST_TELEMETRY,
};
pub use tamper_and_process_killswitch::{
    begin_database_maintenance_lease, compute_hardened_console_mode,
    compute_maintenance_auth_token, evaluate_hitl_card, expected_blast_radius_token,
    flush_console_input, get_tamper_guard_status, global_agent_process_table,
    global_cognitive_redteam, harden_windows_console, is_console_mode_hardened,
    is_maintenance_window_active, scan_for_visual_deception, AgentProcess, AgentStatus,
    BlastRadiusDiff, CognitiveRedTeamAssessment, CognitiveRedTeamInterceptor,
    CognitiveRedTeamStatus, EdrExecutableTamperGuard, HitlApprovalReceipt, HitlApprovalState,
    HitlCardEvaluation, HitlDeceptionIndicator, IrreversibleMutationType, IrreversibleStateChange,
    LocalMySqlTamperGuard, MaintenanceLeaseGuard, MeshTaintLevel, PendingExecutionGraphNode,
    PolymorphicChallenge, PolymorphicChallengePublic, ProcessTable, StoredPendingHitlAction,
    TamperCheckOutcome, TamperGuardStatusReport, KILLSWITCH_ACTIVE,
};
pub mod anti_leak_firewall;
pub mod dream_rsi;
pub mod experience_library;
pub mod harness_budget;
pub mod harness_selector;
pub mod harness_surface;
pub mod rl_stats;
pub use anti_leak_firewall::{AntiLeakVerdict, KillSwitchAntiLeakFirewall};
pub use dream_rsi::{
    export_airlocked_art_jsonl, run_dream_rsi_matched_seed_comparison, AdaptiveProbeBandit,
    ContainmentChainSkill, ContainmentChainSkillLibrary, ContainmentExperiencePlaybook,
    DreamContainmentOptimizer, DreamRsiMatchedSeedBenchmarkReport, PlaybookLesson,
    ReplayTrajectoryRecord,
};
pub use experience_library::{
    ExperienceEntry, ModeDomainExperienceLibrary, DEFAULT_EXPERIENCE_LIB_REL,
};
pub use harness_budget::{
    BudgetExhaustedReason, BudgetReservationGuard, BudgetSnapshot, HarnessBudgetLedger,
    HarnessBudgetSpec, TaskStatus,
};
pub use harness_selector::{BlindCandidateSelector, SurgicalMinimalityTieBreaker};
pub use harness_surface::{
    agent_sandbox_harness_surface, killswitch_defense_surface, ArtifactTreeValidator,
    SurfaceValidationReport,
};
pub use rl_stats::{
    dr_grpo_centered_advantages, group_has_positive_spread, student_t_critical_95, BetaPosterior,
    DapoConfig, DirichletPrior, EmpiricalBayesEstimate, PairedDifferenceCi95,
    ANTI_REWARD_HACKING_FLOOR,
};
pub use watchdog::{HardwareWatchdog, MemoryPressureLevel, WatchdogConfig};
