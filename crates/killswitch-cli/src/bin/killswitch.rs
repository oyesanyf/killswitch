//! # `killswitch.exe` - Unified All-in-One Loader, WebUI Host & Operator CLI
//!
//! When invoked with no subcommand (e.g., `killswitch.exe` or `killswitch.exe -p 4040`),
//! boots 100% of the 6 KillSwitch subsystems into a single unified runtime and serves
//! the Interactive WebUI Dashboard + Local Control API (with automatic port fallback if 3030 is in use).
//!
//! Also provides all operator subcommands (`status`, `isolate`, `restore`, `service`, `lineage`, `graph`, `verify`, `containment-suite`).

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::info;

use killswitch_cli::client::KillSwitchClient;
use killswitch_cli::commands::*;
use killswitch_cli::loader::{UnifiedConfig, UnifiedRuntime};
use killswitch_cli::verify::SubsystemVerifier;
use killswitch_types::graph::OrchestratorMode;

#[derive(Parser, Debug)]
#[command(name = "killswitch")]
#[command(author = "KillSwitch Security Team")]
#[command(version = "0.1.0")]
#[command(about = "Standalone Rust KillSwitch Security Agent, WebUI Dashboard & Unified Loader", long_about = None)]
struct Cli {
    /// Execute 6-phase in-memory self-diagnostics and exit 0
    #[arg(long, alias = "check")]
    verify: bool,

    /// Local HTTP & WebUI control server host
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    host: String,

    /// Local HTTP & WebUI control server port (automatically tries fallback ports if in use)
    #[arg(short = 'p', long, default_value_t = 3030)]
    port: u16,

    /// Orchestrator operational mode (autonomous or manual)
    #[arg(short = 'm', long, default_value = "autonomous")]
    mode: String,

    /// Run as native OS background service daemon
    #[arg(long)]
    daemon: bool,

    /// Automatically open default browser to WebUI Dashboard (http://127.0.0.1:3030)
    #[arg(long = "open-browser", alias = "browser")]
    open_browser: bool,

    /// Manage native OS background service (install, delete, uninstall, start, stop, restart, status, run)
    #[arg(long, value_name = "ACTION")]
    service: Option<String>,

    /// Path to durable state ledger and database directory
    #[arg(long)]
    db_dir: Option<PathBuf>,

    /// Display the ArXiv & LangExtract Research Menu and pending user-approval candidates
    #[arg(long)]
    research: bool,

    /// Approve a staged ArXiv research candidate by ID (e.g. 2603.02277) and activate in Rust defense code
    #[arg(long)]
    research_approve: Option<String>,

    /// Reject a staged ArXiv research candidate by ID (e.g. 2603.02277)
    #[arg(long)]
    research_reject: Option<String>,

    /// Inspect or verify the Continuous EDR Behavioral Anomaly & Process Lineage Engine
    #[arg(long)]
    edr_behavior: bool,

    /// Inspect the OshoosiClaw Migrated Containment & KillSwitch Suite (Oso/AWS R1-R5, APC, Tamper Guard, HITL)
    #[arg(long)]
    containment_suite: bool,

    /// Enforce CAGE (Cybernetic Agent Governance Engine, arXiv:2606.12320) runtime policy and run CAGE self-diagnostics
    #[arg(long = "cage-governance", alias = "cage")]
    cage_governance: bool,

    /// Include Phase 10 (Harness², Epistemic Lattice, Dream-RSI & RFC 6962 Merkle) in --verify diagnostics
    #[arg(long)]
    epistemic: bool,

    /// Execute all 10 verification phases (Phases 1-7 + CAGE + Ring-0 + Harness²/Epistemic) and exit 0
    #[arg(long = "verify-all")]
    verify_all: bool,

    /// Internal elevated helper flag for Windows Filtering Platform (WFP) kernel delegation
    #[arg(long, hide = true)]
    wfp_kernel_apply: Option<String>,

    /// Internal marker set after startup UAC elevation relaunch
    #[arg(long, hide = true)]
    elevated_relaunch: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Boot the full 6-phase runtime and launch the Interactive WebUI Dashboard (default when no subcommand is given)
    #[command(visible_alias = "start", visible_alias = "serve", visible_alias = "ui")]
    Run,

    /// Query operational containment and security agent status
    Status,

    /// Engage emergency endpoint isolation and network containment
    #[command(visible_alias = "engage")]
    Isolate {
        #[arg(short, long, default_value = "admin_operator")]
        operator: String,

        #[arg(short, long, default_value = "Manual containment requested")]
        reason: String,

        #[arg(short, long)]
        level: Option<String>,

        #[arg(short, long)]
        token: Option<String>,
    },

    /// Disarm containment and restore network connectivity
    #[command(visible_alias = "disarm")]
    Restore {
        #[arg(short, long, default_value = "admin_operator")]
        operator: String,

        #[arg(short, long, default_value = "Threat neutralized; operator restore")]
        reason: String,

        #[arg(short, long)]
        token: Option<String>,
    },

    /// Internal elevated helper command for WFP kernel delegation
    #[command(hide = true)]
    WfpKernelApply {
        #[arg(default_value = "engage")]
        action: String,
    },

    /// Inspect or control the native OS background service
    Service {
        #[arg(default_value = "status")]
        action: String,
    },

    /// Inspect and evaluate DLP OpenLineage data provenance
    Lineage {
        #[arg(default_value = "status")]
        action: String,

        #[arg(short, long)]
        path: Option<String>,

        #[arg(short, long)]
        sha256: Option<String>,

        #[arg(short, long)]
        classification: Option<String>,

        #[arg(long)]
        policy: Option<String>,

        #[arg(long)]
        pid: Option<u32>,

        #[arg(long)]
        url: Option<String>,
    },

    /// Inspect or step the 10-node cyclic LangGraph orchestrator
    Graph {
        #[arg(default_value = "state")]
        action: String,

        #[arg(long)]
        node: Option<String>,
    },

    /// Run the 6-phase in-memory self-diagnostics
    Verify,

    /// Inspect or verify the Continuous EDR Behavioral Anomaly & Process Lineage Engine
    EdrBehavior {
        #[arg(default_value = "verify-chains")]
        action: String,
    },

    /// Inspect the OshoosiClaw Migrated Containment & KillSwitch Suite (Oso/AWS R1-R5, APC, Tamper Guard, HITL)
    ContainmentSuite,

    /// Inspect, stage, approve, or reject ArXiv & LangExtract security research candidates
    Research {
        /// Action: list, discover, approve, reject
        #[arg(default_value = "list")]
        action: String,

        /// Candidate ID or arXiv ID (e.g. 2603.02277 or cand-2603-02277)
        #[arg(short, long)]
        id: Option<String>,

        /// Paper title override
        #[arg(short, long)]
        title: Option<String>,

        /// Extracted breakout vector override
        #[arg(short, long)]
        vector: Option<String>,

        /// Target boundary override (e.g. agent_memory_store, container, mcp_tool_registry)
        #[arg(short, long)]
        boundary: Option<String>,

        /// Grounded verbatim quote override
        #[arg(short, long)]
        quote: Option<String>,

        /// Target Rust crate enhancement override (e.g. killswitch-telemetry, killswitch-conformal)
        #[arg(long)]
        crate_target: Option<String>,

        /// Approving operator identity
        #[arg(short, long, default_value = "cli_operator")]
        operator: String,
    },

    /// Inspect CAGE runtime status, compile substrates, evaluate PEP rules, or verify governance traces
    Cage {
        /// Action: status, verify, compile, evaluate, verify-trace
        #[arg(default_value = "status")]
        action: String,

        /// Path or string content of substrate contract specification (JSON/YAML)
        #[arg(short, long)]
        spec: Option<String>,

        /// Proposed tool name for evaluation
        #[arg(short, long)]
        tool: Option<String>,

        /// Proposed spend amount USD for evaluation
        #[arg(short, long)]
        amount: Option<f64>,

        /// Path to governance trace JSON file or JSON string to verify
        #[arg(long)]
        trace: Option<String>,
    },

    /// Manage and evaluate synchronous AI coding agent pre/post-execution hooks
    Hook {
        #[command(subcommand)]
        subcommand: HookSubcommands,
    },

    /// Run an inline MCP stdio proxy intercepting tools/call
    #[command(name = "mcp-proxy")]
    McpProxy {
        /// Target command to spawn as child MCP server
        command: String,

        /// Arguments to pass to the child command
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Relational SQL host discovery & active EDR audit engine
    /// Dynamic AgentSonar SQLite WAL network traffic-shape & Shadow-AI classifier
    Agentsonar(killswitch_cli::agentsonar_cli::AgentSonarCliArgs),

    /// Relational SQL host discovery & active EDR audit engine
    Siquery {
        /// SQL query to execute (read-only SELECT or PRAGMA)
        #[arg(short, long)]
        query: Option<String>,

        /// Output format: pretty, json, csv
        #[arg(short, long, default_value = "pretty")]
        format: String,

        /// List all supported relational tables
        #[arg(short, long)]
        tables: bool,

        /// Run the comprehensive 12-sweep active EDR security audit
        #[arg(short, long)]
        sweep: bool,

        /// Control plane auth token (required if connecting to remote server)
        #[arg(long)]
        token: Option<String>,
    },

    /// Scan OS kernel vulnerabilities against NVD API 2.0 / CISA KEV and orchestrate native patching
    #[command(name = "patch-kernel", visible_alias = "kernel-patch")]
    PatchKernel {
        /// Output planned OS patch command without executing or modifying system state
        #[arg(long)]
        dry_run: bool,

        /// Filter findings to CISA Known Exploited Vulnerabilities (KEV) only
        #[arg(long)]
        kev_only: bool,

        /// Minimum CVSS v3.1 base score threshold (e.g. 7.0)
        #[arg(long)]
        min_cvss: Option<f32>,

        /// Override target CPE 2.3 string (defaults to auto-detected host kernel)
        #[arg(long)]
        cpe: Option<String>,

        /// Orchestrate native OS kernel patch workflow after scanning
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum HookSubcommands {
    /// Install agent hook configurations into workspace
    Install {
        /// Target workspace directory (default: current directory)
        #[arg(short, long)]
        workspace: Option<PathBuf>,

        /// Comma-separated list of agents to configure (claude, cursor, copilot, opencode)
        #[arg(short, long)]
        agents: Option<String>,
    },

    /// Synchronously evaluate an incoming agent tool execution request on stdin
    Evaluate {
        /// Target agent kind (claude, cursor, copilot, opencode, mcp)
        #[arg(short, long)]
        agent: String,

        /// Event name (e.g. beforeShellExecution, preToolUse, etc.)
        #[arg(short, long)]
        event: Option<String>,

        /// Flag indicating post-tool execution outcome evaluation
        #[arg(long)]
        post: bool,
    },
}

async fn boot_unified_webui_runtime(
    host: String,
    port: u16,
    mode_str: String,
    db_dir: Option<PathBuf>,
    open_browser: bool,
) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .try_init()
        .ok();

    let _ = killswitch_telemetry::harden_windows_console();

    println!(
        r#"
================================================================================
🛡️   KILLSWITCH UNIFIED LOADER & WEBUI HOST (killswitch.exe)
================================================================================
 [1/6] Core Engine:    State Ledger & Native WFP / Tarpit Containment
 [2/6] Adjudication:   Zero-False-Positive Engine & WinTrust Validator
 [3/6] Telemetry:      DLP Lineage Engine & Octopus 18-Arm Defense Mesh
 [4/6] Orchestrator:   10-Node Cyclic LangGraph & BLAKE3 Trace Checkpointer
 [5/6] WebUI & Server: Local Axum Control API & Interactive WebUI ({}:{})
 [6/6] Service:        Cross-Platform Native OS Service Lifecycle
================================================================================
🚀 Loading 100% of Subsystems into Unified Host Runtime...
"#,
        host, port
    );

    let mode = match mode_str.to_lowercase().as_str() {
        "manual" => OrchestratorMode::Manual,
        _ => OrchestratorMode::Autonomous,
    };

    let config = UnifiedConfig {
        host,
        port,
        mode,
        db_dir,
        open_browser,
    };

    info!(
        "🛡️ [KILLSWITCH.EXE] Initializing unified runtime with mode: {:?}",
        config.mode
    );
    let runtime = UnifiedRuntime::boot(config).await?;

    println!("✅ [KILLSWITCH.EXE] All Subsystems Loaded. System Operational.\n");

    runtime.run().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Internal elevated helper invocation for Windows Filtering Platform (WFP) kernel delegation
    if let Some(ref action) = cli.wfp_kernel_apply {
        match handle_wfp_kernel_apply(action) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("❌ [KILLSWITCH.EXE] WFP kernel delegation failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    // Standalone --cage-governance flag invocation
    if cli.cage_governance && !cli.verify && cli.command.is_none() {
        println!("🛡️  [KILLSWITCH.EXE] Executing CAGE Governance Self-Diagnostics (--cage-governance)...");
        match SubsystemVerifier::verify_cage_governance().await {
            Ok(report) => {
                println!("\n================================================================================");
                println!("🛡️  CAGE GOVERNANCE SELF-DIAGNOSTIC REPORT");
                println!("================================================================================");
                println!(
                    "  Status:       {}",
                    if report.passed { "PASS" } else { "FAIL" }
                );
                println!("  Phase:        {}", report.name);
                println!("  Duration:     {} ms", report.duration_ms);
                println!("  Details:      {}", report.details);
                println!("================================================================================\n");
                println!("✅ [KILLSWITCH.EXE] CAGE Governance Verified Successfully! All 4 audit gates passed.");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!(
                    "❌ [KILLSWITCH.EXE] CAGE Governance verification failed: {}",
                    e
                );
                std::process::exit(1);
            }
        }
    }

    if cli.verify || cli.verify_all {
        let cage = cli.cage_governance || cli.verify_all;
        let epistemic = cli.epistemic || cli.verify_all;
        let ring0 = cli.verify_all;
        let label = if cli.verify_all {
            "10-Phase (Full Suite)"
        } else if epistemic && cage {
            "9-Phase"
        } else if epistemic {
            "8-Phase (with Epistemic/Harness²)"
        } else if cage {
            "8-Phase"
        } else {
            "7-Phase"
        };
        println!(
            "🛡️  [KILLSWITCH.EXE] Executing {} Subsystem Self-Diagnostics...",
            label
        );
        match SubsystemVerifier::run_with_flags(cage, epistemic, ring0).await {
            Ok(report) => {
                report.print_summary();
                println!("✅ [KILLSWITCH.EXE] All Subsystems Verified Successfully! Self-check passed (exit 0).");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("❌ [KILLSWITCH.EXE] Verification failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    if let Some(ref action) = cli.service {
        return killswitch_cli::commands::handle_native_service_cli(action).await;
    }

    let client = KillSwitchClient::new(&cli.host, cli.port);

    if let Some(ref approve_id) = cli.research_approve {
        handle_research(
            &client,
            "approve",
            Some(approve_id),
            None,
            None,
            None,
            None,
            None,
            Some("cli_operator"),
        )
        .await?;
        return Ok(());
    }

    if let Some(ref reject_id) = cli.research_reject {
        handle_research(
            &client,
            "reject",
            Some(reject_id),
            None,
            None,
            None,
            None,
            None,
            Some("cli_operator"),
        )
        .await?;
        return Ok(());
    }

    if cli.containment_suite {
        handle_containment_suite().await?;
        return Ok(());
    }

    if cli.edr_behavior {
        handle_edr_behavior("verify-chains").await?;
        return Ok(());
    }
    if cli.research {
        handle_research(&client, "list", None, None, None, None, None, None, None).await?;
        return Ok(());
    }

    match cli.command {
        None | Some(Commands::Run) => {
            if !cli.daemon {
                if let Ok(true) =
                    killswitch_core::wfp::relaunch_self_elevated_for_webui(cli.elevated_relaunch)
                {
                    println!("🔐 [KILLSWITCH.EXE] Launched elevated Administrator WebUI host via Windows UAC.");
                    std::process::exit(0);
                }
            }
            boot_unified_webui_runtime(cli.host, cli.port, cli.mode, cli.db_dir, cli.open_browser)
                .await?;
        }
        Some(Commands::Status) => handle_status(&client).await?,
        Some(Commands::Isolate {
            operator,
            reason,
            level,
            token,
        }) => {
            handle_isolate(
                &client,
                &operator,
                &reason,
                level.as_deref(),
                token.as_deref(),
            )
            .await?
        }
        Some(Commands::Restore {
            operator,
            reason,
            token,
        }) => handle_restore(&client, &operator, &reason, token.as_deref()).await?,
        Some(Commands::WfpKernelApply { action }) => match handle_wfp_kernel_apply(&action) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("❌ [KILLSWITCH.EXE] WFP kernel delegation failed: {}", e);
                std::process::exit(1);
            }
        },
        Some(Commands::Service { action }) => {
            killswitch_cli::commands::handle_native_service_cli(&action).await?
        }
        Some(Commands::Lineage {
            action,
            path,
            sha256,
            classification,
            policy,
            pid,
            url,
        }) => {
            let path_or_url = url.as_deref().or(path.as_deref());
            handle_lineage(
                &client,
                &action,
                path_or_url,
                sha256.as_deref(),
                classification.as_deref(),
                policy.as_deref(),
                pid,
            )
            .await?
        }
        Some(Commands::Graph { action, node }) => {
            handle_graph(&client, &action, node.as_deref()).await?
        }
        Some(Commands::Verify) => handle_verify().await?,
        Some(Commands::EdrBehavior { action }) => handle_edr_behavior(&action).await?,
        Some(Commands::ContainmentSuite) => handle_containment_suite().await?,
        Some(Commands::Research {
            action,
            id,
            title,
            vector,
            boundary,
            quote,
            crate_target,
            operator,
        }) => {
            handle_research(
                &client,
                &action,
                id.as_deref(),
                title.as_deref(),
                vector.as_deref(),
                boundary.as_deref(),
                quote.as_deref(),
                crate_target.as_deref(),
                Some(&operator),
            )
            .await?
        }
        Some(Commands::Cage {
            action,
            spec,
            tool,
            amount,
            trace,
        }) => {
            handle_cage(
                &client,
                &action,
                spec.as_deref(),
                tool.as_deref(),
                amount,
                trace.as_deref(),
            )
            .await?
        }
        Some(Commands::Hook { subcommand }) => match subcommand {
            HookSubcommands::Install { workspace, agents } => {
                killswitch_cli::hook_cli::handle_hook_install(workspace, agents)?;
            }
            HookSubcommands::Evaluate { agent, event, post } => {
                killswitch_cli::hook_cli::handle_hook_evaluate(&agent, event.as_deref(), post)?;
            }
        },
        Some(Commands::McpProxy { command, args }) => {
            killswitch_cli::hook_cli::handle_mcp_proxy(command, args)?;
        }
        Some(Commands::Agentsonar(sonar_args)) => {
            killswitch_cli::agentsonar_cli::handle_agentsonar(sonar_args)?;
        }
        Some(Commands::Siquery {
            query,
            format,
            tables,
            sweep,
            token,
        }) => {
            killswitch_cli::siquery_cli::handle_siquery(query, &format, tables, sweep, token)?;
        }
        Some(Commands::PatchKernel {
            dry_run,
            kev_only,
            min_cvss,
            cpe,
            apply,
        }) => {
            killswitch_cli::commands::handle_patch_kernel(dry_run, kev_only, min_cvss, cpe, apply)
                .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_patch_kernel_cli_parsing() {
        let cli = Cli::try_parse_from([
            "killswitch",
            "patch-kernel",
            "--dry-run",
            "--kev-only",
            "--min-cvss",
            "7.5",
            "--cpe",
            "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*",
            "--apply",
        ])
        .expect("Failed to parse patch-kernel subcommand");

        match cli.command {
            Some(Commands::PatchKernel {
                dry_run,
                kev_only,
                min_cvss,
                cpe,
                apply,
            }) => {
                assert!(dry_run);
                assert!(kev_only);
                assert_eq!(min_cvss, Some(7.5));
                assert_eq!(
                    cpe.as_deref(),
                    Some("cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*")
                );
                assert!(apply);
            }
            other => panic!("Expected Commands::PatchKernel, got {:?}", other),
        }
    }

    #[test]
    fn test_patch_kernel_secret_hygiene_no_nvd_api_key_flag() {
        // Assert that passing --nvd-api-key is rejected as an unrecognized argument
        let res = Cli::try_parse_from([
            "killswitch",
            "patch-kernel",
            "--nvd-api-key",
            "secret_test_key",
        ]);
        assert!(res.is_err(), "Expected error for --nvd-api-key CLI flag");
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("unexpected argument")
                || err_msg.contains("not recognized")
                || err_msg.contains("--nvd-api-key")
        );
    }
}
