# Siquery Allowed Relational Tables (`SiqueryEngine::list_tables`)

All queries validated by `scripts/validate_readonly_sql.py` and executed via `killswitch siquery "<SQL>"`
are strictly read-only (`PRAGMA query_only = ON;` + SQLite authorizer + `stmt.readonly()`).

## Host & OS Discovery Tables
- `arp_cache`, `authenticodes`, `autoruns`, `certificates`, `coding_tools`, `cpu_info`
- `defender_status`, `drivers`, `etc_hosts`, `file_events`, `firewall_rules`, `ide_extensions`
- `interface_address`, `interface_details`, `listening_ports`, `logged_in_users`, `logical_drives`
- `logon_sessions`, `network_interfaces`, `open_files`, `os_version`, `pipes`, `process_envs`
- `process_memory_map`, `process_open_files`, `process_open_sockets`, `processes`, `proxies`
- `routes`, `scheduled_tasks`, `services`, `shimcache`, `suid_binaries`, `system_info`
- `tcp_sockets`, `tpm_info`, `uptime`, `user_accounts`, `users`, `wmi_services`

## KillSwitch Active Telemetry Tables
- `agent_interceptions`: Hooked AI agent tool/command interception audit records
- `agentsonar_browser_procs`, `agentsonar_events`, `agentsonar_heuristics`, `agentsonar_known_agents`, `agentsonar_noise_domains`
- `circumvention_events`: Detected bypass attempts (DNS over HTTPS, LOLBins, encoding layering)
- `dlp_semantic_events`: Redacted semantic DLP events (SSNs, PANs, Crown Jewel deal/secret triggers)
- `edr_threats`: High-confidence EDR alerts pending or adjudicated
- `exec_events`: Subprocess spawn & exec ring-buffer telemetry
- `live_file_events`: Real-time filesystem watch events joined with DLP lineage
