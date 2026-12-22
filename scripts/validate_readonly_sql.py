#!/usr/bin/env python3
"""
scripts/validate_readonly_sql.py

Clean-room pre-flight validator for KillSwitch `killswitch siquery` read-only host hunts.
Enforces strict read-only guarantees matching `killswitch_telemetry::siquery::SiqueryEngine`:
  - Permits ONLY single-statement `SELECT` / `WITH ... SELECT` / `PRAGMA` queries.
  - Rejects stacked statements (`;`), SQL comment injection (`--`, `/*`), and all DML/DDL keywords
    (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `REPLACE`, `ATTACH`, `DETACH`,
     `VACUUM`, `REINDEX`, `LOAD_EXTENSION`).
  - Checks referenced `FROM` / `JOIN` tables against the canonical 51-table `SiqueryEngine::list_tables()` set.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import List, Set, Tuple

SIQUERY_ALLOWED_TABLES: Set[str] = {
    "agent_interceptions",
    "agentsonar_browser_procs",
    "agentsonar_events",
    "agentsonar_heuristics",
    "agentsonar_known_agents",
    "agentsonar_noise_domains",
    "arp_cache",
    "authenticodes",
    "autoruns",
    "certificates",
    "circumvention_events",
    "coding_tools",
    "cpu_info",
    "defender_status",
    "dlp_semantic_events",
    "drivers",
    "edr_threats",
    "etc_hosts",
    "exec_events",
    "file_events",
    "firewall_rules",
    "ide_extensions",
    "interface_address",
    "interface_details",
    "listening_ports",
    "live_file_events",
    "logged_in_users",
    "logical_drives",
    "logon_sessions",
    "network_interfaces",
    "open_files",
    "os_version",
    "pipes",
    "process_envs",
    "process_memory_map",
    "process_open_files",
    "process_open_sockets",
    "processes",
    "proxies",
    "routes",
    "scheduled_tasks",
    "services",
    "shimcache",
    "suid_binaries",
    "system_info",
    "tcp_sockets",
    "tpm_info",
    "uptime",
    "user_accounts",
    "users",
    "wmi_services",
}

FORBIDDEN_SQL_KEYWORDS = {
    "insert",
    "update",
    "delete",
    "drop",
    "alter",
    "create",
    "replace",
    "attach",
    "detach",
    "vacuum",
    "reindex",
    "load_extension",
}


def strip_single_quoted_literals(sql: str) -> str:
    """Replaces `'...'` literals with `''` so keyword checks ignore benign string filters."""
    return re.sub(r"'(?:''|[^'])*'", "''", sql)


def validate_readonly_sql(sql: str) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    trimmed = (sql or "").strip()
    if not trimmed:
        return False, ["SQL query cannot be empty"]

    # Reject SQL comments cleanly
    stripped_literals = strip_single_quoted_literals(trimmed)
    if "--" in stripped_literals or "/*" in stripped_literals or "*/" in stripped_literals:
        errors.append("SQL comments (-- or /* */) are prohibited")

    # Allow at most one optional trailing semicolon; forbid stacked statements
    body = stripped_literals[:-1].strip() if stripped_literals.endswith(";") else stripped_literals
    if ";" in body:
        errors.append("Stacked multi-statement SQL (';') is prohibited")

    lower = body.lower().lstrip()
    if not (lower.startswith("select ") or lower.startswith("with ") or lower.startswith("pragma ")):
        errors.append("Only SELECT, WITH ... SELECT, or PRAGMA read-only statements are permitted")

    # Word-boundary forbidden keyword scan outside quoted string literals
    tokens = set(re.findall(r"[a-z_][a-z0-9_]*", lower))
    bad_kws = sorted(tokens & FORBIDDEN_SQL_KEYWORDS)
    if bad_kws:
        errors.append(f"Forbidden mutating/unsafe SQL keywords detected: {bad_kws}")

    # Verify CTE alias exclusion when validating FROM/JOIN tables
    cte_names = set(re.findall(r"\b(?:with|,)\s+([a-z_][a-z0-9_]*)\s+as\s*\(", lower))
    referenced = re.findall(r"\b(?:from|join)\s+([a-z_][a-z0-9_]*)", lower)
    unknown_tables = [
        tbl
        for tbl in referenced
        if tbl not in SIQUERY_ALLOWED_TABLES and tbl not in cte_names and not tbl.startswith("pragma_")
    ]
    if unknown_tables:
        errors.append(f"Unknown Siquery table(s) not in allowlist: {sorted(set(unknown_tables))}")

    return len(errors) == 0, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate read-only KillSwitch Siquery SQL")
    parser.add_argument("sql", help="SQL query string to validate")
    args = parser.parse_args()

    ok, errors = validate_readonly_sql(args.sql)
    print(json.dumps({"valid": ok, "errors": errors}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
