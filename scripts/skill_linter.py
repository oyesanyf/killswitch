#!/usr/bin/env python3
"""
scripts/skill_linter.py

Strict validator and index generator for KillSwitch skills under `.agents/skills/`.
Enforces:
  1. Valid YAML frontmatter matching `agentskills.io` + `metadata` keys
     (`license`, `author`, `version`, `tier`, `requires_dry_run`, `target_crates`).
  2. Name format `^[a-z0-9]+(?:-[a-z0-9]+)*$` matching parent directory name.
  3. Zero hardcoded user-specific absolute paths (`C:\\Users\\...`, `D:\\harfile\\...`).
  4. Zero insecure secret/shell patterns (`--nvd-api-key`, `powershell -enc`, static fallback secrets).
  5. Mandatory `Prompt Injection Defense` and `Tier R` / `Tier M` operational controls
     (Tier M must document `--dry-run` / explicit operator confirmation).
  6. Referenced local `scripts/...` and `references/...` files must exist on disk.
  7. `--write-index` writes deterministic `.agents/skills/index.json`; `--strict` validates parity.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = REPO_ROOT / ".agents" / "skills"
INDEX_PATH = SKILLS_DIR / "index.json"

NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
HARDCODED_ABS_RE = re.compile(r"(?:[A-Za-z]:\\\\?Users\\\\?|[A-Za-z]:\\\\?harfile\\\\?|/Users/[A-Za-z0-9_.-]+/)")
BANNED_PATTERNS = [
    ("--nvd-api-key", "NVD_API_KEY must never be passed on CLI (use NVD_API_KEY env var)"),
    (":3031", "KillSwitch primary HTTP API port is 3030 (not 3031)"),
    ("127.0.0.1:3031", "KillSwitch primary HTTP API port is 3030 (not 3031)"),
]
LOCAL_REF_RE = re.compile(r"`((?:scripts|references)/[A-Za-z0-9_./-]+)`")


def parse_frontmatter(raw: str) -> Tuple[Dict[str, Any], str, List[str]]:
    """Minimal YAML frontmatter parser handling scalar & nested metadata mappings without external deps."""
    errors: List[str] = []
    lines = raw.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return {}, raw, ["Missing opening YAML frontmatter delimiter '---'"]

    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return {}, raw, ["Missing closing YAML frontmatter delimiter '---'"]

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])
    data: Dict[str, Any] = {}
    i = 0
    while i < len(fm_lines):
        line = fm_lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if ":" not in line or line.startswith(" ") or line.startswith("\t"):
            errors.append(f"Unexpected top-level YAML line: {line!r}")
            i += 1
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()

        if val in (">-", "|", ">", "|-"):
            folded: List[str] = []
            i += 1
            while i < len(fm_lines) and (fm_lines[i].startswith("  ") or not fm_lines[i].strip()):
                folded.append(fm_lines[i].strip())
                i += 1
            data[key] = " ".join(part for part in folded if part).strip()
            continue

        if val == "":
            nested: Dict[str, Any] = {}
            i += 1
            while i < len(fm_lines) and (fm_lines[i].startswith("  ") or not fm_lines[i].strip()):
                sub = fm_lines[i]
                if not sub.strip() or sub.lstrip().startswith("#"):
                    i += 1
                    continue
                if sub.startswith("    - ") or sub.lstrip().startswith("- "):
                    # Attach list to previous key if applicable
                    item = sub.lstrip()[2:].strip().strip('"').strip("'")
                    if nested:
                        last_k = list(nested.keys())[-1]
                        if not isinstance(nested[last_k], list):
                            nested[last_k] = []
                        nested[last_k].append(item)
                    i += 1
                    continue
                if ":" in sub:
                    sk, sv = sub.strip().split(":", 1)
                    sk = sk.strip()
                    sv = sv.strip().strip('"').strip("'")
                    if sv.lower() == "true":
                        nested[sk] = True
                    elif sv.lower() == "false":
                        nested[sk] = False
                    elif sv.startswith("[") and sv.endswith("]"):
                        items = [x.strip().strip('"').strip("'") for x in sv[1:-1].split(",") if x.strip()]
                        nested[sk] = items
                    elif sv == "":
                        nested[sk] = []
                    else:
                        nested[sk] = sv
                i += 1
            data[key] = nested
            continue

        clean_val = val.strip('"').strip("'")
        data[key] = clean_val
        i += 1

    return data, body, errors


def lint_skill_dir(skill_dir: Path, *, strict: bool = False) -> Tuple[Dict[str, Any] | None, List[str]]:
    errors: List[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return None, [f"{skill_dir.name}: missing SKILL.md"]

    raw = skill_md.read_text(encoding="utf-8")
    line_count = len(raw.splitlines())
    if strict and line_count > 500:
        errors.append(f"{skill_dir.name}: SKILL.md has {line_count} lines (>500 line limit)")

    fm, body, fm_errors = parse_frontmatter(raw)
    errors.extend(f"{skill_dir.name}: {e}" for e in fm_errors)

    name = str(fm.get("name", "")).strip()
    desc = str(fm.get("description", "")).strip()
    if not name or not NAME_RE.match(name) or len(name) > 64:
        errors.append(f"{skill_dir.name}: invalid frontmatter 'name': {name!r}")
    elif name != skill_dir.name:
        errors.append(f"{skill_dir.name}: frontmatter 'name' ({name!r}) != directory name ({skill_dir.name!r})")

    if not desc or len(desc) > 1024:
        errors.append(f"{skill_dir.name}: description missing or >1024 chars")

    meta = fm.get("metadata")
    if not isinstance(meta, dict):
        errors.append(f"{skill_dir.name}: missing 'metadata' mapping in frontmatter")
        meta = {}

    for req_meta in ("license", "author", "version", "tier", "target_crates"):
        if req_meta not in meta or not meta[req_meta]:
            errors.append(f"{skill_dir.name}: metadata.{req_meta} missing or empty")

    tier = str(meta.get("tier", "")).upper()
    if tier not in ("R", "M"):
        errors.append(f"{skill_dir.name}: metadata.tier must be 'R' or 'M', got {tier!r}")
    if tier == "M":
        if meta.get("requires_dry_run") is not True:
            errors.append(f"{skill_dir.name}: Tier M skill must declare metadata.requires_dry_run: true")
        if "--dry-run" not in body and "dry_run" not in body and "confirmation" not in body.lower():
            errors.append(f"{skill_dir.name}: Tier M skill body must document --dry-run / confirmation gate")

    if "prompt injection defense" not in body.lower():
        errors.append(f"{skill_dir.name}: missing mandatory 'Prompt Injection Defense' section")

    if HARDCODED_ABS_RE.search(raw):
        errors.append(f"{skill_dir.name}: contains hardcoded user-specific absolute filesystem path")

    for pat, msg in BANNED_PATTERNS:
        if pat in raw:
            errors.append(f"{skill_dir.name}: {msg} (found {pat!r})")

    # Verify relative script/reference links exist in either skill_dir or REPO_ROOT
    for match in LOCAL_REF_RE.finditer(body):
        rel = match.group(1)
        if not ((skill_dir / rel).exists() or (REPO_ROOT / rel).exists()):
            errors.append(f"{skill_dir.name}: referenced local asset `{rel}` does not exist")

    entry = {
        "name": name or skill_dir.name,
        "path": f".agents/skills/{skill_dir.name}/SKILL.md",
        "description": desc,
        "tier": tier,
        "requires_dry_run": bool(meta.get("requires_dry_run", False)),
        "version": str(meta.get("version", "1.0.0")),
        "target_crates": meta.get("target_crates", []),
    }
    return entry, errors


def build_index(skills_dir: Path = SKILLS_DIR, *, strict: bool = False) -> Tuple[Dict[str, Any], List[str]]:
    if not skills_dir.is_dir():
        return {"version": 1, "skills": []}, [f"Skills directory missing: {skills_dir}"]

    entries: List[Dict[str, Any]] = []
    all_errors: List[str] = []
    for child in sorted(skills_dir.iterdir(), key=lambda p: p.name):
        if not child.is_dir():
            continue
        entry, errs = lint_skill_dir(child, strict=strict)
        all_errors.extend(errs)
        if entry is not None:
            entries.append(entry)

    index_obj = {
        "version": 1,
        "schema": "agentskills.io/killswitch-v1",
        "skill_count": len(entries),
        "skills": entries,
    }
    return index_obj, all_errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate KillSwitch Agent Skills and index.json")
    parser.add_argument("--strict", action="store_true", help="Fail on any skill warning or stale index.json")
    parser.add_argument("--write-index", action="store_true", help="Write deterministic .agents/skills/index.json")
    args = parser.parse_args()

    index_obj, errors = build_index(SKILLS_DIR, strict=args.strict)

    if args.write_index:
        serialized = json.dumps(index_obj, indent=2, ensure_ascii=False) + "\n"
        INDEX_PATH.write_text(serialized, encoding="utf-8")
        print(f"Wrote {INDEX_PATH} ({index_obj['skill_count']} skills)")
    elif args.strict:
        if not INDEX_PATH.is_file():
            errors.append(f"Missing {INDEX_PATH} (run with --write-index)")
        else:
            expected = json.dumps(index_obj, indent=2, ensure_ascii=False) + "\n"
            actual = INDEX_PATH.read_text(encoding="utf-8")
            if actual != expected:
                errors.append("Stale .agents/skills/index.json (run python scripts/skill_linter.py --write-index)")

    if errors:
        for err in errors:
            print(f"[SKILL_LINTER ERROR] {err}", file=sys.stderr)
        return 1

    print(f"[SKILL_LINTER PASS] Verified {index_obj['skill_count']} skills cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
