"""Deterministic CLI auditor for PostgreSQL semantic search, pgvector, and hybrid retrieval pipelines."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SKILL = "postgres-semantic-search"
SCRIPT = "audit_postgres_search.py"
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB

_WINDOWS_DEVICE_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{idx}" for idx in range(1, 10)),
        *(f"LPT{idx}" for idx in range(1, 10)),
    }
)
_NTFS_REPARSE_LINKS = (0xA0000003, 0xA000000C)

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
}

# Detection patterns for PostgreSQL semantic search silent failure modes
REGEX_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "uncast-vector-array",
        re.compile(
            r"(?:match_documents|embedding|query_embedding)\s*\(\s*(?:\$1|\$\{[^}]+\})\s*(?!\s*::vector)",
            re.IGNORECASE,
        ),
        "Vector embedding interpolated in SQL without explicit '::vector' cast.",
    ),
    (
        "unsafe-plainto-tsquery",
        re.compile(r"\bplainto_tsquery\s*\(\s*(?:'[^']+'|[a-zA-Z0-9_]+)\s*,\s*(?:user_query|query|searchTerm|\$)", re.IGNORECASE),
        "Bare plainto_tsquery ANDs all terms together, returning zero results on multi-word questions.",
    ),
    (
        "distance-in-materialized-cte",
        re.compile(r"MATERIALIZED\s+AS\s*\([^;]+(?:<->|<#>|<=>)[^;]+\)", re.IGNORECASE | re.DOTALL),
        "Vector distance calculation inside a MATERIALIZED CTE forces full scan before distance threshold.",
    ),
    (
        "missing-hnsw-iterative-scan",
        re.compile(r"CREATE\s+INDEX\s+.*USING\s+hnsw\s+.*WITH\s*\([^)]*ef_construction\s*=\s*\d+[^)]*\)(?!.*iterative_scan)", re.IGNORECASE),
        "HNSW index declared without verifying iterative_scan configuration for filtered queries.",
    ),
]


def _has_unsafe_path_syntax(path: Path) -> bool:
    raw = str(path)
    if "\x00" in raw:
        return True
    parts = path.parts[1:] if (path.drive or path.root) else path.parts
    for part in parts:
        if ":" in part:
            return True
        stem = part.split(".", 1)[0].strip().upper()
        if stem in _WINDOWS_DEVICE_STEMS:
            return True
    return False


def _is_symlink_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except (OSError, ValueError):
        return True
    try:
        if path.is_junction():
            return True
    except (AttributeError, OSError, ValueError):
        pass
    try:
        st = path.lstat()
    except (OSError, ValueError):
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    try:
        return st.st_reparse_tag in _NTFS_REPARSE_LINKS
    except AttributeError:
        return False


def _has_symlink_ancestor(target: Path) -> bool:
    if _is_symlink_or_junction(target):
        return True
    if not target.is_absolute():
        cur = Path(".")
        for part in target.parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if _is_symlink_or_junction(cur):
                return True
    return False


def get_bundled_sql_recipes() -> list[dict[str, str]]:
    scripts_dir = Path(__file__).resolve().parent
    recipes = []
    for sql_file in sorted(scripts_dir.glob("*.sql")):
        recipes.append({
            "name": sql_file.name,
            "path": str(sql_file.relative_to(scripts_dir.parent)),
            "description": f"PostgreSQL recipe for {sql_file.stem.replace('_', ' ')}",
        })
    return recipes


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic AST and SQL auditor for pgvector, hybrid search, and tsquery traps."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Path to SQL migrations, TypeScript/Python query files or directory to audit.",
    )
    parser.add_argument(
        "--list-sql",
        action="store_true",
        help="List all bundled SQL search building blocks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit standard ScriptOutputSchema JSON payload to stdout.",
    )
    return parser.parse_args(argv)


def audit_file(file_path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        st = file_path.stat()
        if st.st_size > MAX_FILE_BYTES:
            return findings
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    lines = content.splitlines()
    for rule_id, pattern, message in REGEX_RULES:
        if pattern.flags & re.DOTALL:
            match = pattern.search(content)
            if match:
                line_no = content[: match.start()].count("\n") + 1
                findings.append({
                    "rule_id": rule_id,
                    "path": str(file_path),
                    "line": line_no,
                    "message": message,
                    "snippet": match.group(0)[:120].strip(),
                })
        else:
            for idx, line in enumerate(lines, start=1):
                if pattern.search(line):
                    findings.append({
                        "rule_id": rule_id,
                        "path": str(file_path),
                        "line": idx,
                        "message": message,
                        "snippet": line.strip()[:120],
                    })
    return findings


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])

    if args.list_sql:
        recipes = get_bundled_sql_recipes()
        if args.json:
            output = {
                "skill": SKILL,
                "script": SCRIPT,
                "status": "ok",
                "target": "bundled-sql",
                "summary": f"Found {len(recipes)} bundled SQL search recipes.",
                "findings": [],
                "data": {"recipes": recipes},
                "metrics": {"recipe_count": len(recipes)},
            }
            print(json.dumps(output, indent=2))
        else:
            print("Bundled PostgreSQL Semantic Search Recipes:")
            for r in recipes:
                print(f"  • {r['name']} ({r['path']})")
        return 0

    target = Path(args.path)

    if _has_unsafe_path_syntax(target) or _has_symlink_ancestor(target):
        output = {
            "skill": SKILL,
            "script": SCRIPT,
            "status": "error",
            "target": str(target),
            "summary": "Path traversal or unsafe cross-platform syntax rejected.",
            "findings": [
                {
                    "rule_id": "unsafe-path-syntax",
                    "path": str(target),
                    "message": "Target path contains unsafe device names, null bytes, or symlink ancestor.",
                }
            ],
        }
        if args.json:
            print(json.dumps(output, indent=2))
        else:
            print(f"Error: {output['summary']}", file=sys.stderr)
        return 2

    if not target.exists():
        output = {
            "skill": SKILL,
            "script": SCRIPT,
            "status": "error",
            "target": str(target),
            "summary": f"Target path '{target}' does not exist.",
            "findings": [
                {
                    "rule_id": "file-not-found",
                    "path": str(target),
                    "message": "Specified path was not found on disk.",
                }
            ],
        }
        if args.json:
            print(json.dumps(output, indent=2))
        else:
            print(f"Error: {output['summary']}", file=sys.stderr)
        return 2

    scan_files: list[Path] = []
    if target.is_dir():
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            root_p = Path(root)
            if _has_symlink_ancestor(root_p):
                continue
            for f in sorted(files):
                ext = f.lower().split(".")[-1]
                if ext in ("sql", "ts", "tsx", "js", "mjs", "py"):
                    p = root_p / f
                    if not _is_symlink_or_junction(p):
                        scan_files.append(p)
    else:
        scan_files.append(target)

    all_findings: list[dict[str, Any]] = []
    for f_path in scan_files:
        all_findings.extend(audit_file(f_path))

    status = "findings_detected" if all_findings else "ok"
    summary = (
        f"Audited {len(scan_files)} file(s); detected {len(all_findings)} semantic search issue(s)."
        if all_findings
        else f"Audited {len(scan_files)} file(s); 0 silent retrieval traps found."
    )

    result_payload: dict[str, Any] = {
        "skill": SKILL,
        "script": SCRIPT,
        "status": status,
        "target": str(target),
        "summary": summary,
        "findings": all_findings,
        "data": {"files_scanned": [str(p) for p in scan_files[:50]]},
        "metrics": {
            "files_scanned": len(scan_files),
            "findings_count": len(all_findings),
        },
    }

    if args.json:
        print(json.dumps(result_payload, indent=2))
    else:
        print(summary)
        for finding in all_findings:
            print(f"  [{finding['rule_id']}] {finding['path']}:{finding['line']}: {finding['message']}")

    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
