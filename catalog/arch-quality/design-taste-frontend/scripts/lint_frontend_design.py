"""Deterministic frontend anti-slop and visual design auditor (pure stdlib)."""

from __future__ import annotations

import argparse
import json
import re
import stat
import sys
from pathlib import Path
from typing import Any

SKILL = "design-taste-frontend"
SCRIPT = "lint_frontend_design.py"

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "coverage",
    ".taste-skill",
    ".turbo",
    "vendor",
    "tests",
    "test",
    "docs",
}
SCAN_EXTS = {
    ".html",
    ".htm",
    ".css",
    ".scss",
    ".less",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".vue",
    ".svelte",
    ".astro",
    ".mdx",
}
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_LENGTH = 4096

_NTFS_REPARSE_LINKS = (0xA0000003, 0xA000000C)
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

# Rule definitions: (rule_id, regex, severity, impact, message)
RULES: list[tuple[str, re.Pattern[str], str, str, str]] = [
    (
        "banned-gradient-fill",
        re.compile(r"(?:linear|radial|conic)-gradient\(|\bbg-(?:gradient|linear|radial|conic)-", re.IGNORECASE),
        "error",
        "Decorative gradient fill degrades typographic clarity and signals generic AI aesthetics.",
        "Replace gradient fill with solid tone, deliberate neutral scrim, or authentic imagery.",
    ),
    (
        "banned-gradient-text",
        re.compile(r"bg-clip-text|background-clip\s*:\s*text|text-transparent", re.IGNORECASE),
        "error",
        "Clipped gradient text is an overused template tell that hurts readability.",
        "Use solid, high-contrast foreground color instead of gradient text clipping.",
    ),
    (
        "banned-monospace-font",
        re.compile(
            r"\bfont-mono\b|font-family\s*:[^;{}]*(?:mono\b|monospace)|(?:JetBrains|Geist|IBM\+?Plex|Space|DM|Fira)[+_ ]?Mono",
            re.IGNORECASE,
        ),
        "error",
        "Monospace font used outside literal code blocks signals unconsidered AI defaults.",
        "Restrict monospace to actual code/terminal blocks; choose intentional display and body fonts.",
    ),
    (
        "banned-eyebrow-label",
        re.compile(
            r'class(?:Name)?\s*=\s*["\'`{][^"\'`}]*\b(?:eyebrow|kicker|overline|pretitle|section-label|section-tag)\b|\.(?:eyebrow|kicker|section-label)\b\s*[{,]',
            re.IGNORECASE,
        ),
        "error",
        "Eyebrow labels above headings clutter visual hierarchy.",
        "Remove eyebrow kicker; allow the main heading and spatial balance to lead the composition.",
    ),
    (
        "banned-decorative-shadow",
        re.compile(
            r"box-shadow\s*:\s*(?!none|0 0 #0000|var\(--tw)|\bshadow-(?:sm|md|lg|xl|2xl|inner)\b|drop-shadow\(",
            re.IGNORECASE,
        ),
        "error",
        "Resting box shadows create artificial muddy elevation instead of clean editorial structure.",
        "Remove resting shadows; use background surface differentiation or border lines only where functional.",
    ),
    (
        "banned-claude-palette",
        re.compile(r"#(?:d97757|da7756|c15f3c|cc785c|bd5d3a|f0eee6|faf9f5|f5f4ed|eeece2|e8e6dc)\b", re.IGNORECASE),
        "error",
        "Default cream and terracotta color tokens signal unprompted AI model aesthetic defaults.",
        "Adopt a custom researched palette suited specifically to this subject and industry.",
    ),
    (
        "banned-purple-accent",
        re.compile(
            r"#(?:6366f1|8b5cf6|7c3aed|a855f7|4f46e5|a78bfa|818cf8|9333ea|6d28d9|c084fc)\b|\b(?:bg|text|border|fill|stroke)-(?:purple|violet|indigo|fuchsia)-\d{2,3}\b",
            re.IGNORECASE,
        ),
        "error",
        "Indigo/violet/fuchsia accent is the universal default of synthetic AI templates.",
        "Select an authentic brand hue derived from the client's physical world or subject inventory.",
    ),
    (
        "banned-decorative-numbering",
        re.compile(r">\s*[(\[]?0[1-9][)\]]?\.?\s*<|[\"'`]\s*0[1-9]\s*[\"'`]|decimal-leading-zero", re.IGNORECASE),
        "error",
        "Decorative 01/02/03 step indexing is an empty visual crutch.",
        "Structure content with typographic rhythm and descriptive headlines rather than decorative indices.",
    ),
    (
        "banned-stock-marketing-phrase",
        re.compile(
            r"\b(?:supercharge|seamless(?:ly)?|elevate|empower(?:s|ing)?|revolutioni[sz]e|game[- ]chang(?:er|ing)|cutting[- ]edge|next[- ]gen(?:eration)?|all[- ]in[- ]one|effortless(?:ly)?|blazing(?:ly)?[- ]fast|lightning[- ]fast)\b",
            re.IGNORECASE,
        ),
        "warning",
        "Stock marketing buzzword dilutes subject authority and creates generic copy.",
        "Replace generic claims with concrete facts, specific customer workflows, or actual numbers.",
    ),
]


def _sanitize_label(raw: str) -> str:
    return raw.replace("\x00", "\\x00").strip() or "<empty>"


def _has_unsafe_path_syntax(path: Path) -> bool:
    for part in path.parts:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in part):
            return True
        stem = part.split(".")[0].upper()
        if stem in _WINDOWS_DEVICE_STEMS:
            return True
        if ":" in part and not (len(part) >= 2 and part[1] == ":" and part[0].isalpha()):
            return True
    return False


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if reparse_tag in _NTFS_REPARSE_LINKS:
        return True
    return False


def scan_file(file_path: Path, root_real: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        rel_str = str(file_path.relative_to(root_real)).replace("\\", "/")
    except ValueError:
        rel_str = str(file_path).replace("\\", "/")

    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    in_code_block = False
    lines = content.splitlines()

    for idx, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LENGTH:
            line = line[:MAX_LINE_LENGTH]

        if "taste-skill-ignore" in line or "skillops-ignore" in line:
            continue

        lower = line.lower()
        if "<pre" in lower or "<code" in lower:
            in_code_block = True
        if "</pre>" in lower or "</code>" in lower:
            in_code_block = False

        is_code = in_code_block or "<code" in lower or "<pre" in lower

        for rule_id, pattern, severity, impact, remedy in RULES:
            if rule_id == "banned-monospace-font" and is_code:
                continue

            match = pattern.search(line)
            if match:
                matched_snippet = match.group(0).strip()[:80]
                findings.append(
                    {
                        "rule_id": rule_id,
                        "file": rel_str,
                        "line": idx,
                        "severity": severity,
                        "match": matched_snippet,
                        "impact": impact,
                        "remedy": remedy,
                    }
                )

    return findings


def scan_repo(root: Path, root_real: Path) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    scanned_count = 0

    stack = [root]
    while stack:
        curr = stack.pop()
        if _is_reparse_or_symlink(curr):
            continue

        try:
            entries = sorted(curr.iterdir(), key=lambda p: p.name)
        except OSError:
            continue

        for entry in entries:
            if _is_reparse_or_symlink(entry):
                continue

            name = entry.name
            if name.startswith(".") and name not in {".taste-skill"}:
                continue

            if entry.is_dir():
                if name in SKIP_DIRS:
                    continue
                try:
                    entry_real = entry.resolve()
                    if not entry_real.is_relative_to(root_real):
                        continue
                except OSError:
                    continue
                stack.append(entry)
            elif entry.is_file():
                if entry.suffix.lower() not in SCAN_EXTS:
                    continue
                try:
                    st = entry.stat()
                    if st.st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue

                scanned_count += 1
                findings.extend(scan_file(entry, root_real))

    return findings, scanned_count


def _emit_invalid_root(target_label: str, as_json: bool) -> int:
    msg = f"Path '{target_label}' does not exist or is not a safe directory."
    if as_json:
        print(
            json.dumps(
                {
                    "skill": SKILL,
                    "script": SCRIPT,
                    "status": "error",
                    "target": target_label,
                    "summary": {
                        "files_scanned": 0,
                        "findings_count": 0,
                        "errors": 1,
                        "warnings": 0,
                    },
                    "findings": [
                        {
                            "rule_id": "invalid-root-directory",
                            "file": target_label,
                            "line": 1,
                            "severity": "error",
                            "impact": "Workspace root directory cannot be resolved safely.",
                            "remedy": "Provide a valid, existing directory path via --path.",
                        }
                    ],
                    "data": {"files_scanned": 0, "findings": []},
                    "metrics": {
                        "files_scanned": 0,
                        "findings_count": 0,
                        "errors": 1,
                        "warnings": 0,
                    },
                },
                indent=2,
            )
        )
    else:
        print(f"error: {msg}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic frontend anti-slop and visual design auditor."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Root directory of the workspace or frontend source to scan (default: .)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output structured JSON payload conforming to ScriptOutputSchema.",
    )
    args = parser.parse_args(argv)

    raw_path_str = args.path
    target_label = _sanitize_label(raw_path_str)
    root = Path(raw_path_str)

    if _has_unsafe_path_syntax(root):
        return _emit_invalid_root(target_label, args.as_json)

    try:
        if not root.exists():
            return _emit_invalid_root(target_label, args.as_json)
    except OSError:
        return _emit_invalid_root(target_label, args.as_json)

    try:
        root_st = root.lstat()
    except OSError:
        return _emit_invalid_root(target_label, args.as_json)
    if not stat.S_ISDIR(root_st.st_mode):
        return _emit_invalid_root(target_label, args.as_json)

    try:
        root_real = root.resolve()
    except OSError:
        return _emit_invalid_root(target_label, args.as_json)

    findings, scanned = scan_repo(root, root_real)
    errors = sum(1 for item in findings if item["severity"] == "error")
    warnings = sum(1 for item in findings if item["severity"] == "warning")
    status = "ok" if not findings else "findings_detected"
    if args.as_json:
        print(
            json.dumps(
                {
                    "skill": SKILL,
                    "script": SCRIPT,
                    "status": status,
                    "target": target_label,
                    "summary": {
                        "files_scanned": scanned,
                        "findings_count": len(findings),
                        "errors": errors,
                        "warnings": warnings,
                    },
                    "findings": findings,
                    "data": {"files_scanned": scanned, "findings": findings},
                    "metrics": {
                        "files_scanned": scanned,
                        "findings_count": len(findings),
                        "errors": errors,
                        "warnings": warnings,
                    },
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"{f['file']}:{f['line']}: {f['severity']}: {f['rule_id']}: {f['impact']}")
        print(f"status={status} files_scanned={scanned} findings={len(findings)}")
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
