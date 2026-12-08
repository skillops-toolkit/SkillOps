"""Deterministic CLI auditor for web quality, HTML5 standards, accessibility, and SEO."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SKILL = "web-quality-audit"
SCRIPT = "audit_web_quality.py"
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
    ".next",
    "dist",
    "build",
    ".svelte-kit",
    ".nuxt",
    "coverage",
    "__pycache__",
}

IMG_TAG_REGEX = re.compile(r"<img\b([^>]*)>", re.IGNORECASE)
HTTP_URL_REGEX = re.compile(r"http://([a-zA-Z0-9.-]+(?:/[^\s\"'>]*)?)", re.IGNORECASE)
DEPRECATED_TAG_REGEX = re.compile(r"<(font|center|marquee|blink)\b", re.IGNORECASE)

SAFE_HTTP_HOSTS = {
    "localhost",
    "127.0.0.1",
    "www.w3.org",
    "schemas.android.com",
    "schemas.microsoft.com",
    "sitemaps.org",
}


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


def audit_html_file(file_path: Path, content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    if not re.search(r"<!doctype\s+html>", content, re.IGNORECASE):
        findings.append({
            "rule_id": "missing-html5-doctype",
            "path": str(file_path),
            "line": 1,
            "message": "Missing standard HTML5 <!DOCTYPE html> declaration.",
            "snippet": content[:80].strip(),
        })

    if not re.search(r"<meta\s+[^>]*name=[\"']viewport[\"']", content, re.IGNORECASE):
        findings.append({
            "rule_id": "missing-meta-viewport",
            "path": str(file_path),
            "line": 1,
            "message": "Missing responsive viewport meta tag required for mobile layouts.",
            "snippet": "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        })

    if not re.search(r"<html\b[^>]*\blang=", content, re.IGNORECASE):
        findings.append({
            "rule_id": "missing-html-lang",
            "path": str(file_path),
            "line": 1,
            "message": "Missing lang attribute on <html> element (WCAG 3.1.1).",
            "snippet": "<html lang=\"en\">",
        })

    if not re.search(r"<title\b[^>]*>.*?</title>", content, re.IGNORECASE | re.DOTALL):
        findings.append({
            "rule_id": "missing-title",
            "path": str(file_path),
            "line": 1,
            "message": "Missing descriptive <title> tag in HTML document head.",
            "snippet": "<title>Page Title</title>",
        })

    return findings


def audit_markup_lines(file_path: Path, content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()

    for idx, line in enumerate(lines, start=1):
        # 1. <img> without alt
        for match in IMG_TAG_REGEX.finditer(line):
            attrs = match.group(1)
            if not re.search(r"\balt\s*=", attrs, re.IGNORECASE):
                findings.append({
                    "rule_id": "img-missing-alt",
                    "path": str(file_path),
                    "line": idx,
                    "message": "<img> element missing required 'alt' attribute for accessibility (WCAG 1.1.1).",
                    "snippet": match.group(0)[:120],
                })

        # 2. Insecure HTTP URLs
        for match in HTTP_URL_REGEX.finditer(line):
            host = match.group(1).split("/")[0].lower()
            if host not in SAFE_HTTP_HOSTS:
                findings.append({
                    "rule_id": "insecure-http-url",
                    "path": str(file_path),
                    "line": idx,
                    "message": f"Insecure unencrypted HTTP resource URL detected ('http://{host}').",
                    "snippet": match.group(0)[:120],
                })

        # 3. Deprecated HTML tags
        for match in DEPRECATED_TAG_REGEX.finditer(line):
            tag_name = match.group(1)
            findings.append({
                "rule_id": "deprecated-html-tag",
                "path": str(file_path),
                "line": idx,
                "message": f"Deprecated legacy HTML tag '<{tag_name}>' detected; replace with modern CSS.",
                "snippet": match.group(0)[:80],
            })

    return findings


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic AST and regex auditor for HTML/JSX/TSX web quality and accessibility."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Path to HTML, JSX, TSX, Vue file or directory to audit.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit standard ScriptOutputSchema JSON payload to stdout.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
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
                if ext in ("html", "htm", "jsx", "tsx", "vue", "svelte"):
                    p = root_p / f
                    if not _is_symlink_or_junction(p):
                        scan_files.append(p)
    else:
        scan_files.append(target)

    all_findings: list[dict[str, Any]] = []
    for f_path in scan_files:
        try:
            st = f_path.stat()
            if st.st_size > MAX_FILE_BYTES:
                continue
            content = f_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        if f_path.suffix.lower() in (".html", ".htm"):
            all_findings.extend(audit_html_file(f_path, content))
        all_findings.extend(audit_markup_lines(f_path, content))

    status = "findings_detected" if all_findings else "ok"
    summary = (
        f"Audited {len(scan_files)} file(s); detected {len(all_findings)} web quality issue(s)."
        if all_findings
        else f"Audited {len(scan_files)} file(s); 0 web quality issues found."
    )

    result_payload: dict[str, Any] = {
        "skill": SKILL,
        "script": SCRIPT,
        "status": status,
        "target": str(target),
        "summary": summary,
        "findings": all_findings,
        "data": {
            "files_scanned": [str(p) for p in scan_files[:50]],
        },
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
