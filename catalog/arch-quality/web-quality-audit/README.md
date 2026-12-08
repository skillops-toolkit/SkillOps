# Web Quality Audit (`web-quality-audit`)

> **Track:** `arch-quality`  
> **Status:** Hybrid Executable Skill with 28-Agent Transpiler Support  
> **Transpiler Targets:** Claude Code, Cursor, GitHub Copilot, Google Antigravity, Windsurf, Codex, Gemini CLI & 21 more.

---

## Overview

`web-quality-audit` provides comprehensive, evidence-led quality auditing across five core disciplines of modern web engineering:
1. **Performance & Core Web Vitals:** Largest Contentful Paint (LCP), Interaction to Next Paint (INP), and Cumulative Layout Shift (CLS).
2. **Accessibility (a11y):** WCAG 2.1 AA compliance, accessible names, contrast ratios, and keyboard navigability.
3. **Technical SEO:** Responsive meta viewports, descriptive title tags, crawlable HTML structure, and XML sitemaps.
4. **Best Practices & Modern Standards:** Strict HTTPS, zero mixed content, valid HTML5 doctype, UTF-8 charset declarations, and elimination of deprecated markup.
5. **Agentic Browsing Readiness:** Semantic DOM structure enabling autonomous AI agents to execute web navigation and checkout tasks reliably.

## Key Capabilities

- **Deterministic Python 3 CLI (`audit_web_quality.py`):** Standalone zero-dependency auditor outputting `ScriptOutputSchema` JSON for automated pipelines (`--path . --json`).
- **Cross-Platform Node.js Analyzer (`analyze.mjs`):** Fast smoke test script inspecting HTML, JSX, and TSX files.
- **Evidence-Driven Workflow:** Prioritizes live browser measurements over theoretical static scores.
- **Reference Checklist (`references/audit-checklist.md`):** Concrete formulas, thresholds, and remediation steps.

## Components

- **`SKILL.md`**: Canonical SkillOps contract and decision matrix (<= 250 lines).
- **`scripts/audit_web_quality.py`**: Deterministic Python companion CLI tool.
- **`scripts/analyze.mjs`**: Fast Node.js HTML/JSX analyzer.
- **`references/audit-checklist.md`**: Deep reference guide for Core Web Vitals, accessibility, and SEO headers.
- **`evals/`**: TDD evaluation suite (`evals.json`) and certified benchmark report (`benchmark.json`).
