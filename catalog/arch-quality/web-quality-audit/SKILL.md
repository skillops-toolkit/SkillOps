---
name: "web-quality-audit"
description: "Use when conducting evidence-led web quality audits covering Core Web Vitals performance, WCAG accessibility, technical SEO, best practices, and agentic browsing readiness. Do not trigger for purely backend API load testing, database query profiling, native mobile app reviews, or unit test coverage analysis."
version: "1.0.0"
track: "arch-quality"
tags: ["web-quality", "lighthouse", "accessibility", "seo", "core-web-vitals", "html5"]
routing_signals:
  languages: ["html", "typescript", "javascript"]
  files_any: ["index.html", "package.json", "next.config.js", "next.config.mjs", "vite.config.ts"]
  active_file_globs: ["**/*.html", "**/*.tsx", "**/*.jsx", "**/*.vue"]
  negative_triggers:
    - "Do not trigger for purely backend API load testing, database query profiling, native mobile app reviews, or unit test coverage analysis."
entrypoints:
  scripts:
    - path: "scripts/audit_web_quality.py"
      description: "Deterministic AST and regex auditor for HTML/JSX/TSX web quality, accessibility, meta tags, and insecure HTTP links."
    - path: "scripts/analyze.mjs"
      description: "Cross-platform Node.js quality analyzer checking HTML5 doctype, charset, viewport, and img alt attributes."
---

# Web Quality Audit (`web-quality-audit`)

Evidence-led quality reviews combining live browser metrics with source code inspection across Performance, Accessibility, SEO, Best Practices, and Agentic Browsing.

## Level 3 Tool Execution

Run deterministic source audits out-of-context:

```bash
# Python 3 stdlib auditor conforming to ScriptOutputSchema (--json)
python catalog/arch-quality/web-quality-audit/scripts/audit_web_quality.py \
  --path . \
  --json

# Cross-platform Node.js smoke test
node catalog/arch-quality/web-quality-audit/scripts/analyze.mjs .
```

## How It Works

1. **Establish target:** Representative URLs, key journeys, authentication state, and mobile/desktop scope.
2. **Collect live baseline:** If runnable, collect live CrUX or trace data before broad source code search.
3. **Localize source code:** Use runtime failures to focus source inspection; separate measured data from hypotheses.
4. **Categorize by impact:** Triage by user impact and confidence, then implement specific fixes.
5. **Verify:** Re-run automated checks and manual flows; verify with `npm run build` and `npm run lint`.

## Audit Categories

### 1. Performance & Core Web Vitals
- **LCP < 2.5s (Largest Contentful Paint):** Preload critical fonts, compress hero assets (AVIF/WebP), eliminate render-blocking CSS/JS.
- **INP < 200ms (Interaction to Next Paint):** Break long tasks (>50ms), debounce input handlers, minimize hydration overhead.
- **CLS < 0.1 (Cumulative Layout Shift):** Specify explicit `width` and `height` (or aspect-ratio) on all `<img>`, `<video>`, and embeds.

### 2. Accessibility (WCAG 2.1 AA)
- **Perceivable:** Meaningful `alt` text on informative `<img>`; decorative images use `alt=""`. Contrast >= 4.5:1 (3:1 for large text).
- **Operable:** Full keyboard navigation without traps; visible focus rings (`:focus-visible`); skip links to main content.
- **Understandable:** Declare `<html lang="...">`; associate `<label>` with `<input>` via `for`/`id`; clear form error messages.
- **Robust:** Valid HTML5, unique DOM `id` attributes, correct ARIA roles without overriding semantic native elements.

### 3. Technical SEO
- **Crawlability:** Valid `robots.txt`, XML sitemap, canonical links, no accidental `noindex` on indexable routes.
- **On-Page:** Unique descriptive `<title>` tag, targeted meta description, logical heading hierarchy (`h1` through `h6`).
- **Mobile-first:** Viewport `<meta name="viewport" content="width=device-width, initial-scale=1">`, tap targets >= 48px.

### 4. Best Practices & Security
- **HTTPS everywhere:** Zero mixed-content; replace `http://` with `https://` for external scripts, assets, and APIs.
- **Modern Standards:** Valid `<!DOCTYPE html>`, charset `<meta charset="utf-8">` in `<head>`, no deprecated tags (`<font>`, `<center>`).
- **Security Headers:** Strict Content-Security-Policy (CSP), `X-Content-Type-Options: nosniff`, no exposed production source maps.

### 5. Agentic Browsing Readiness
- **Semantic Structure:** Native buttons, inputs, links with accessible text allow autonomous AI agents to execute user tasks.
- **Predictable State:** Clear feedback on async form submissions, avoiding unannounced layout shifts or deceptive buttons.

## Severity & Prioritization Matrix

| Severity | Definition | Action |
| --- | --- | --- |
| **Critical** | Insecure mixed content, missing viewport, severe accessibility traps | Fix immediately before merge |
| **High** | Failing Core Web Vitals (LCP > 4s, CLS > 0.25), missing `alt` on action images | Fix before next release |
| **Medium** | Missing meta descriptions, non-optimal image formats, unsemantic headings | Plan within current sprint |
| **Low** | Non-critical font preloads, minor CSS cleanup | Address during maintenance |

## Output Format

```markdown
## Web Quality Audit Summary
- Target: `https://example.com` or local repository
- Performance: LCP = 1.8s (Good), INP = 95ms (Good), CLS = 0.04 (Good)
- Accessibility: 0 blocking issues; 2 warnings (missing form labels)
- SEO & Standards: HTML5 doctype present, UTF-8 verified, HTTPS enforced

### Issues & Actions
1. [a11y] Add alt attribute to <img src="/logo.svg">: fix in `src/components/Header.tsx:14`.
2. [perf] Add width and height attributes to avoid CLS on dynamic hero banner.
```
