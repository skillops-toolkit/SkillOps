---
name: "design-taste-frontend"
description: "Use when designing, building, restyling, or reviewing frontend landing pages, marketing sites, portfolios, product showcases, or web applications to eliminate generic AI-generated aesthetics and enforce high-end art direction, researched palettes, typography pairings, and layout blueprints. Do not trigger for backend databases, Python APIs, Docker containers, or infrastructure provisioning."
version: "1.0.0"
track: "arch-quality"
tags:
  - "frontend"
  - "design-system"
  - "art-direction"
  - "anti-slop"
  - "typography"
  - "palette"
  - "awwwards"
  - "ui-ux"
routing_signals:
  languages: ["html", "css", "javascript", "typescript"]
  files_any: ["package.json", "index.html", "tailwind.config.js", "tailwind.config.ts"]
  active_file_globs: ["**/*.tsx", "**/*.jsx", "**/*.html", "**/*.vue", "**/*.svelte", "**/*.astro", "**/*.css"]
  negative_triggers:
    - "Do not trigger for backend databases, Python APIs, Docker containers, or infrastructure provisioning."
entrypoints:
  scripts:
    - path: "scripts/lint_frontend_design.py"
      description: "Deterministic Python 3.12+ stdlib linter auditing markup, CSS, and frontend code for banned AI slop, decorative gradients, eyebrows, and monospace tells."
    - path: "scripts/draw.mjs"
      description: "Deals researched art directions, palettes, typography systems, and section blueprints from the curated 247-site study."
    - path: "scripts/lint.mjs"
      description: "Fast Node.js static linter detecting decorative ornaments, emojis in UI, and generic stock marketing copy."
---

# Frontend Design Taste & Art Direction (`design-taste-frontend`)

> **Original Author & Provenance:**  
> - **Creator:** Leon Lin ([@Leonxlnx](https://github.com/Leonxlnx))  
> - **Upstream Project:** [tasteskill v2 (`Leonxlnx/taste-skill`)](https://github.com/Leonxlnx/taste-skill)  
> - **Research Foundation:** Empirical analysis of 247 curated gallery sites (One Page Love and Awwwards Sites of the Day).

## When to Use This Skill
Invoke whenever building, designing, redesigning, restyling, or reviewing any public-facing web page (landing pages, marketing sites, portfolios, product pages) or application interface (dashboards, admin views, settings) in any stack (HTML/CSS, React, Next.js, Vue, Svelte, Astro, Tailwind).

## Core Principles & The Anti-Slop Law

1. **Replaced Defaults with Real Decisions:** Never accept model defaults (centred 3-line headline, eyebrow badge, 3 icon cards, purple gradient, monospace caption).
2. **Concept Derived from the Subject:** What sets award-level sites apart is a concept rooted in the thing itself (receipts, terminal outputs, physical textures, museum artifacts).
3. **Strict No-Ornament House Style:** No thin hairline rules, no resting drop shadows, no eyebrow labels, no decorative 01/02/03 indices, no violet/indigo AI gradients.
4. **Substance Over Restraint:** Eliminating ornaments requires adding substance: larger typography scale, deliberate fields of colour, authentic photography, and complete real copy.

## Execution Workflow (The 6-Step Loop)

### 1. Subject Inventory
Extract 8–12 concrete facts unique to this client:
- Name origin, door number, street, neighbourhood, physical atmosphere.
- Specific numbers (seats, rooms, batches, launch year, flat price).
- Natural operational constraints (closed Mondays, small batches, seasonal).

### 2. Deal Directions & Select Blueprint
Deal 3 researched directions from the 20-direction engine:
```bash
node catalog/arch-quality/design-taste-frontend/scripts/draw.mjs --sector <sector> --brief "the single core promise"
```
Or for web application screens (dashboards, settings, tables):
```bash
node catalog/arch-quality/design-taste-frontend/scripts/draw.mjs --app --kind <kind> --brief "the product utility"
```

### 3. Establish the Live Thing
Define the one non-form interactive element on the page (interactive calculator, live specimen, interactive filter, draggable swatch, or dynamic preview).

### 4. Build from the Direction Sheet
- **Typography:** Load the designated display and text font pairings from Google Fonts or Fontshare. Never default to Inter or Roboto.
- **Palette:** Apply the dealt palette tokens strictly.
- **Copy:** Write authentic, specific copy. Forbid filler phrases ("supercharge", "seamless", "next-gen").

### 5. Deterministic Static Linting
Run the fast deterministic anti-slop linter:
```bash
python catalog/arch-quality/design-taste-frontend/scripts/lint_frontend_design.py --path . --json
```
Or execute the Node.js linter:
```bash
node catalog/arch-quality/design-taste-frontend/scripts/lint.mjs
```
Address all `FAIL` findings (gradients, eyebrows, resting shadows, decorative indices, monospace on non-code).

### 6. Visual Inspection & Progressive Disclosure
Inspect rendered screenshots across viewports (`1440`, `768`, `390`) via agent browser tools or local headless browser.
For deep design standards, consult:
- `references/copy.md` — Copywriting and headline pacing.
- `references/colour.md` — Palette construction and tone balance.
- `references/type.md` — Font pairing rules and typographic scale.
- `references/app-screens.md` — Dedicated patterns for app screens and dashboards.
- `references/visual-inspection-and-assets.md` — Browser inspection & open collections asset sourcing.
- `references/extended-guide.md` — Complete unabridged taste guide.
