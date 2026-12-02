# Frontend Design Taste & Art Direction (`design-taste-frontend`)

> **Original Creator:** Leon Lin ([@Leonxlnx](https://github.com/Leonxlnx))  
> **Upstream Project:** [tasteskill v2 (`Leonxlnx/taste-skill`)](https://github.com/Leonxlnx/taste-skill)  
> **License:** Preserved under upstream open-source license with full attribution.

---

## Overview

A design skill for AI coding agents, distilled from an empirical study of **247 curated sites** (One Page Love and Awwwards Sites of the Day, October 2026). It equips agents with clear art direction instead of letting them fall back on generic AI template defaults, enforces a strict no-ornament house style, and verifies implementations with deterministic linting.

## Architecture & Components

- **`SKILL.md`**: Canonical SkillOps contract and 6-step workflow loop (<= 250 lines).
- **`scripts/draw.mjs`**: Deals researched directions, hero compositions, and section blueprints from the curated library.
- **`scripts/lint.mjs`**: Fast Node.js linter checking for AI tells, banned gradients, monospace fonts on non-code, eyebrows, and stock copy.
- **`scripts/lint_frontend_design.py`**: Deterministic pure Python 3.12+ stdlib CLI tool conforming to `ScriptOutputSchema` (`--path . --json`).
- **`library/`**: 9 curated JSON databases (directions, heroes, motions, palettes, photos, sections, sites, type systems, and app screens).
- **`assets/`**: Ready-to-use CSS/JS assets for app screens, scroll scenes, and data charts (`app.css`, `base.css`, `base.js`, `charts.js`).
- **`references/`**: 13 deep domain reference guides covering copy, color, typography, layout, motion, critique rubrics, tells, and visual inspection.
- **`evals/`**: TDD evaluation suite (`evals.json`) and certified benchmark report (`benchmark.json`).

## Attribution & Credits

All original research, direction curation, typography pairing, and anti-slop rules were conceived and authored by **Leon Lin** ([@Leonxlnx](https://github.com/Leonxlnx)). This distribution formats the skill for cross-IDE transpilation (28 agents) and deterministic CLI governance within the **SkillOps** toolkit.
