# Gemini Logo & AI Watermark Remover (`gemini-logo-remover`)

> **Track:** `ai-engineering`  
> **Status:** Hybrid Executable Skill with 28-Agent Transpiler Support  
> **Transpiler Targets:** Claude Code, Cursor, GitHub Copilot, Google Antigravity, Windsurf, Codex, Gemini CLI & 21 more.

---

## Overview

`gemini-logo-remover` is an image inpainting skill designed to remove Gemini star logos, AI-generated watermarks, and corner badges from visual assets using deterministic OpenCV inpainting algorithms (Telea / Navier-Stokes).

It protects context windows by handling bounding-box geometry, image dimension parsing, and pixel inpainting entirely out-of-context via a deterministic Python companion tool (`scripts/remove_watermark.py`).

## Key Features

- **Corner Presets:** Instant targeting for `bottom_right`, `bottom_left`, `top_right`, and `top_left` watermark placements.
- **Custom Bounding Boxes:** Support for custom rectangular coordinates (`--coords x1,y1,x2,y2`).
- **Deterministic Math:** Mathematical boundary calculation respecting image ratios (`--w-ratio`, `--h-ratio`) and edge padding (`--padding`).
- **Zero-Dependency Inspection:** Built-in binary header parser for PNG, BMP, WebP, and JPEG dimensions that runs even in environments without OpenCV installed.
- **Full Inpainting Support:** Leverages `cv2.inpaint` with Fast Marching Method (Telea) or Navier-Stokes when OpenCV is available.
- **Standard SkillOps Schema:** Returns compliant `ScriptOutputSchema` JSON for automated agent pipelines (`--json`).

## Components

- **`SKILL.md`**: Canonical skill contract and operational guidance (<= 250 lines).
- **`scripts/remove_watermark.py`**: Deterministic Python companion CLI tool.
- **`references/inpainting-guide.md`**: In-depth technical reference for inpainting algorithms and anti-aliasing margin math.
- **`evals/evals.json`**: TDD evaluation suite covering corner detection, coordinate inpainting, and lossless format preservation.
- **`evals/benchmark.json`**: Benchmark report certifying pass rate gain and token reduction.
