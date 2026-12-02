# Visual Inspection & Authentic Asset Sourcing Guide

> **Upstream Project:** [Leonxlnx/taste-skill](https://github.com/Leonxlnx/taste-skill) by **Leon Lin**

This guide provides instructions for real-browser screenshot inspection, visual verification, and sourcing authentic imagery from open museum and library archives.

---

## 1. Real Browser Visual Inspection

When developing with an AI coding harness or local browser, visual verification requires looking at the rendered page across viewports:

- **Desktop:** `1440 × 900`
- **Tablet:** `768 × 1024`
- **Mobile:** `390 × 844`

### How to Inspect:
1. **Agent Tooling:** If using Antigravity, Playwright, Puppeteer, or browser MCP tools, navigate to the local development URL (`http://localhost:3000` or file path) and capture full-page screenshots at the 3 target viewport widths.
2. **Evaluation Rubric:** Inspect screenshots against `references/critique.md`:
   - Does the headline break across at most two lines?
   - Is there a clear focal point when squinting at the page?
   - Are resting drop-shadows and artificial hairline divider rules absent?
   - Does the typography scale hold up without overflowing or feeling empty?
3. **Upstream Standalone Inspector:** To drive local headless Chrome directly via DevTools Protocol (CDP), refer to the upstream standalone `inspect.mjs` script at [https://github.com/Leonxlnx/taste-skill](https://github.com/Leonxlnx/taste-skill).

---

## 2. Sourcing Authentic Imagery (Open Collections)

Never use AI-generated generic stock photos or uncredited commercial images. The subject's city, materials, street, and trade have real public-domain and Creative Commons imagery in cultural institutions:

| Source | Focus & Domain | API / Search URL |
| :--- | :--- | :--- |
| **Openverse** | Public domain & CC-licensed photography across cultural archives | [https://openverse.org](https://openverse.org) |
| **Wikimedia Commons** | Historic streetscapes, old maps, engravings, architecture | [https://commons.wikimedia.org](https://commons.wikimedia.org) |
| **The Metropolitan Museum of Art** | Open Access collection of objects, textiles, decorative arts | [https://www.metmuseum.org](https://www.metmuseum.org) |
| **Art Institute of Chicago** | High-resolution CC0 historical works and photography | [https://www.artic.edu/collection](https://www.artic.edu/collection) |
| **Smithsonian Open Access** | Millions of 2D and 3D digital museum assets | [https://www.si.edu/openaccess](https://www.si.edu/openaccess) |

### Attribution & Crediting Guidelines:
- Record the **title**, **creator**, **license**, and **source URL** for every downloaded found image.
- Place a quiet, legible credit line in the footer (e.g. `Photography: Openverse / CC BY-SA 4.0`).
