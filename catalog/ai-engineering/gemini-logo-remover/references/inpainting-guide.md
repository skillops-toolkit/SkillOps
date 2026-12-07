# Deep Guide: AI Watermark & Logo Inpainting (`gemini-logo-remover`)

## Overview

Modern generative image models (such as Gemini 2.0 Flash / Imagen 3) append deterministic watermarks or synthetic badges to visual artifacts. These markers typically reside in the extreme bottom-right corner.

Removing these marks without degrading surrounding image texture requires deterministic inpainting rather than simple blurred overlays.

## Algorithms: Telea vs Navier-Stokes

OpenCV provides two classical inpainting methods:

1. **Telea (`cv2.INPAINT_TELEA` — Fast Marching Method):**
   - Based on Alexandru Telea's 2004 image inpainting technique.
   - Propagates color and image gradient information from the boundary inward along level lines (isophotes).
   - Ideal for: Uniform backgrounds, soft blurs, UI gradients, studio lighting, portraits.
   - Recommended default for Gemini star logos.

2. **Navier-Stokes (`cv2.INPAINT_NS` — Fluid Dynamics):**
   - Based on Bertalmio, Sapiro, Caselles, and Ballester (2000).
   - Formulates the problem using partial differential equations from fluid dynamics to transport isophotes into the interior.
   - Ideal for: Continuous smooth lines, waves, skies, ocean horizons.
   - Slightly slower than Telea.

## Coordinate Heuristics for Gemini & Imagen

Gemini star badges follow predictable bounding geometry:

- **Anchor:** Bottom-right corner.
- **Aspect Ratio:** Near 1:1 square icon with a subtle drop shadow or radial glow.
- **Scale:** Approximately 6% to 8% of the lesser image dimension (`min(w, h)`).
- **Padding:** Usually 10 to 16 pixels from the canvas perimeter.

When inpainting, always expand the mask boundary by 2–4 pixels beyond the visible pixels to prevent residue from anti-aliasing halos.

## CLI Invocation Patterns

```bash
# Direct inpainting on a single PNG
python catalog/ai-engineering/gemini-logo-remover/scripts/remove_watermark.py \
  --path assets/hero.png \
  --output assets/hero_clean.png \
  --corner bottom_right \
  --radius 5 \
  --json

# Directory batch inspection (dry run)
python catalog/ai-engineering/gemini-logo-remover/scripts/remove_watermark.py \
  --path assets/gallery/ \
  --dry-run \
  --json
```
