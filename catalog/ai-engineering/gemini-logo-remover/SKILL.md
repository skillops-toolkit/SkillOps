---
name: "gemini-logo-remover"
description: "Use when removing Gemini star logos, AI watermarks, or synthetic image corner badges from AI-generated visual assets using deterministic OpenCV Telea inpainting algorithms and bounding-box coordinates. Do not trigger for SVG icon styling, vector typography generation, frontend CSS layout adjustments, or text watermark insertion."
version: "1.0.0"
track: "ai-engineering"
tags: ["inpainting", "watermark-removal", "image-processing", "opencv", "gemini-logo"]
routing_signals:
  languages: ["python"]
  dependencies_any: ["opencv-python", "numpy", "pillow"]
  negative_triggers:
    - "Do not trigger for SVG icon styling, vector typography generation, frontend CSS layout adjustments, or text watermark insertion."
entrypoints:
  scripts:
    - path: "scripts/remove_watermark.py"
      description: "Deterministic image inpainting CLI tool to detect and remove corner watermarks, Gemini star logos, and rectangular regions using OpenCV Telea."
---

# Gemini Logo & AI Watermark Remover (`gemini-logo-remover`)

Deterministic OpenCV inpainting tool to remove Gemini star logos, corner badges, and synthetic artifacts from AI-generated visual assets.

## Level 3 Tool Execution

Execute the deterministic companion CLI script out-of-context:

```bash
# Remove bottom-right corner watermark (default Gemini placement)
python catalog/ai-engineering/gemini-logo-remover/scripts/remove_watermark.py \
  --path assets/generated_banner.png \
  --output assets/clean_banner.png \
  --corner bottom_right \
  --json

# Remove custom rectangular region by bounding box (x1, y1, x2, y2)
python catalog/ai-engineering/gemini-logo-remover/scripts/remove_watermark.py \
  --path assets/generated_banner.png \
  --output assets/clean_banner.png \
  --coords 700,650,800,720 \
  --radius 5 \
  --json

# Inspect image watermark coordinates without saving
python catalog/ai-engineering/gemini-logo-remover/scripts/remove_watermark.py \
  --path assets/generated_banner.png \
  --corner bottom_right \
  --dry-run \
  --json
```

## Inpainting Parameters

- `--corner`: Corner preset (`bottom_right`, `bottom_left`, `top_right`, `top_left`). Gemini star logos typically appear in `bottom_right`.
- `--coords`: Explicit bounding box formatted as `x1,y1,x2,y2`.
- `--w-ratio`: Width ratio of the bounding box relative to image width (default: `0.08`, i.e., 8%).
- `--h-ratio`: Height ratio of the bounding box relative to image height (default: `0.08`, i.e., 8%).
- `--padding`: Pixel margin away from the extreme corner borders (default: `10`px).
- `--radius`: Inpainting neighborhood radius around each masked pixel (default: `5`px).
- `--method`: Algorithm choice: `telea` (Fast Marching Method, default) or `ns` (Navier-Stokes fluid dynamics).

## In-Process Python Usage

For embedding directly inside visual pipelines:

```python
import cv2
import numpy as np

def remove_corner_logo(input_path: str, output_path: str, corner: str = "bottom_right",
                       w_ratio: float = 0.08, h_ratio: float = 0.08, padding: int = 10,
                       radius: int = 5) -> None:
    img = cv2.imread(input_path)
    if img is None:
        raise FileNotFoundError(f"Could not load image at {input_path}")
    h, w = img.shape[:2]
    lw, lh = int(w * w_ratio), int(h * h_ratio)
    coords = {
        "bottom_right": (w - lw - padding, h - lh - padding, w - padding, h - padding),
        "bottom_left": (padding, h - lh - padding, lw + padding, h - padding),
        "top_right": (w - lw - padding, padding, w - padding, lh + padding),
        "top_left": (padding, padding, lw + padding, lh + padding),
    }
    x1, y1, x2, y2 = coords[corner]
    mask = np.zeros((h, w), dtype=np.uint8)
    cv2.rectangle(mask, (x1, y1), (x2, y2), 255, -1)
    result = cv2.inpaint(img, mask, radius, cv2.INPAINT_TELEA)
    cv2.imwrite(output_path, result)
```

## Best Practices & Failure Modes

1. **Uniform vs Textured Backgrounds:** The Telea method performs best on gradients, solids, or softly blurred backgrounds. For high-frequency patterns, lower the `--radius` to `3` to avoid bleeding.
2. **Padding Margin:** Setting `--padding` too low may clip the outer glow of the Gemini star logo, leaving half-moons. Ensure `padding >= 8`.
3. **Lossless Formats:** Always save in `.png` or lossless `.webp` to prevent recompression artifacts over inpainted surfaces.
