"""Deterministic CLI tool for removing Gemini star logos and AI watermarks via OpenCV Telea inpainting."""

from __future__ import annotations

import argparse
import json
import os
import stat
import struct
import sys
from pathlib import Path
from typing import Any

SKILL = "gemini-logo-remover"
SCRIPT = "remove_watermark.py"
MAX_IMAGE_BYTES = 50 * 1024 * 1024  # 50 MiB limit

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

# Lazy import of OpenCV & NumPy to ensure zero-dependency stdlib fallback in minimal/test runners
try:
    import cv2  # type: ignore[import-not-found]
    import numpy as np  # type: ignore[import-not-found]

    _HAS_OPENCV = True
except ImportError:
    cv2 = None
    np = None
    _HAS_OPENCV = False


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


def _inspect_image_dimensions_stdlib(path: Path) -> tuple[int, int] | None:
    """Extract (width, height) without external libraries for PNG, BMP, JPEG, and WebP."""
    try:
        with path.open("rb") as f:
            header = f.read(64)
            # PNG
            if header.startswith(b"\x89PNG\r\n\x1a\n") and len(header) >= 24:
                w, h = struct.unpack(">II", header[16:24])
                return int(w), int(h)
            # BMP
            if header.startswith(b"BM") and len(header) >= 26:
                w, h = struct.unpack("<ii", header[18:26])
                return abs(int(w)), abs(int(h))
            # WebP
            if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
                if header[12:16] == b"VP8 " and len(header) >= 30:
                    f.seek(26)
                    data = f.read(4)
                    w, h = struct.unpack("<HH", data)
                    return int(w & 0x3FFF), int(h & 0x3FFF)
                if header[12:16] == b"VP8L" and len(header) >= 25:
                    b0, b1, b2, b3 = header[21:25]
                    w = 1 + (((b1 & 0x3F) << 8) | b0)
                    h = 1 + (((b3 & 0xF) << 10) | (b2 << 2) | ((b1 & 0xC0) >> 6))
                    return int(w), int(h)
            # JPEG scanning
            if header.startswith(b"\xff\xd8"):
                f.seek(2)
                while True:
                    marker_header = f.read(4)
                    if len(marker_header) < 4:
                        break
                    marker, length = struct.unpack(">HH", marker_header)
                    if marker in (0xFFC0, 0xFFC1, 0xFFC2):
                        frame_data = f.read(5)
                        if len(frame_data) == 5:
                            _, h, w = struct.unpack(">BHH", frame_data)
                            return int(w), int(h)
                        break
                    f.seek(length - 2, os.SEEK_CUR)
    except Exception:
        return None
    return None


def calculate_corner_coordinates(
    w: int,
    h: int,
    corner: str,
    w_ratio: float = 0.08,
    h_ratio: float = 0.08,
    padding: int = 10,
) -> tuple[int, int, int, int]:
    lw = max(1, int(w * w_ratio))
    lh = max(1, int(h * h_ratio))

    coords = {
        "bottom_right": (
            max(0, w - lw - padding),
            max(0, h - lh - padding),
            min(w, w - padding),
            min(h, h - padding),
        ),
        "bottom_left": (
            max(0, padding),
            max(0, h - lh - padding),
            min(w, lw + padding),
            min(h, h - padding),
        ),
        "top_right": (
            max(0, w - lw - padding),
            max(0, padding),
            min(w, w - padding),
            min(h, lh + padding),
        ),
        "top_left": (
            max(0, padding),
            max(0, padding),
            min(w, lw + padding),
            min(h, lh + padding),
        ),
    }
    return coords.get(corner, coords["bottom_right"])


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic inpainting CLI to remove Gemini logos and AI image watermarks."
    )
    parser.add_argument(
        "--path",
        "--input",
        dest="target_path",
        default=".",
        help="Path to the target image file or directory containing visual assets.",
    )
    parser.add_argument(
        "--output",
        dest="output_path",
        default=None,
        help="Path for saving the inpainted clean image.",
    )
    parser.add_argument(
        "--corner",
        choices=["bottom_right", "bottom_left", "top_right", "top_left"],
        default="bottom_right",
        help="Corner preset where the logo is located (default: bottom_right).",
    )
    parser.add_argument(
        "--coords",
        default=None,
        help="Explicit bounding box coordinates as 'x1,y1,x2,y2'.",
    )
    parser.add_argument(
        "--w-ratio",
        type=float,
        default=0.08,
        help="Width ratio of the watermark relative to image width (default: 0.08).",
    )
    parser.add_argument(
        "--h-ratio",
        type=float,
        default=0.08,
        help="Height ratio of the watermark relative to image height (default: 0.08).",
    )
    parser.add_argument(
        "--padding",
        type=int,
        default=10,
        help="Margin in pixels from image edge (default: 10).",
    )
    parser.add_argument(
        "--radius",
        type=int,
        default=5,
        help="Inpainting neighborhood radius in pixels (default: 5).",
    )
    parser.add_argument(
        "--method",
        choices=["telea", "ns"],
        default="telea",
        help="Inpainting algorithm: 'telea' (default) or 'ns' (Navier-Stokes).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Calculate bounding boxes and validate image headers without writing output.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit standard ScriptOutputSchema JSON payload to stdout.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    target = Path(args.target_path)

    # 1. Path safety validations
    if _has_unsafe_path_syntax(target) or _has_symlink_ancestor(target):
        output: dict[str, Any] = {
            "skill": SKILL,
            "script": SCRIPT,
            "status": "error",
            "target": str(target),
            "summary": "Path traversal or unsafe cross-platform syntax rejected.",
            "findings": [
                {
                    "rule": "unsafe-path-syntax",
                    "path": str(target),
                    "message": "Target path contains unsafe device names, null bytes, or symlink ancestor.",
                }
            ],
        }
        if args.json:
            print(json.dumps(output, indent=2))
        else:
            print(f"Error: {output['summary']}", file=sys.stderr)
        return 1

    if not target.exists():
        output = {
            "skill": SKILL,
            "script": SCRIPT,
            "status": "error",
            "target": str(target),
            "summary": f"Target path '{target}' does not exist.",
            "findings": [
                {
                    "rule": "file-not-found",
                    "path": str(target),
                    "message": "Specified image file was not found on disk.",
                }
            ],
        }
        if args.json:
            print(json.dumps(output, indent=2))
        else:
            print(f"Error: {output['summary']}", file=sys.stderr)
        return 1

    # If target is a directory, inspect images within
    image_paths: list[Path] = []
    if target.is_dir():
        for root, _, files in os.walk(target):
            root_p = Path(root)
            if _has_symlink_ancestor(root_p):
                continue
            for f in sorted(files):
                ext = f.lower().split(".")[-1]
                if ext in ("png", "jpg", "jpeg", "webp", "bmp"):
                    p = root_p / f
                    if not _is_symlink_or_junction(p):
                        image_paths.append(p)
    else:
        image_paths.append(target)

    if not image_paths:
        output = {
            "skill": SKILL,
            "script": SCRIPT,
            "status": "ok",
            "target": str(target),
            "summary": "No supported visual image assets discovered in path.",
            "findings": [],
            "data": {"scanned_count": 0},
            "metrics": {"images_processed": 0},
        }
        if args.json:
            print(json.dumps(output, indent=2))
        else:
            print("No visual assets found.")
        return 0

    processed = 0
    findings: list[dict[str, Any]] = []
    details: list[dict[str, Any]] = []

    for img_p in image_paths:
        try:
            st = img_p.stat()
            if st.st_size > MAX_IMAGE_BYTES:
                findings.append(
                    {
                        "rule": "image-too-large",
                        "path": str(img_p),
                        "bytes": st.st_size,
                        "max_bytes": MAX_IMAGE_BYTES,
                    }
                )
                continue

            # Determine dimensions
            w: int | None = None
            h: int | None = None

            if _HAS_OPENCV:
                cv_img = cv2.imread(str(img_p))
                if cv_img is not None:
                    h, w = cv_img.shape[:2]
            if w is None or h is None:
                dims = _inspect_image_dimensions_stdlib(img_p)
                if dims:
                    w, h = dims

            if w is None or h is None:
                findings.append(
                    {
                        "rule": "unsupported-image-format",
                        "path": str(img_p),
                        "message": "Could not determine valid raster dimensions from image header.",
                    }
                )
                continue

            # Calculate coordinates
            if args.coords:
                parts = [int(p.strip()) for p in args.coords.split(",")]
                if len(parts) != 4:
                    raise ValueError(
                        f"Expected 4 coordinate integers, got {len(parts)}"
                    )
                x1, y1, x2, y2 = parts
            else:
                x1, y1, x2, y2 = calculate_corner_coordinates(
                    w, h, args.corner, args.w_ratio, args.h_ratio, args.padding
                )

            box_info = {
                "path": str(img_p),
                "width": w,
                "height": h,
                "corner": args.corner if not args.coords else "custom",
                "bbox": {"x1": x1, "y1": y1, "x2": x2, "y2": y2},
                "box_width": x2 - x1,
                "box_height": y2 - y1,
                "radius": args.radius,
                "method": args.method,
            }

            # Inpainting execution if OpenCV is installed and output is specified
            out_dest = (
                Path(args.output_path)
                if args.output_path
                else (img_p.parent / f"cleaned_{img_p.name}")
            )

            if not args.dry_run and args.output_path:
                if not _HAS_OPENCV:
                    findings.append(
                        {
                            "rule": "missing-opencv-dependency",
                            "path": str(img_p),
                            "message": "OpenCV and NumPy required for active pixel inpainting. Install via 'pip install opencv-python numpy'.",
                        }
                    )
                else:
                    cv_img = cv2.imread(str(img_p))
                    mask = np.zeros((h, w), dtype=np.uint8)
                    cv2.rectangle(mask, (x1, y1), (x2, y2), 255, -1)
                    method_flag = (
                        cv2.INPAINT_TELEA if args.method == "telea" else cv2.INPAINT_NS
                    )
                    clean_result = cv2.inpaint(
                        cv_img, mask, args.radius, method_flag
                    )
                    cv2.imwrite(str(out_dest), clean_result)
                    box_info["output_written"] = str(out_dest)

            details.append(box_info)
            processed += 1

        except Exception as exc:
            findings.append(
                {
                    "rule": "processing-error",
                    "path": str(img_p),
                    "message": str(exc),
                }
            )

    has_errors = any(f["rule"] == "processing-error" for f in findings)
    status = "error" if has_errors else ("findings_detected" if findings else "ok")

    summary = (
        f"Processed {processed} image(s); planned watermark bounding boxes."
        if not findings
        else f"Completed with {len(findings)} finding(s) or notice(s)."
    )

    result_payload: dict[str, Any] = {
        "skill": SKILL,
        "script": SCRIPT,
        "status": status,
        "target": str(target),
        "summary": summary,
        "findings": findings,
        "data": {"images": details},
        "metrics": {
            "images_scanned": len(image_paths),
            "images_processed": processed,
            "findings_count": len(findings),
        },
    }

    if args.json:
        print(json.dumps(result_payload, indent=2))
    else:
        print(summary)
        for d in details:
            print(
                f"  [{d['corner']}] {d['path']}: bbox=({d['bbox']['x1']}, {d['bbox']['y1']}) -> ({d['bbox']['x2']}, {d['bbox']['y2']})"
            )

    return 1 if has_errors else (2 if findings else 0)


if __name__ == "__main__":
    sys.exit(main())
