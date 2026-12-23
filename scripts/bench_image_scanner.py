"""Benchmark and accuracy check for the Image Scanner OCR pipeline.

Run:  .venv/bin/python scripts/bench_image_scanner.py [output.json]

The fixtures are synthetic Telegram-style screenshots drawn with a real font.
The script measures validation, preprocessing and OCR time per image, counts
engine calls and records which hosts were extracted.  Output is JSON so the
same script can compare the pipeline before and after an optimization.
"""
import json
import os
import sys
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from image_scanner import ocr  # noqa: E402
from image_scanner.targets import extract_targets  # noqa: E402

FONT_PATH = ROOT / ".venv/lib/python3.12/site-packages/reportlab/fonts/VeraBd.ttf"
if not FONT_PATH.exists():
    FONT_PATH = ROOT / ".venv/lib/python3.12/site-packages/reportlab/fonts/Vera.ttf"


def _font(size):
    return ImageFont.truetype(str(FONT_PATH), size)


def _shot(width, height, rows, bar=None, bg="white", fg="black", bar_size=None):
    image = Image.new("RGB", (width, height), bg)
    draw = ImageDraw.Draw(image)
    scale = width / 1000.0
    if bar:
        draw.rectangle([10, 10, width - 10, int(60 * scale)], outline="gray", width=2)
        draw.text((22, 18), bar, fill=fg, font=_font(max(12, int((bar_size or 26) * scale))))
    y = int(95 * scale)
    for row in rows:
        draw.text((24, y), row, fill=fg, font=_font(max(11, int(26 * scale))))
        y += int(52 * scale)
    return image


def _encode(image, fmt="PNG", quality=90):
    import io
    buf = io.BytesIO()
    if fmt == "JPEG":
        image.save(buf, format="JPEG", quality=quality)
    else:
        image.save(buf, format=fmt)
    return buf.getvalue()


def fixtures():
    normal = _shot(
        1280, 720,
        [
            "www.wattex.com - Home",
            "Contact: support@wattex.com",
            "https://api.skytrix.co.ke/v1/status?full=1",
            "Mirror: cdn.other.net and login.example.org",
            "Server 203.0.113.25",
            "Duplicate: www.wattex.com",
        ],
        bar="https://login.skytrix.co.ke/login?next=app",
    )
    small_bar = _shot(
        1100, 300,
        ["Page content with no host in the body text."],
        bar="https://admin.hostpoint.co.ke/dashboard",
        bar_size=16,
    )
    low = _shot(
        480, 260,
        ["www.lowres-host.com", "api.lowres-host.com"],
        bar="https://portal.lowres-host.com",
    )
    high = _shot(
        2400, 1500,
        [
            "www.bighost.co.ke",
            "mail.bighost.co.ke",
            "blog.example.net",
            "https://app.another.io/signin",
        ],
        bar="https://dashboard.bighost.co.ke",
    )
    rotated = normal.rotate(90, expand=True, resample=Image.BICUBIC)
    dark = _shot(
        1200, 600, ["https://dark.example.com/login", "www.darkhost.org"],
        bar="https://admin.darkhost.org", bg="#101418", fg="white",
    )
    return {
        "normal": (normal, "PNG"),
        "rotated_90": (rotated, "PNG"),
        "address_bar_small": (small_bar, "PNG"),
        "low_resolution": (low, "JPEG"),
        "high_resolution": (high, "JPEG"),
        "dark_mode": (dark, "PNG"),
    }


def run_case(name, image, fmt, top_region=True):
    raw = _encode(image, fmt)
    calls = {"count": 0}
    real_engine = ocr.get_engine()

    def counting_engine(array):
        calls["count"] += 1
        return real_engine(array)

    old_get = ocr.get_engine
    ocr.get_engine = lambda: counting_engine
    try:
        t0 = time.perf_counter()
        img, meta = ocr.validate_image(raw)
        t_validate = time.perf_counter() - t0

        t0 = time.perf_counter()
        variants = ocr.preprocess_variants(img, top_region)
        t_preprocess = time.perf_counter() - t0

        t0 = time.perf_counter()
        lines = ocr.run_ocr(img, top_region)
        t_ocr = time.perf_counter() - t0
        targets = extract_targets([line.as_dict() for line in lines])
        rotation_runs = 0
        extra = 0.0
        for angle in (90, 180, 270):
            if targets:
                break
            rotation_runs += 1
            t0 = time.perf_counter()
            rotated = img.rotate(angle, expand=True, resample=Image.BICUBIC)
            more = ocr.run_ocr(rotated, top_region)
            extra += time.perf_counter() - t0
            lines.extend(more)
            targets = extract_targets([line.as_dict() for line in lines])
    finally:
        ocr.get_engine = old_get
    return {
        "image": name,
        "bytes": len(raw),
        "width": meta["width"],
        "height": meta["height"],
        "variants": [v[0] for v in variants],
        "validate_s": round(t_validate, 4),
        "preprocess_s": round(t_preprocess, 4),
        "ocr_s": round(t_ocr, 4),
        "fallback_rotation_s": round(extra, 4),
        "fallback_rotation_runs": rotation_runs,
        "engine_calls": calls["count"],
        "total_s": round(t_validate + t_preprocess + t_ocr + extra, 4),
        "targets": sorted({item["normalized"] for item in targets}),
        "lines": [line.text for line in lines],
    }


def main():
    results = []
    # Warm up the engine once so model load time is not in the measurements.
    warm = ocr.get_engine()
    warm(__import__("numpy").zeros((32, 64, 3), dtype="uint8"))
    for name, (image, fmt) in fixtures().items():
        results.append(run_case(name, image, fmt))
        print(json.dumps(results[-1]), flush=True)
    out = {
        "ocr_available": ocr.ocr_available()[0],
        "results": results,
        "average_total_s": round(sum(r["total_s"] for r in results) / len(results), 4),
        "average_engine_calls": round(sum(r["engine_calls"] for r in results) / len(results), 2),
    }
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if target:
        target.write_text(json.dumps(out, indent=2))
    print("AVERAGE", out["average_total_s"], "calls", out["average_engine_calls"])


if __name__ == "__main__":
    main()
