"""Validated image loading and OCR for the Image Scanner.

RapidOCR (ONNX Runtime) is loaded lazily.  The engine, its preprocessing and
the OCR call are kept separate so the bot can report an honest unavailable
state instead of crashing when an optional engine is missing, and so tests can
use a deterministic engine without a network or model download.
"""
import hashlib
import importlib.util
import io
import re
import threading
import time
import warnings
from collections import OrderedDict
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from PIL import Image, ImageEnhance, ImageOps

MAX_BYTES = 10 * 1024 * 1024
MAX_PIXELS = 24_000_000
MAX_SIDE = 10_000
ALLOWED_FORMATS = {"PNG", "JPEG", "WEBP", "BMP", "GIF", "TIFF"}

# OCR on CPU is serialised: a single RapidOCR model is shared and a burst of
# image submissions must not start several ONNX sessions or exhaust memory.
_RUN_LOCK = threading.Lock()
_ENGINE = None
_ENGINE_LOCK = threading.Lock()

# A small cache for identical images.  Re-uploading the same screenshot (or a
# duplicate in a batch) returns the stored OCR lines and skips the engine.
_OCR_CACHE = OrderedDict()
_OCR_CACHE_MAX = 24

# A line that looks like a URL, hostname or IP address.  Used to decide whether
# more OCR passes can add readable targets without repeating full-image OCR.
_SIGNAL_RE = re.compile(
    r"(?i)(?:https?://|www\.|[a-z0-9-]+\.[a-z]{2,63}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b)"
)
_TOP_BAND = 0.30


class ImageValidationError(ValueError):
    """The uploaded bytes are not a safe, supported image."""


class OcrUnavailable(RuntimeError):
    """No OCR engine is installed on this host."""


@dataclass
class OcrLine:
    text: str
    confidence: float = 0.0
    box: list = field(default_factory=list)
    region: str = "full"

    def as_dict(self):
        return {
            "text": self.text,
            "confidence": self.confidence,
            "box": self.box,
            "region": self.region,
        }


def ocr_available():
    """Return (available, detail) without loading the model."""
    try:
        found = importlib.util.find_spec("rapidocr_onnxruntime") is not None
    except (ImportError, ValueError):
        found = False
    if not found:
        return False, "RapidOCR is not installed"
    try:
        import cv2
        import numpy
    except Exception as e:  # pragma: no cover - depends on the host image
        return False, "OCR dependency unavailable: %s" % str(e)[:120]
    return True, "RapidOCR (ONNX Runtime, OpenCV %s, NumPy %s)" % (
        cv2.__version__, numpy.__version__,
    )


def get_engine():
    """Load the RapidOCR engine once, on first use."""
    global _ENGINE
    if _ENGINE is not None:
        return _ENGINE
    with _ENGINE_LOCK:
        if _ENGINE is not None:
            return _ENGINE
        try:
            from rapidocr_onnxruntime import RapidOCR
        except Exception as e:
            raise OcrUnavailable(
                "OCR engine is unavailable: %s" % str(e)[:180]
            )
        _ENGINE = RapidOCR()
        return _ENGINE


def reset_engine():
    """Drop the cached engine and OCR cache (tests and controlled reloads)."""
    global _ENGINE
    with _ENGINE_LOCK:
        _ENGINE = None
    _OCR_CACHE.clear()


def validate_image(data):
    """Validate bytes and return ``(PIL image, metadata)``.

    The image is decoded, EXIF-rotated and bounded before OCR.  Telegram
    uploads are untrusted input: malformed, oversized, decompression-bomb and
    unknown-format files are rejected.  An animated file is read from its
    first frame.
    """
    if not data:
        raise ImageValidationError("The image file is empty.")
    if len(data) > MAX_BYTES:
        raise ImageValidationError(
            "Image is too large (%d KB). Maximum is %d KB."
            % (len(data) // 1024, MAX_BYTES // 1024)
        )
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            probe = Image.open(io.BytesIO(data))
            width, height = probe.size
            # Check the declared dimensions before decoding pixel data, so a
            # moderately large compressed image cannot exhaust memory just to
            # be rejected afterwards.
            if width < 16 or height < 16:
                raise ImageValidationError("The image is too small to read.")
            if width > MAX_SIDE or height > MAX_SIDE or width * height > MAX_PIXELS:
                raise ImageValidationError(
                    "Image dimensions exceed the %d-megapixel limit."
                    % (MAX_PIXELS // 1_000_000)
                )
            probe.load()
    except ImageValidationError:
        raise
    except Image.DecompressionBombError:
        raise ImageValidationError("Image dimensions are too large.")
    except Image.DecompressionBombWarning:
        raise ImageValidationError("Image dimensions are too large.")
    except Exception:
        raise ImageValidationError(
            "The file is not a readable PNG, JPEG, WEBP, BMP, GIF or TIFF image."
        )

    if (probe.format or "").upper() not in ALLOWED_FORMATS:
        raise ImageValidationError(
            "Unsupported image format: %s." % (probe.format or "unknown")
        )
    try:
        image = ImageOps.exif_transpose(probe)
    except Exception:
        image = probe
    image = image.convert("RGB")
    return image, {
        "format": (probe.format or "").upper(),
        "width": width,
        "height": height,
        "bytes": len(data),
        "frames": getattr(probe, "n_frames", 1),
    }


def _bounded_resize(image, min_width=1000, max_width=2400):
    width, height = image.size
    if width <= 0 or height <= 0:
        return image
    scale = 1.0
    if width < min_width:
        scale = min(3.0, float(min_width) / width)
    elif width > max_width:
        scale = float(max_width) / width
    if abs(scale - 1.0) < 0.02:
        return image
    size = (max(1, int(width * scale)), max(1, int(height * scale)))
    return image.resize(size, Image.LANCZOS)


def _normalised(image):
    """A readable base image: dark mode inverted and size bounded."""
    rgb = image if image.mode == "RGB" else image.convert("RGB")
    try:
        luminance = ImageOps.grayscale(rgb)
        mean = sum(luminance.resize((32, 32)).getdata()) / 1024.0
    except Exception:
        mean = 255
    if mean < 85:
        rgb = ImageOps.invert(rgb)
    return _bounded_resize(rgb)


def _base_variant(image):
    """Base OCR image.  A small white border stops the detector clipping a
    leading glyph at the image edge."""
    return ImageOps.expand(_normalised(image), border=16, fill="white")


def _enhanced_variant(base):
    """Higher-contrast variant for faint or low-quality screenshots."""
    enhanced = ImageOps.autocontrast(ImageOps.grayscale(base), cutoff=1).convert("RGB")
    return ImageEnhance.Sharpness(enhanced).enhance(1.35)


def _top_variant(base):
    """Upscaled crop of the browser address-bar area."""
    width, height = base.size
    crop_height = max(48, int(height * _TOP_BAND))
    if crop_height >= height:
        return None
    top = base.crop((0, 0, width, crop_height))
    return _bounded_resize(top, min_width=1400, max_width=3000)


def preprocess_variants(image, top_region=True):
    """Return named OCR variants, including an address-bar crop.

    Browser address bars sit at the top of a screenshot and are often much
    smaller than page text.  A dedicated upscaled crop is the reason a URL in
    the address bar is read even when the rest of the page is low contrast.
    """
    base = _base_variant(image)
    variants = [("full", base)]
    try:
        variants.append(("enhanced", _enhanced_variant(base)))
    except Exception:
        pass
    if top_region:
        top = _top_variant(base)
        if top is not None:
            variants.append(("top", top))
    return variants


def _unpack_result(result):
    if result is None:
        return []
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], (list, tuple)):
        result = result[0]
    if not isinstance(result, (list, tuple)):
        return []
    return result


def _run_engine(engine, image, region):
    import numpy as np

    array = np.asarray(image.convert("RGB"))
    with _RUN_LOCK:
        result = engine(array)
    lines = []
    for row in _unpack_result(result):
        if not isinstance(row, (list, tuple)) or len(row) < 3:
            continue
        box, text, confidence = row[0], row[1], row[2]
        text = str(text or "").strip()
        if not text:
            continue
        try:
            score = float(confidence)
        except (TypeError, ValueError):
            score = 0.0
        if isinstance(box, (list, tuple)):
            cleaned = []
            for point in box:
                try:
                    if isinstance(point, (list, tuple)):
                        cleaned.append([float(value) for value in point])
                    else:
                        cleaned.append(float(point))
                except (TypeError, ValueError):
                    continue
            box = cleaned
        else:
            box = []
        lines.append(OcrLine(text=text, confidence=score, box=box, region=region))
    return lines


def _has_signal(lines):
    return any(_SIGNAL_RE.search(line.text or "") for line in lines)


def _top_band_needs_pass(lines, base_height):
    """The address-bar crop is needed only when the full pass did not read
    a reliable target from the top band of the screenshot."""
    limit = base_height * _TOP_BAND
    saw_text = False
    for line in lines:
        ys = []
        for point in line.box or []:
            if isinstance(point, (list, tuple)) and len(point) >= 2:
                try:
                    ys.append(float(point[1]))
                except (TypeError, ValueError):
                    pass
        if not ys or min(ys) > limit:
            continue
        saw_text = True
        if _SIGNAL_RE.search(line.text or "") and line.confidence >= 0.80:
            return False
    return True


def _needs_enhanced(lines):
    """Contrast enhancement is needed only when the full pass found no
    target or only low-confidence text."""
    if not lines:
        return True
    if not _has_signal(lines):
        return True
    try:
        return max(line.confidence for line in lines) < 0.75
    except ValueError:
        return True


def _cache_key(image, top_region):
    try:
        digest = hashlib.sha256(image.tobytes()).hexdigest()
    except Exception:
        return None
    return (digest, image.size, bool(top_region))


def run_ocr(image, top_region=True, engine=None, variants=None, timings=None):
    """OCR an image and return de-duplicated lines in reading order.

    ``engine`` is injectable for deterministic tests.  A missing production
    engine raises :class:`OcrUnavailable`, which the handler reports honestly
    instead of claiming that an image contained no hosts.

    Passes are adaptive: the full image runs first; the address-bar crop runs
    only when the full pass did not already read a reliable target in the top
    band, and the contrast variant runs only when the full pass found no
    target or only low-confidence text.  Supplied ``variants`` and an injected
    ``engine`` always run every variant (deterministic tests).
    """
    use_cache = engine is None and variants is None
    cache_key = _cache_key(image, top_region) if use_cache else None
    if cache_key and cache_key in _OCR_CACHE:
        _OCR_CACHE.move_to_end(cache_key)
        return [OcrLine(line.text, line.confidence, list(line.box), line.region)
                for line in _OCR_CACHE[cache_key]]
    engine = engine or get_engine()
    prof = timings if isinstance(timings, dict) else None
    if prof is not None:
        prof.setdefault("passes", [])
    lines = []
    if variants is not None or not use_cache:
        variants = variants if variants is not None else preprocess_variants(image, top_region)
        for region, variant in variants:
            started = time.perf_counter()
            lines.extend(_run_engine(engine, variant, "top" if region == "top" else "full"))
            if prof is not None:
                prof["passes"].append((region, round(time.perf_counter() - started, 4)))
    else:
        base = _base_variant(image)
        started = time.perf_counter()
        full_lines = _run_engine(engine, base, "full")
        lines.extend(full_lines)
        if prof is not None:
            prof["passes"].append(("full", round(time.perf_counter() - started, 4)))
        # The contrast variant is kept for every image: it recovers tokens the
        # flat pass joins or misses (for example "Server203.0.113.25").
        try:
            started = time.perf_counter()
            enhanced_lines = _run_engine(engine, _enhanced_variant(base), "full")
            lines.extend(enhanced_lines)
            if prof is not None:
                prof["passes"].append(("enhanced", round(time.perf_counter() - started, 4)))
        except Exception:
            enhanced_lines = []
        combined = full_lines + enhanced_lines
        if top_region:
            top = _top_variant(base)
            if top is not None and _top_band_needs_pass(combined, base.size[1]):
                started = time.perf_counter()
                lines.extend(_run_engine(engine, top, "top"))
                if prof is not None:
                    prof["passes"].append(("top", round(time.perf_counter() - started, 4)))

    best = {}
    for line in lines:
        key = " ".join(line.text.lower().split())
        if not key:
            continue
        previous = best.get(key)
        if previous is None or line.confidence > previous.confidence:
            best[key] = line
        elif line.region == "top" and previous.region != "top":
            best[key] = line
    ordered = list(best.values())

    def _sort_key(item):
        try:
            y = float(item.box[0][1])
            x = float(item.box[0][0])
        except (TypeError, ValueError, IndexError, KeyError):
            y, x = 10_000.0, 10_000.0
        return (y, x)

    ordered.sort(key=_sort_key)
    ordered = _drop_one_char_url_variants(ordered)
    ordered = ordered[:300]
    if use_cache and cache_key:
        _OCR_CACHE[cache_key] = [OcrLine(line.text, line.confidence, list(line.box), line.region)
                                 for line in ordered]
        _OCR_CACHE.move_to_end(cache_key)
        while len(_OCR_CACHE) > _OCR_CACHE_MAX:
            _OCR_CACHE.popitem(last=False)
    return ordered


def _url_parts(text):
    if "://" not in str(text or ""):
        return None
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    if not host:
        return None
    return host, parts.path, parts.query


def _drop_one_char_url_variants(lines):
    """Drop a variant URL whose first label lost one leading character.

    The same address bar is OCRed in two regions.  If one pass reads
    ``login.example.com`` and another ``ogin.example.com`` with the same path,
    the truncated read is an OCR variant, not a second host.  A genuinely
    different label keeps both lines.
    """
    keep = []
    for line in lines:
        parts = _url_parts(line.text)
        duplicate_index = None
        if parts:
            host, path, query = parts
            first = host.split(".")[0]
            for index, other in enumerate(keep):
                other_parts = _url_parts(other.text)
                if not other_parts:
                    continue
                other_host, other_path, other_query = other_parts
                if (path, query) != (other_path, other_query):
                    continue
                other_first = other_host.split(".")[0]
                if host.split(".", 1)[-1] != other_host.split(".", 1)[-1]:
                    continue
                if (len(first) == len(other_first) + 1 and first.endswith(other_first)) or (
                    len(other_first) == len(first) + 1 and other_first.endswith(first)
                ):
                    duplicate_index = index
                    break
        if duplicate_index is None:
            keep.append(line)
        elif line.confidence > keep[duplicate_index].confidence:
            keep[duplicate_index] = line
    return keep
