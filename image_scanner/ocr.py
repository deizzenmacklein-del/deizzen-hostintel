"""Validated image loading and OCR for the Image Scanner.

RapidOCR (ONNX Runtime) is loaded lazily.  The engine, its preprocessing and
the OCR call are kept separate so the bot can report an honest unavailable
state instead of crashing when an optional engine is missing, and so tests can
use a deterministic engine without a network or model download.
"""
import importlib.util
import io
import threading
import warnings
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
    """Drop the cached engine (tests and controlled reloads)."""
    global _ENGINE
    with _ENGINE_LOCK:
        _ENGINE = None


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
    rgb = image.convert("RGB")
    try:
        luminance = ImageOps.grayscale(rgb)
        mean = sum(luminance.resize((32, 32)).getdata()) / 1024.0
    except Exception:
        mean = 255
    if mean < 85:
        rgb = ImageOps.invert(rgb)
    return _bounded_resize(rgb)


def preprocess_variants(image, top_region=True):
    """Return named OCR variants, including an address-bar crop.

    Browser address bars sit at the top of a screenshot and are often much
    smaller than page text.  A dedicated upscaled crop is the reason a URL in
    the address bar is read even when the rest of the page is low contrast.
    """
    # A small white border stops the detector clipping a leading "l" or a
    # one-pixel address-bar glyph at the image edge.
    base = ImageOps.expand(_normalised(image), border=16, fill="white")
    variants = [("full", base)]
    try:
        enhanced = ImageOps.autocontrast(ImageOps.grayscale(base), cutoff=1).convert("RGB")
        enhanced = ImageEnhance.Sharpness(enhanced).enhance(1.35)
        variants.append(("enhanced", enhanced))
    except Exception:
        pass
    if top_region:
        width, height = base.size
        crop_height = max(48, int(height * 0.30))
        if crop_height < height:
            top = base.crop((0, 0, width, crop_height))
            top = _bounded_resize(top, min_width=1400, max_width=3000)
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


def run_ocr(image, top_region=True, engine=None, variants=None):
    """OCR an image and return de-duplicated lines in reading order.

    ``engine`` is injectable for deterministic tests.  A missing production
    engine raises :class:`OcrUnavailable`, which the handler reports honestly
    instead of claiming that an image contained no hosts.
    """
    engine = engine or get_engine()
    variants = variants if variants is not None else preprocess_variants(image, top_region)
    lines = []
    for region, variant in variants:
        lines.extend(_run_engine(engine, variant, "top" if region == "top" else "full"))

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
    return ordered[:300]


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
