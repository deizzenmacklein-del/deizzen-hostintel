"""Build the small emoji font that the PDF report embeds.

The PDF report must show real emoji glyphs.  ReportLab can embed a TrueType
font but not a colour font, so the report uses Noto Emoji (monochrome, OFL).
This script keeps only the emoji that DEIZZEN HOSTINTEL really uses, which
makes the embedded file small.

Run it after you add a new emoji to the interface:

    python scripts/build_emoji_font.py
"""
import os
import re
import urllib.request

SOURCE_URL = (
    "https://raw.githubusercontent.com/google/fonts/main/ofl/notoemoji/"
    "NotoEmoji%5Bwght%5D.ttf"
)
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FONT_DIR = os.path.join(ROOT, "reports", "fonts")
OUTPUT = os.path.join(FONT_DIR, "NotoEmoji-Subset.ttf")
CACHE = os.path.join(FONT_DIR, "NotoEmoji-Source.ttf")

# Ranges that hold the emoji and symbols used by the interface.
RANGES = (
    (0x2190, 0x21FF), (0x2300, 0x23FF), (0x25A0, 0x27BF),
    (0x2B00, 0x2BFF), (0x1F000, 0x1FAFF),
)
EXTRA = "\u2600\u2699\u26a1\u26d4\u2139\ufe0f\u200d"


def _is_emoji(ch):
    code = ord(ch)
    return ch in EXTRA or any(low <= code <= high for low, high in RANGES)


def used_emoji():
    """Every emoji that appears in the Python sources."""
    found = set(EXTRA)
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", "__pycache__"}]
        for name in files:
            if not name.endswith(".py"):
                continue
            path = os.path.join(base, name)
            try:
                with open(path, encoding="utf-8", errors="ignore") as handle:
                    text = handle.read()
            except OSError:
                continue
            found.update(ch for ch in text if _is_emoji(ch))
    return found


def main():
    from fontTools import subset

    os.makedirs(FONT_DIR, exist_ok=True)
    if not os.path.exists(CACHE):
        print("downloading", SOURCE_URL)
        urllib.request.urlretrieve(SOURCE_URL, CACHE)
    chars = {ch for ch in used_emoji() if ch != "\ufe0f"}
    codepoints = sorted({ord(ch) for ch in chars})
    print("keeping", len(codepoints), "emoji")
    options = subset.Options()
    options.layout_features = ["*"]
    options.notdef_outline = True
    options.recalc_bounds = True
    font = subset.load_font(CACHE, options)
    subsetter = subset.Subsetter(options=options)
    subsetter.populate(unicodes=codepoints)
    subsetter.subset(font)
    subset.save_font(font, OUTPUT, options)
    print("wrote", OUTPUT, os.path.getsize(OUTPUT), "bytes")


if __name__ == "__main__":
    main()
