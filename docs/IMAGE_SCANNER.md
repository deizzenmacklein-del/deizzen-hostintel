# Image Scanner

The Image Scanner turns a screenshot into validated host targets, then hands
selected targets to the existing Host Scanner or Subdomain Discovery. It is an
entry point and orchestration layer, not a second scanner.

## Menu responsibilities

- **📤 Upload Image** — submit an image, run OCR and show the extraction result. No investigation starts until the user chooses one.
- **⚡ Automatic Image Scan** — submit an image, run OCR, then run Host Scanner on the selected targets (up to 10) and Subdomain Discovery on the public root domains (up to 3). One consolidated investigation summary reports the real COMPLETED / PARTIAL / FAILED / CANCELLED state.
- **🎯 Extracted Targets** — show the stored targets, counts, root-domain groups and selection controls.
- **🖥️ Host Scanner** — open the target selection and run the existing Host Scanner on selected hosts.
- **🔎 Subdomain Discovery** — choose public root domains and run the existing Subdomain Discovery engine.
- **📊 Scan Results** — list linked Host Scanner and Subdomain Discovery operations and open their reports.
- **📄 Image Reports** — view, download PDF or download TXT for the image intelligence report.
- **🗂️ Image Scan History** — numbered, newest-first saved scans identified by their main root domain; opens one stored scan only.
- **⚙️ Scanner Settings** — per-user settings that change the next scan.

## User flow

1. Send a photo or image document, or open **Image Scanner → Upload Image**.
2. The image is validated and OCRed. When the address-bar pass is ON (default), the top 30% gets a dedicated, upscaled pass so a browser address bar is read even when page text is small. Turning it OFF skips only that extra pass.
3. Every distinct hostname, URL and IP address is extracted with its OCR
   confidence and source region.
4. The result screen shows counts and targets. Targets can be selected with Scan Selected (count shown), Select All, Clear Selection, or scanned with the existing Host Scanner, or grouped into root domains for Subdomain Discovery.
5. Each investigation is linked to the image scan. Host Scanner and discovery
   keep their own references, progress, cancellation and reports.
6. Image Scan History reopens stored extraction results; PDF and TXT exports
   include the extracted evidence and linked investigation references.

A single batch inspects at most 10 hosts or 3 root domains. Remaining targets
stay available for individual inspection and remain in the stored target list;
the batch summary reports exactly what was and was not inspected, including
partial scans. Running **Scan All** again starts a new batch from the first
selected target, so later targets are inspected individually rather than
silently skipped.

## Extraction rules

- Hostnames are validated label by label; file-like tokens (`prices.json`,
  `app.js`) and e-mail addresses are not treated as hosts.
- IPv4 and IPv6 literals are validated with `ipaddress`.
- `.spot`, `.wifi`, `.local` and similar names are classified as
  `LOCAL / NON-PUBLIC`; they remain valid Host Scanner targets but are not
  offered to public Subdomain Discovery.
- A missing colon in `https//` is repaired from the OCR text; the stored
  original never includes URL credentials or secret query values.
- OCR can drop the space between two hosts. A joined run is split only when the
  text after a known TLD is a known host label (optionally after a connector
  word such as `and`), so ordinary words like `company` are not split.
- A one-character URL read from two OCR regions (`login` vs `ogin`) is treated
  as one variant; genuinely different labels are kept.
- Rotated screenshots get up to three additional orientation passes only when
  the first passes found no target.

A validated hostname is not proof that a service is online. Only Host Scanner
performs live DNS, HTTP, TLS, port and redirect checks.

## Storage

`image_scans` stores one row per submission, `image_scan_targets` stores the
extracted evidence and selection, and `image_scan_links` connects the image
scan to Host Scanner and discovery references. Image bytes are never stored.
A restart marks unfinished OCR jobs `INTERRUPTED`; completed history remains
readable.

## OCR runtime

OCR uses RapidOCR on ONNX Runtime, installed from `requirements-ocr.txt`. The
package metadata asks for `opencv-python`, which needs `libGL`; this project
installs the actual dependencies in `requirements.txt` with
`opencv-python-headless` and installs RapidOCR with `--no-deps`. The deploy
script and CI workflows do the same. If an engine is unavailable, the scanner
reports that state instead of claiming the image contained no hosts.

## Security

- Telegram image downloads are size-limited and decoded by Pillow; malformed,
  unsupported, decompression-bomb and oversized images are rejected.
- OCR runs in a worker thread with a shared engine and a serialised call lock.
- OCR text is data, never executable instructions.
- Scan ownership is checked on every callback; another user's image scan,
  targets, report or history cannot be opened through callback data.
- Image scanning uses the existing approval, lockdown and rate-limit controls.
