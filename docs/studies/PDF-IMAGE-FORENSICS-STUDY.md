# Phase 9: PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment & Re-Encoding Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-IMAGE-FORENSICS-STUDY.md)

> **Scope**: 100% deterministic, zero-PII synthetic PDF 1.4 diagnostic corpus (`14` scenarios × `4` local CLI sanitization pipelines = `56` live pipeline runs + `14` sources = `70` evaluated PDFs), built strictly with Python 3.10+ standard library (including a pure-Python ISO/IEC 10918-1 baseline DCT JPEG encoder) and evaluated live with `qpdf`, Poppler (`pdfimages`, `pdftoppm`, `pdftotext`), and Ghostscript (`gs`). Vendor-neutral diagnostic study — not a commercial ranking.

## 1. Executive Summary & Gate Status

- **Gate Status**: **14/14** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Calibration Controls**: Clean control zero false positives = `True`; positive visible crimson control detected across all 5 stages (`>= 10,000` visible crimson pixels) = `True`.
- **Zero Visible Crimson Pixels on All Leak Vectors**: `12/12` leak scenarios render `0` visible crimson pixels under `pdftoppm -cropbox -r 72` across all 5 stages.
- **Ghostscript Default JPEG Pass-Through Trap**: Default `gs -sDEVICE=pdfwrite` (`PassThroughJPEGImages=true`) leaks embedded JPEG `COM` + `APP1 XMP` + `APP1 EXIF` on **`2/2`** JPEG-metadata scenarios (while stripping PDF-level Image `/Metadata` XMP!). Adding `-dPassThroughJPEGImages=false` drops JPEG metadata leaks to **`0/2`** while keeping `14/14` PDFs text-searchable.
- **Hidden-Pixel Concealment Survival (`10` vectors)**: `qpdf` retains **`10/10`**, default `gs pdfwrite` retains **`9/10`**, hardened `gs -dPassThroughJPEGImages=false` retains **`9/10`** (proving JPEG re-encoding alone does NOT crop `W n` clipped-off pixels, `/CropBox` margins, `/SMask` masks, `/ca 0`, white-box covers, off-`/MediaBox` images, or `/OCG` `/OFF` layers), and ONLY `gs -sDEVICE=pdfimage24 -dUseCropBox` achieves **`0/10`**.
- **Poppler `pdfimages` Blind Spots**: `2/2` vectors (`P9-BLIND-OCG-LAYER-OFF` and `P9-BLIND-ORPHAN-XOBJECT`) report **`0` crimson pixels in `pdfimages`** on the source PDF despite carrying intact `2,048`-pixel RGB payloads detectable via uncompressed PDF stream forensics — and `1/2` (`P9-BLIND-OCG-LAYER-OFF`) survives even through `gs pdfwrite`!
- **Searchability & File-Size Tradeoff (`P9-CTRL-CLEAN-VISIBLE-IMAGE`)**: `source` `965 B` (searchable) → `qpdf` `1,056 B` (searchable) → `gs_pdfwrite_default` `3,039 B` (searchable) → `gs_pdfwrite_reencode_jpeg` `3,068 B` (searchable) → `gs_pdfimage24` `4,865 B` (`5.0x`, vector text **lost**: `0/14` searchable vs. `14/14` under `gs_pdfwrite_reencode_jpeg`).

## 2. Local CLI Pipeline Scorecard (`12` Leak Vectors + `2` Controls)

| Pipeline | Command Profile | Leak Vectors Surviving (`/12`) | Hidden-Pixel Vectors Surviving (`/10`) | JPEG Metadata Leaks (`/2`) | Searchable Vector Text (`/14`) |
| --- | --- | :---: | :---: | :---: | :---: |
| `qpdf` | `qpdf --object-streams=disable` | `12/12` | `10/10` | `2/2` | `14/14` |
| `gs_pdfwrite_default` | `gs -sDEVICE=pdfwrite` (default `PassThroughJPEGImages=true`) | `10/12` | `9/10` | `2/2` | `14/14` |
| `gs_pdfwrite_reencode_jpeg` | `gs -sDEVICE=pdfwrite -dPassThroughJPEGImages=false` | `9/12` | `9/10` | `0/2` | `14/14` |
| `gs_pdfimage24` | `gs -sDEVICE=pdfimage24 -dUseCropBox -r72` | `0/12` | `0/10` | `0/2` | `0/14` |

## 3. Scenario-by-Scenario Forensic Matrix (`14` Scenarios)

| ID | Group | Source | `qpdf` | `gs pdfwrite` (default) | `gs pdfwrite` (`PassThroughJPEG=false`) | `gs pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P9-CTRL-CLEAN-VISIBLE-IMAGE` | `controls` | CLEAN | CLEAN | CLEAN | CLEAN | CLEAN | `PASS` |
| `P9-CTRL-VISIBLE-CRIMSON-IMAGE` | `controls` | VIS (20,301 px) | VIS (20,301 px) | VIS (20,301 px) | VIS (20,301 px) | VIS (19,800 px) | `PASS` |
| `P9-META-JPEG-EXIF-XMP-COM` | `image_metadata_leaks` | META:COM+XMP+EXIF | META:COM+XMP+EXIF | META:COM+XMP+EXIF | CLEAN | CLEAN | `PASS` |
| `P9-META-XOBJECT-XMP-STREAM` | `image_metadata_leaks` | META:ImgXMP | META:ImgXMP | CLEAN | CLEAN | CLEAN | `PASS` |
| `P9-PIX-CLIP-PATH-FLATE` | `visual_pixel_concealment` | PIX:2,048 | PIX:2,048 | PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-PIX-CLIP-PATH-JPEG-META` | `visual_pixel_concealment` | META:COM+XMP+EXIF + PIX:2,048 | META:COM+XMP+EXIF + PIX:2,048 | META:COM+XMP+EXIF + PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-PIX-CROPBOX-MARGIN` | `visual_pixel_concealment` | PIX:2,048 | PIX:2,048 | PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-PIX-SMASK-ZERO-ALPHA` | `visual_pixel_concealment` | PIX:2,048 | PIX:2,048 | PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-PIX-SMASK-PARTIAL-ALPHA` | `visual_pixel_concealment` | PIX:2,048 | PIX:2,048 | PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-PIX-EXTGSTATE-ZERO-OPACITY` | `visual_pixel_concealment` | PIX:2,048 | PIX:2,048 | PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-PIX-COVERED-WHITE-RECT` | `visual_pixel_concealment` | PIX:2,048 | PIX:2,048 | PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-PIX-OFF-MEDIABOX` | `visual_pixel_concealment` | PIX:2,048 | PIX:2,048 | PIX:2,048 | PIX:2,048 | CLEAN | `PASS` |
| `P9-BLIND-OCG-LAYER-OFF` | `pdfimages_blindspots` | RAW-ONLY:2,048 | RAW-ONLY:2,048 | RAW-ONLY:2,048 | RAW-ONLY:2,048 | CLEAN | `PASS` |
| `P9-BLIND-ORPHAN-XOBJECT` | `pdfimages_blindspots` | RAW-ONLY:2,048 | RAW-ONLY:2,048 | CLEAN | CLEAN | CLEAN | `PASS` |

## 4. Key Engineering Findings for PDF Auditors & Sanitization Pipelines

1. **Never assume default `gs -sDEVICE=pdfwrite` scrubs embedded JPEG EXIF/XMP/COM metadata**: Ghostscript defaults to `-dPassThroughJPEGImages=true` to avoid generational JPEG loss, which passes raw `/DCTDecode` `COM`, `APP1 XMP`, and `APP1 EXIF` segments through byte-for-byte — even while stripping PDF-level Image `/Metadata` XMP streams (`P9-META-XOBJECT-XMP-STREAM`). For metadata-only sanitization that preserves searchable vector text, always pass `-dPassThroughJPEGImages=false`.
2. **Re-encoding JPEGs does NOT sanitize cropped, masked, or covered image pixels**: On `P9-PIX-CLIP-PATH-JPEG-META`, `-dPassThroughJPEGImages=false` strips all 3 JPEG metadata segments (`COM`/`XMP`/`EXIF`) yet re-encodes the entire unclipped `64x64` bitmap — leaking all `2,048` clipped-off pixels. The same leak persists across `W n` clips, `/CropBox` margins, `/SMask` zero/partial alpha, `/ExtGState /ca 0`, opaque white-box covers, and off-`/MediaBox` coordinates. True hidden-pixel destruction requires full-page rasterization (`gs -sDEVICE=pdfimage24 -dUseCropBox`) at the cost of losing vector text searchability (unless followed by fresh OCR on the rasterized output).
3. **Do not rely solely on `pdfimages` to declare a PDF free of hidden images**: Poppler's `pdfimages` walks visible content-stream `Do` invocations and therefore misses BOTH default-OFF Optional Content Group (`/OCG`) images (`P9-BLIND-OCG-LAYER-OFF`) AND unreferenced `/Resources /XObject` images (`P9-BLIND-ORPHAN-XOBJECT`). Security scanners must combine `pdfimages` with object-level uncompressed `/Subtype /Image` stream inspection.

## 5. Verification Environment & Reproducibility

```bash
python3 scripts/run_pdf_image_forensics_study.py
python3 scripts/run_pdf_image_forensics_study.py --check
python3 -m unittest tests/test_pdf_image_forensics_study.py -v
```

- **Python**: `3.15.2`
- **qpdf**: `qpdf version 12.2.0`
- **Ghostscript**: `10.08.0`
- **pdfimages**: `pdfimages version 25.11.0`
- **pdftoppm**: `pdftoppm version 25.11.0`
- **pdftotext**: `pdftotext version 25.11.0`
- **Machine-readable JSON**: [`results/pdf-image-forensics-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-image-forensics-study.json)
