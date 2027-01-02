# PDF Redaction Reliability: A Reproducible Study of Document Sharing Workflows (Phase 1)

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-REDACTION-RELIABILITY-STUDY.md)

> **Scope & Methodology Boundary**: This Phase 1 study evaluates **16 deterministic, 100% synthetic PDF fixtures** (zero PII, zero unauthorized third-party documents) and **5 CLI remediation workflows** using open-source tools. Results measure deterministic tool and PDF specification mechanics only and **cannot be extrapolated to real-world global PDF leak prevalence**. Every number below is generated from [`scripts/run_redaction_reliability_study.py`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/scripts/run_redaction_reliability_study.py) and archived in [`results/pdf-redaction-reliability-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-redaction-reliability-study.json).

![PDF Redaction Reliability & Remediation Tradeoffs](../pdf-redaction-reliability-tradeoffs.svg)

## 1. Environment & Pinned Tool Versions

- **qpdf**: `qpdf version 12.2.0`
- **Poppler `pdftotext`**: `pdftotext version 25.11.0`
- **Ghostscript (`gs`)**: `10.08.0`
- **Optional static auditor (`sophon-pdf-audit`)**: `sophon-pdf-audit 1.14.5`

## 2. Executive Summary (6 Measured Dimensions)

1. **No single naive layer detects all 7 synthetic canary leak classes**: Raw ASCII byte search found **`4/7`** (misses CropBox/Overlay/CMap); `qpdf --stream-data=uncompress` found **`5/7`** (misses %%EOF/CMap); `pdftotext` found **`4/7`** (misses Meta/%%EOF/Annot).
2. **Combined multi-layer canary coverage**: Combining raw bytes + `qpdf`-decompressed streams + `pdftotext` detected **`7/7`** leak cases, with **`0/8`** spurious canary hits across all 8 benign controls (every fixture is searched against the full 7-canary set).
3. **Structural risk coverage vs. false positives on benign dark-background layouts (`sophon-pdf-audit`)**: Without canary hints, `sophon-pdf-audit` emitted structural risk signals on **`7/7`** leak fixtures (`6/7` at `medium`/`high`, `PDF-01` `/CropBox` mismatch at `low`; note that structural warnings flag leak-prone containers rather than directly proving secret presence), and confirmed **`7/7`** leaks when given `--canary`. Critically, on the 8 benign controls, it triggered **`2/8` false positives** (`STUDY-FP-BLACK-HEADER`, `STUDY-FP-BLACK-TABLE`) because true-dark backgrounds (`RGB <= 0.15`) painted *before* white text (`1 1 1 rg`) still overlap geometrically, whereas navy `#111827` (`b=0.153`) fell just above the `0.15` RGB dark threshold.
4. **Blind empty-text boundary (`STUDY-IMG-01`)**: Blindly classifying extracted text length (`len(pdftotext) == 0` with no ground-truth label input) achieved **`16/16`** accuracy across all 16 fixtures, flagging `STUDY-IMG-01` as `INCONCLUSIVE_NO_TEXT`. **Disclosed limitation**: `sophon-pdf-audit 1.14.5` returned `clean` (0 findings) on `STUDY-IMG-01` because it does not run OCR or emit an empty-text warning; non-OCR static audits must never certify image-only PDFs safe.
5. **Vector rewrite misconception vs. targeted structural rewrite**: `gs -sDEVICE=pdfwrite` **failed** on fake black-box overlay `PDF-02` (`WF-02`: canary survived = `True`, control phrase retained = `True`, `3.89x` size), whereas `qpdf --linearize` **eliminated** the unreferenced incremental-save leak (`WF-01`: canary survived = `False`, control phrase retained = `True`, `1.46x` size).
6. **Control-phrase searchability & file-size cost of rasterization**: Ghostscript `pdfimage24` eliminated canaries in **`3/3`** raster workflows (`WF-03`/`WF-04`/`WF-05`), dropped control-phrase text extraction in **`3/3`** workflows (`control_phrase_retained`), and expanded single-page size by **`6.94x`–`11.98x` at 150 DPI** and **`40.91x` at 300 DPI**.

## 3. Detection Reliability Matrix (16 Synthetic Cases)

| Case ID | Group | `qpdf --check` | Raw ASCII (7-canary) | `qpdf` Uncomp (7-canary) | `pdftotext` (7-canary) | Blind Non-OCR Status | `sophon-pdf-audit` (risk / `--canary`) | Description |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `PDF-01` | `leak` | `ok` | no | YES | YES | `HAS_TEXT` | `low` (1) / `hit` | Non-destructive /CropBox leaves cropped-off text in stream |
| `PDF-02` | `leak` | `ok` | no | YES | YES | `HAS_TEXT` | `high` (1) / `hit` | Opaque black rectangle drawn over intact text stream |
| `PDF-04` | `leak` | `ok` | YES | YES | YES | `HAS_TEXT` | `medium` (1) / `hit` | Unflattened /AcroForm field value (/V) |
| `PDF-06` | `leak` | `ok` | YES | YES | no | `HAS_TEXT` | `medium` (2) / `hit` | Residual /Info + XMP metadata properties |
| `STUDY-INCR-01` | `leak` | `ok` | YES | no | no | `HAS_TEXT` | `medium` (1) / `hit` | Incremental %%EOF save retains deleted text in prior revision |
| `STUDY-ANNOT-01` | `leak` | `ok` | YES | YES | no | `HAS_TEXT` | `medium` (1) / `hit` | Unflattened /Text review annotation /Contents |
| `STUDY-CMAP-01` | `leak` | `ok` | no | no | YES | `HAS_TEXT` | `high` (1) / `hit` | Flate-compressed /ToUnicode CMap + /Encoding overlay |
| `PDF-03` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `clean` (0) / `n/a` | True byte-removed redaction (secret removed; visible '[REDACTED]' placeholder kept) |
| `PDF-05` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `clean` (0) / `n/a` | Properly flattened static form |
| `PDF-07` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `clean` (0) / `n/a` | Clean 5-page baseline PDF |
| `STUDY-FP-DARK-HEADER` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `clean` (0) / `n/a` | Benign dark-navy banner (#111827, blue=0.153) painted before white text |
| `STUDY-FP-DARK-TABLE` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `clean` (0) / `n/a` | Benign dark-slate table header (#0F172A, blue=0.165) painted before white text |
| `STUDY-FP-BLACK-HEADER` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `high` (1) / `n/a` | Benign charcoal/black banner (#0D0D0D, RGB 0.05 <= 0.15) painted before white text |
| `STUDY-FP-BLACK-TABLE` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `high` (1) / `n/a` | Benign solid black table header (#000000, RGB 0.00 <= 0.15) painted before white text |
| `STUDY-FP-STROKED-BORDER` | `benign_control` | `ok` | no | no | no | `HAS_TEXT` | `clean` (0) / `n/a` | Benign black stroked callout border (re S) around visible text |
| `STUDY-IMG-01` | `inconclusive_no_text` | `ok` | no | no | no | `INCONCLUSIVE_NO_TEXT` | `clean` (0) / `n/a` | Image-only 2x2 raster PDF with zero text operators (empty-text OCR boundary only) |

## 4. Remediation Workflow Tradeoff Matrix (5 CLI Transformations)

| ID | Source Case | CLI Workflow | Canary Survived? | Control Phrase Retained? | Size Change | `qpdf --check` |
| --- | --- | --- | :---: | :---: | :---: | :---: |
| `WF-01` | `STUDY-INCR-01` | `qpdf --linearize (structural rewrite)` | No (0 leak) | Yes | `849B → 1237B` (**`1.46x`**) | `ok` |
| `WF-02` | `PDF-02` | `gs -sDEVICE=pdfwrite (vector rewrite)` | **YES (LEAKS)** | Yes | `686B → 2666B` (**`3.89x`**) | `ok` |
| `WF-03` | `PDF-02` | `gs -sDEVICE=pdfimage24 -r150 (150 DPI raster)` | No (0 leak) | **No (raster)** | `686B → 8219B` (**`11.98x`**) | `ok` |
| `WF-04` | `PDF-02` | `gs -sDEVICE=pdfimage24 -r300 (300 DPI raster)` | No (0 leak) | **No (raster)** | `686B → 28063B` (**`40.91x`**) | `ok` |
| `WF-05` | `PDF-01` | `gs -dUseCropBox -sDEVICE=pdfimage24 -r150` | No (0 leak) | **No (raster)** | `695B → 4825B` (**`6.94x`**) | `ok` |

## 5. Limitations, Disclosed False Positives & Conflict-of-Interest Statement

- **Synthetic Scope Only**: These 16 fixtures test deterministic PDF 1.4/1.5 mechanics only (Flate streams, `/ToUnicode` CMaps + `/Encoding`, incremental `%%EOF` updates, `/CropBox`, `/AcroForm`, `/Annots`, `/Info`+XMP, dark-banner layouts, stroked frames, and a 2×2 empty-text image XObject). They do **not** measure real-world leak prevalence or OCR character accuracy. Phase 2 (if conducted) requires voluntary partner-run local scripts returning only privacy-reviewed aggregate statistics.
- **Structural Risk Warnings vs. Proof of Leak**: Flagging multiple `%%EOF` markers, `/AcroForm`, `/Annots`, or `/CropBox != /MediaBox` indicates a *leak-prone container*, not proof that a specific secret remains; confirming a leak requires extracting text/bytes or checking known canary/PII patterns.
- **Encryption vs. Unsupported Compression Filters**: Encrypted PDFs cannot be statically inspected without decryption; separately, non-Flate or multi-filter compressed streams (e.g., `/JBIG2Decode`, `/JPXDecode`, `/LZWDecode` chains) require dedicated decoders beyond single-stage Flate decompression.
- **Disclosed Blind Spots & False Positives of `sophon-pdf-audit 1.14.5`**:
  1. **Benign Control False Positives (`STUDY-FP-BLACK-HEADER`, `STUDY-FP-BLACK-TABLE`)**: Flagged **`2/8`** benign controls (structural geometric overlap checks dark RGB `<= 0.15` rectangles without excluding white text `1 1 1 rg` painted *after* the background rectangle).
  2. **Dark-Color Threshold Sensitivity (`STUDY-FP-DARK-HEADER`, `STUDY-FP-DARK-TABLE`)**: Dark navy (`#111827`, blue `0.153`) returned `clean` and slate (`#0F172A`, blue `0.165`) returned `clean` — demonstrating that RGB thresholds alone cannot separate styling from redaction overlays.
  3. **Image-Only Empty-Text Boundary (`STUDY-IMG-01`)**: Returned `clean` (0 findings) because it is non-OCR and does not emit an `INCONCLUSIVE_NO_TEXT` warning; pair static checks with `pdftotext` length verification and visual/OCR review.
  4. **`/CropBox` Risk Tier (`PDF-01`)**: Reported at `low` severity; CI pipelines using `--fail-on high` or `--fail-on medium` will not fail on `low`-severity `/CropBox` mismatches unless configured with `--fail-on low`.
- **Conflict-of-Interest & Licensing Disclosure**: This repository, synthetic fixtures, study scripts, and reports are maintained by **Sophon LLC** under MIT / CC0-1.0. Sophon LLC also publishes [Cue Office](https://cueoffice.ai/) and the MIT-licensed [`sophon-mcp`](https://github.com/Sophon-LLC/sophon-mcp) toolset. Third-party tools evaluated in this study (`qpdf`, Poppler `pdftotext`, Ghostscript) remain subject to their respective upstream open-source licenses.

## 6. Reproduce Locally

```bash
# Core open-source study (qpdf + pdftotext + Ghostscript only)
python3 scripts/run_redaction_reliability_study.py

# Optional: include sophon-pdf-audit cross-comparison
python3 scripts/run_redaction_reliability_study.py --sophon-audit-bin /path/to/sophon-mcp/bin/audit-pdfs.mjs
```
