# PDF Redaction Reliability: A Reproducible Study of Document Sharing Workflows (Phase 1)

> **Scope & Methodology Boundary**: This Phase 1 study evaluates **14 deterministic, 100% synthetic PDF fixtures** (zero PII, zero unauthorized third-party documents) and **5 CLI remediation workflows** using open-source tools. Results measure deterministic tool and PDF specification mechanics only and **cannot be extrapolated to real-world global PDF leak prevalence**. Every number below is reproduced from [`scripts/run_redaction_reliability_study.py`](../scripts/run_redaction_reliability_study.py) and archived in [`results/pdf-redaction-reliability-study.json`](pdf-redaction-reliability-study.json).

![PDF Redaction Reliability & Remediation Tradeoffs](../docs/pdf-redaction-reliability-tradeoffs.svg)

## 1. Environment & Pinned Tool Versions

- **qpdf**: `qpdf version 12.2.0`
- **Poppler `pdftotext`**: `pdftotext version 25.11.0`
- **Ghostscript (`gs`)**: `10.08.0`
- **Optional static auditor (`sophon-pdf-audit`)**: `sophon-pdf-audit 1.14.5`

## 2. Executive Summary (6 Measured Dimensions)

1. **No single naive layer catches all 7 leak classes**: Raw ASCII byte search caught **`4/7`** leaks (missing Flate-compressed streams and `/ToUnicode` CMap glyphs); `qpdf --stream-data=uncompress` caught **`5/7`** (dropping unreferenced incremental-save history in `STUDY-INCR-01` and not reversing custom `/ToUnicode` glyphs); `pdftotext` caught **`4/7`** (missing `/Info`+XMP metadata, incremental `%%EOF` history, and `/Text` review annotations).
2. **Combined multi-layer static coverage**: Combining raw bytes + decompressed streams + `pdftotext` covered **`7/7`** synthetic leak classes.
3. **False-positive stress test (6 benign controls)**: `sophon-pdf-audit` triggered **`0/6`** false positives across true byte-redacted PDFs, flattened forms, stroked borders (`re S`), dark-navy white-text headers, and dark-shaded white-text table rows, while detecting **`7/7`** synthetic leak cases (`6/7` at `medium`/`high` severity; `PDF-01` `/CropBox` mismatch reported at `low`).
4. **Image-only / OCR boundary (`STUDY-IMG-01`)**: A control-word / extracted-text check (`len(pdftotext) == 0`) correctly flagged **`1/1`** image-only PDF as `INCONCLUSIVE_NO_TEXT`. **Honest limitation**: static non-OCR auditors (including `sophon-pdf-audit v1.14.5`, which returned `clean` / 0 findings on `STUDY-IMG-01`) cannot inspect raster pixels and **must not** be interpreted as certifying scanned PDFs safe without OCR or manual visual review.
5. **Vector rewrite misconception vs. targeted structural rewrite**: `gs -sDEVICE=pdfwrite` **failed** to remove the fake black-box overlay (`WF-02`: canary survived, `3.89x` size), whereas `qpdf --linearize` **eliminated** the unreferenced incremental-save leak (`WF-01`: 0 leak, **100% searchable text preserved**, `1.46x` size).
6. **Searchability & size cost of rasterization**: Ghostscript `pdfimage24` eliminated both black-box (`WF-03`/`WF-04`) and `/CropBox` (`WF-05`) leaks, but destroyed **100% of selectable/searchable text** (accessibility & copy-paste regression unless followed by audited OCR) and inflated single-page file size by **`6.94x`–`11.98x` at 150 DPI** and **`40.91x` at 300 DPI**.

## 3. Detection Reliability Matrix (14 Synthetic Cases)

| Case ID | Group | Raw ASCII | `qpdf` Uncomp | `pdftotext` | Non-OCR Text Status | `sophon-pdf-audit` | Description |
| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |
| `PDF-01` | `leak` | no | YES | YES | `HAS_TEXT` | `low` (1) | Non-destructive /CropBox leaves cropped-off text in stream |
| `PDF-02` | `leak` | no | YES | YES | `HAS_TEXT` | `high` (1) | Opaque black rectangle drawn over intact text stream |
| `PDF-04` | `leak` | YES | YES | YES | `HAS_TEXT` | `medium` (1) | Unflattened /AcroForm field value (/V) |
| `PDF-06` | `leak` | YES | YES | no | `HAS_TEXT` | `medium` (2) | Residual /Info + XMP metadata properties |
| `STUDY-INCR-01` | `leak` | YES | no | no | `HAS_TEXT` | `medium` (1) | Incremental %%EOF save retains deleted text in prior revision |
| `STUDY-ANNOT-01` | `leak` | YES | YES | no | `HAS_TEXT` | `medium` (1) | Unflattened /Text review annotation /Contents |
| `STUDY-CMAP-01` | `leak` | no | no | YES | `HAS_TEXT` | `high` (1) | Flate-compressed /ToUnicode CMap glyph-remapped overlay |
| `PDF-03` | `benign_control` | no | no | no | `HAS_TEXT` | `clean` (0) | True byte-removed redaction (black rect with zero text underneath) |
| `PDF-05` | `benign_control` | no | no | no | `HAS_TEXT` | `clean` (0) | Properly flattened static form |
| `PDF-07` | `benign_control` | no | no | no | `HAS_TEXT` | `clean` (0) | Clean 5-page baseline PDF |
| `STUDY-FP-DARK-HEADER` | `benign_control` | no | no | no | `HAS_TEXT` | `clean` (0) | Benign dark navy banner with intentional white header text |
| `STUDY-FP-DARK-TABLE` | `benign_control` | no | no | no | `HAS_TEXT` | `clean` (0) | Benign dark table header row with intentional white column labels |
| `STUDY-FP-STROKED-BORDER` | `benign_control` | no | no | no | `HAS_TEXT` | `clean` (0) | Benign black stroked callout border (re S) around visible text |
| `STUDY-IMG-01` | `inconclusive_no_text` | no | no | no | `INCONCLUSIVE_NO_TEXT` | `clean` (0) | Image-only scanned-style PDF with zero text operators (requires OCR) |

## 4. Remediation Workflow Tradeoff Matrix (5 CLI Transformations)

| ID | Source Case | CLI Workflow | Leak Survived? | Searchable Text Retained? | Size Change | `qpdf --check` |
| --- | --- | --- | :---: | :---: | :---: | :---: |
| `WF-01` | `STUDY-INCR-01` | `qpdf --linearize (structural rewrite)` | No (0 leak) | Yes (100%) | `849B → 1237B` (**`1.46x`**) | PASS |
| `WF-02` | `PDF-02` | `gs -sDEVICE=pdfwrite (vector rewrite)` | **YES (LEAKS)** | Yes (100%) | `686B → 2666B` (**`3.89x`**) | PASS |
| `WF-03` | `PDF-02` | `gs -sDEVICE=pdfimage24 -r150 (150 DPI raster)` | No (0 leak) | **No (0% — raster)** | `686B → 8219B` (**`11.98x`**) | PASS |
| `WF-04` | `PDF-02` | `gs -sDEVICE=pdfimage24 -r300 (300 DPI raster)` | No (0 leak) | **No (0% — raster)** | `686B → 28063B` (**`40.91x`**) | PASS |
| `WF-05` | `PDF-01` | `gs -dUseCropBox -sDEVICE=pdfimage24 -r150` | No (0 leak) | **No (0% — raster)** | `695B → 4825B` (**`6.94x`**) | PASS |

## 5. Limitations, Blind Spots & Conflict-of-Interest Disclosure

- **Synthetic Scope Only**: These 14 fixtures test deterministic PDF 1.4/1.5 mechanics (Flate streams, `/ToUnicode` CMaps, incremental `%%EOF` updates, `/CropBox`, `/AcroForm`, `/Annots`, XMP, white-on-dark layouts, and raster XObjects). They do **not** measure real-world organizational leak rates; Phase 2 (if conducted) requires voluntary partner-run local scripts returning only privacy-reviewed aggregate counts.
- **Disclosed Blind Spots of `sophon-pdf-audit` (v1.14.5)**:
  1. **Scanned / Image-Only PDFs (`STUDY-IMG-01`)**: Returned `clean` (0 findings) because it is a non-OCR static inspector. Teams auditing scanned legal/FOIA documents must pair static auditing with an `INCONCLUSIVE_NO_TEXT` check (`pdftotext` length check) and visual/OCR verification.
  2. **Non-Destructive `/CropBox` Severity (`PDF-01`)**: Flagged at `low` risk; CI gates configured with `--fail-on high` or `--fail-on medium` will **not** fail on `/CropBox` mismatches unless explicitly set to `--fail-on low` or verified with `pdftotext`.
  3. **Encrypted or Multi-Filter Streams**: Password-protected or non-Flate compressed streams cannot be statically inspected without decryption.
- **Conflict-of-Interest Disclosure**: This repository and study are maintained by **Sophon LLC**, publisher of [Cue Office](https://cueoffice.ai/) and the MIT-licensed [`sophon-mcp`](https://github.com/Sophon-LLC/sophon-mcp) CLI/MCP server. All fixtures, generator scripts, and third-party CLI commands (`qpdf`, `pdftotext`, Ghostscript) are published under MIT / CC0-1.0 so independent researchers can reproduce, extend, or submit counter-examples.

## 6. Reproduce Locally

```bash
# Core open-source study (qpdf + pdftotext + Ghostscript only)
python3 scripts/run_redaction_reliability_study.py

# Optional: include sophon-pdf-audit cross-comparison
python3 scripts/run_redaction_reliability_study.py --sophon-audit-bin /path/to/sophon-mcp/bin/audit-pdfs.mjs
```
