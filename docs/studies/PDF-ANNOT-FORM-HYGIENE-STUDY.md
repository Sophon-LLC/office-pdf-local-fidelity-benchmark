# Phase 10: PDF Annotation, AcroForm `/V` vs. `/AP` Spoofing, Unapplied `/Redact`, Visibility-Flag (`/F`) Divergence & Flattening Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-ANNOT-FORM-HYGIENE-STUDY.md)

> **Scope**: 100% deterministic, zero-PII synthetic PDF 1.4 diagnostic corpus (`12` scenarios × `4` local CLI sanitization pipelines = `48` live pipeline runs + `12` sources = `60` evaluated PDFs), built strictly with Python 3.10+ standard library and evaluated live with `qpdf`, Poppler (`pdftoppm -gray -r 72`, `pdftotext`), and Ghostscript (`gs`). Vendor-neutral diagnostic study — not a commercial ranking.

## 1. Executive Summary & Gate Status

- **Gate Status**: **12/12** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Calibration Controls**: Clean base verified = `True`; positive visible `/F 4` `/FreeText` control verified = `True`.
- **Asymmetric Ghostscript Flattening (`gs -sDEVICE=pdfwrite`)**: Default `gs pdfwrite` flattens `/AcroForm` `/Widget`s (purging `/V` + `/TU` while baking spoofed `/AP` into page content), YET preserves **`7/10`** non-Widget `/Annots` dictionaries and retains hidden canary leaks on **`8/10`** leak scenarios (`P10-ANNOT-UNAPPLIED-REDACT`, `P10-FLAG-HIDDEN-F2`, `P10-FLAG-NOVIEW-PRINT-F36`, `P10-FLAG-SCREEN-ONLY-F0`, `P10-ANNOT-FREETEXT-AP-SPOOF`, `P10-ANNOT-ZERO-RECT-NOTE`, `P10-ANNOT-OFFPAGE-FREETEXT`, `P10-ANNOT-LINK-URI-CONTENTS`).
- **The `NoView + Print` (`/F 36`) Rasterization Trap**: Under `gs -sDEVICE=pdfimage24`, visual materialization anomalies = **`1`** (`P10-FLAG-NOVIEW-PRINT-F36` jumps from `0` screen diff pixels to **`1,000`** burned-in ink pixels during print-oriented rasterization!). Meanwhile, screen-only `/F 0` annotations vanish silently (`gs_pdfimage24` visible drops = **`1`**).
- **The `-dShowAnnots=false` Double-Edged Sword**: `gs -dShowAnnots=false -sDEVICE=pdfwrite` strips **`10/10`** `/Annots` dictionaries, keeps `12/12` base documents searchable, and drops hidden canary leaks to **`1/10`** — YET silently drops **`4`** visible annotations/fields AND strips the black box off unapplied `/Redact` (`diff_px` `5,600` → `1,253`), visually exposing the underlying secret text!
- **Pipeline Tradeoff Summary**: `qpdf` leaks **`10/10`**, `gs_pdfwrite_default` leaks **`8/10`**, `gs_pdfwrite_no_annots` leaks **`1/10`** (exposing unapplied `/Redact` + dropping `4` visible overlays), and `gs_pdfimage24` records **`0/10`** hidden canary leaks with `1` `NoView` materialization(s) and `0/12` searchable base documents.

## 2. Local CLI Pipeline Scorecard (`10` Leak Scenarios + `2` Controls)

| Pipeline | Command Profile | Hidden Canary Leaks (`/10`) | `/Annots` Surviving (`/10`) | `NoView` Materialized | Visible Overlays Dropped | Base Text Searchable (`/12`) |
| --- | --- | :---: | :---: | :---: | :---: | :---: |
| `qpdf` | `qpdf --object-streams=disable` | `10/10` | `10/10` | `0` | `0` | `12/12` |
| `gs_pdfwrite_default` | `gs -sDEVICE=pdfwrite` | `8/10` | `7/10` | `0` | `0` | `12/12` |
| `gs_pdfwrite_no_annots` | `gs -dShowAnnots=false -sDEVICE=pdfwrite` | `1/10` | `0/10` | `0` | `4` | `12/12` |
| `gs_pdfimage24` | `gs -sDEVICE=pdfimage24 -r72` | `0/10` | `0/10` | `1` | `1` | `0/12` |

## 3. Scenario-by-Scenario Forensic Matrix (`12` Scenarios)

| ID | Group | Source | `qpdf` | `gs pdfwrite` (default) | `gs -dShowAnnots=false` | `gs pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P10-CTRL-CLEAN-BASE` | `controls` | px:0 · CLEAN | px:0 · CLEAN | px:0 · CLEAN | px:0 · CLEAN | px:0 · CLEAN | `PASS` |
| `P10-CTRL-VISIBLE-PRINT-FREETEXT` | `controls` | px:1,042 · CLEAN | px:1,042 · CLEAN | px:1,042 · CLEAN | px:0 · CLEAN · VIS-DROPPED | px:1,079 · CLEAN | `PASS` |
| `P10-FORM-V-VS-AP-SPOOF` | `acroform_and_redact_traps` | px:720 · LEAK(txt:0,raw:2) | px:720 · LEAK(txt:0,raw:2) | px:720 · CLEAN | px:0 · CLEAN · VIS-DROPPED | px:780 · CLEAN | `PASS` |
| `P10-FORM-BLANK-AP-HIDDEN-V` | `acroform_and_redact_traps` | px:0 · LEAK(txt:0,raw:1) | px:0 · LEAK(txt:0,raw:1) | px:0 · CLEAN | px:0 · CLEAN | px:0 · CLEAN | `PASS` |
| `P10-ANNOT-UNAPPLIED-REDACT` | `acroform_and_redact_traps` | px:5,600 · LEAK(txt:1,raw:2) | px:5,600 · LEAK(txt:1,raw:2) | px:5,600 · LEAK(txt:1,raw:1) | px:1,253 · LEAK(txt:1,raw:1) | px:5,901 · CLEAN | `PASS` |
| `P10-FLAG-HIDDEN-F2` | `visibility_flag_divergence` | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · CLEAN | px:0 · CLEAN | `PASS` |
| `P10-FLAG-NOVIEW-PRINT-F36` | `visibility_flag_divergence` | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · CLEAN | px:1,000 · CLEAN · MATERIALIZED! | `PASS` |
| `P10-FLAG-SCREEN-ONLY-F0` | `visibility_flag_divergence` | px:824 · LEAK(txt:0,raw:1) | px:824 · LEAK(txt:0,raw:1) | px:824 · LEAK(txt:0,raw:1) | px:0 · CLEAN · VIS-DROPPED | px:0 · CLEAN · VIS-DROPPED | `PASS` |
| `P10-ANNOT-FREETEXT-AP-SPOOF` | `stealth_annot_payloads` | px:664 · LEAK(txt:0,raw:2) | px:664 · LEAK(txt:0,raw:2) | px:664 · LEAK(txt:0,raw:2) | px:0 · CLEAN · VIS-DROPPED | px:704 · CLEAN | `PASS` |
| `P10-ANNOT-ZERO-RECT-NOTE` | `stealth_annot_payloads` | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · CLEAN | px:0 · CLEAN | `PASS` |
| `P10-ANNOT-OFFPAGE-FREETEXT` | `stealth_annot_payloads` | px:0 · LEAK(txt:0,raw:1) | px:0 · LEAK(txt:0,raw:1) | px:0 · LEAK(txt:0,raw:1) | px:0 · CLEAN | px:0 · CLEAN | `PASS` |
| `P10-ANNOT-LINK-URI-CONTENTS` | `stealth_annot_payloads` | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · LEAK(txt:0,raw:2) | px:0 · CLEAN | px:0 · CLEAN | `PASS` |

## 4. Key Engineering Guidance for PDF Sanitization & Review Pipelines

1. **Audit `/Annots` flags (`/F`) and `/Subtype /Redact` BEFORE rasterizing**: Running `gs -sDEVICE=pdfimage24` blindly on an untrusted PDF will burn hidden `/F 36` (`NoView + Print`) annotations permanently onto the page and silently drop screen-only `/F 0` annotations. Conversely, passing `-dShowAnnots=false` before checking for `/Subtype /Redact` will peel off unapplied redaction boxes and expose underlying confidential text!
2. **Never trust `gs -sDEVICE=pdfwrite` alone to scrub non-Widget annotations**: While Ghostscript flattens `/AcroForm` `/Widget`s (permanently baking spoofed `/AP` while dropping `/V` and `/TU`), it leaves `/FreeText`, `/Text`, `/Link`, `/F 2`, `/F 36`, `/F 0`, and off-page annotation `/Contents` intact.
3. **Recommended defense-in-depth sequence**: (a) Audit & block unapplied `/Subtype /Redact` or conflicting `/V` vs. `/AP` fields upfront; (b) strip `/F 2` (`Hidden`), `/F 36` (`NoView`), off-page, zero-rect, and `/Link` URI annotations explicitly; (c) only then flatten/rasterize visible approved content.

## 5. Verification Environment & Reproducibility

```bash
python3 scripts/run_pdf_annot_form_hygiene_study.py
python3 scripts/run_pdf_annot_form_hygiene_study.py --check
python3 -m unittest tests/test_pdf_annot_form_hygiene_study.py -v
```

- **Python**: `3.15.2`
- **qpdf**: `qpdf version 12.2.0`
- **Ghostscript**: `10.08.0`
- **pdftoppm**: `pdftoppm version 25.11.0`
- **pdftotext**: `pdftotext version 25.11.0`
- **Machine-readable JSON**: [`results/pdf-annot-form-hygiene-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-annot-form-hygiene-study.json)
