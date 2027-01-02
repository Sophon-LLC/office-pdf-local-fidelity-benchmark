# Phase 15: PDF Incremental Revision History (`%%EOF`), Shadow/Freed Objects, Orphan XRef Streams, Non-Standard Dictionary Extensions (`/Catalog`/`/Page`/`trailer`/`/Info`), Page XMP & Post-EOF Smuggling Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-INCREMENTAL-SHADOW-OBJECT-HYGIENE-STUDY.md)

> Empirical audit of **14** deterministic synthetic PDF 1.7 scenarios (`12` zero-pixel stealth forensic channels + `2` visual calibration controls) evaluated live across `qpdf`, `qpdf --linearize`, `gs -sDEVICE=pdfwrite`, and `gs -sDEVICE=pdfimage24` at **72 DPI** (`612×792` px) with `pdfinfo`, `pdftotext`, and `pdftoppm`.

## 1. Executive Summary

- **Gate Status**: **14/14** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Stealth & Calibration**: Clean base verified = `True`; positive visible control verified = `True`; stealth vectors rendering with `0` changed pixels = **`12/12`** (`qpdf`), **`12/12`** (`qpdf_linearize`), **`12/12`** (`gs_pdfwrite_default`), and **`12/12`** (`gs_pdfimage24`).
- **`qpdf` and `qpdf --linearize` Purge Incremental/Orphan History Yet Preserve Reachable Leaks (`6/12` / `6/12`)**: Structural rewrite (`qpdf`) and linearization (`qpdf_linearize`) reduce leaks to **`6/12`** (`P15-EXT-CATALOG-CUSTOM-KEY`, `P15-EXT-PAGE-CUSTOM-KEY`, `P15-EXT-TRAILER-CUSTOM-KEY`, `P15-EXT-INFO-CUSTOM-KEY`, `P15-EXT-PAGE-XMP-STREAM`, `P15-LIVE-INFO-STANDARD`) and **`6/12`** (`P15-EXT-CATALOG-CUSTOM-KEY`, `P15-EXT-PAGE-CUSTOM-KEY`, `P15-EXT-TRAILER-CUSTOM-KEY`, `P15-EXT-INFO-CUSTOM-KEY`, `P15-EXT-PAGE-XMP-STREAM`, `P15-LIVE-INFO-STANDARD`) while keeping `14/14` and `14/14` documents searchable.
- **Default Ghostscript `pdfwrite` Retains `1/12` Leak(s)**: `gs_pdfwrite_default` leaves **`1/12`** leak(s) (`P15-LIVE-INFO-STANDARD`) while keeping `14/14` searchable; only full rasterization (`gs_pdfimage24`) reaches **`0/12`** leaks (`0/14` searchable).
- **Poppler `pdfinfo` Blind Spots**: Default `pdfinfo` misses **`11/12`** raw-surviving stealth channels on `original`, **`5`** on `qpdf` (`P15-EXT-CATALOG-CUSTOM-KEY`, `P15-EXT-PAGE-CUSTOM-KEY`, `P15-EXT-TRAILER-CUSTOM-KEY`, `P15-EXT-INFO-CUSTOM-KEY`, `P15-EXT-PAGE-XMP-STREAM`), and **`5`** on `qpdf_linearize`.

## 2. Local CLI Pipeline Scorecard (`12` Stealth Scenarios + `2` Controls)

| Pipeline | Surviving Leaks | `pdfinfo` Blind Spots | `0`-px Stealth | Base Text Searchable | Visible Control |
| --- | ---: | ---: | ---: | ---: | :---: |
| `qpdf` | `6/12` | `5` | `12/12` | `14/14` | `PASS` |
| `qpdf_linearize` | `6/12` | `5` | `12/12` | `14/14` | `PASS` |
| `gs_pdfwrite_default` | `1/12` | `0` | `12/12` | `14/14` | `PASS` |
| `gs_pdfimage24` | `0/12` | `0` | `12/12` | `0/14` | `PASS` |

## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` | `qpdf` | `qpdf_linearize` | `gs_pdfwrite_default` | `gs_pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P15-CTRL-CLEAN-BASE` | `calibration_control` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-CTRL-VISIBLE-SECOND-LINE` | `calibration_control` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,141` | `PASS` |
| `P15-INC-OVERWRITTEN-CONTENT` | `incremental_shadow_history` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-INC-OVERWRITTEN-INFO` | `incremental_shadow_history` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-INC-FREE-XREF-OBJECT` | `incremental_shadow_history` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-INC-DROPPED-PAGE` | `incremental_shadow_history` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-ORPHAN-XREF-STREAM` | `orphan_and_trailing_bytes` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-COMMENT-AND-POST-EOF` | `orphan_and_trailing_bytes` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-EXT-CATALOG-CUSTOM-KEY` | `reachable_custom_extensions` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-EXT-PAGE-CUSTOM-KEY` | `reachable_custom_extensions` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-EXT-TRAILER-CUSTOM-KEY` | `reachable_custom_extensions` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-EXT-INFO-CUSTOM-KEY` | `reachable_custom_extensions` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-EXT-PAGE-XMP-STREAM` | `reachable_custom_extensions` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `LEAK+INFO-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P15-LIVE-INFO-STANDARD` | `live_standard_info` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 15 JSON and Markdown artifacts live
python3 scripts/run_pdf_incremental_shadow_object_hygiene_study.py

# Strictly verify committed Phase 15 artifacts (fail-closed)
python3 scripts/run_pdf_incremental_shadow_object_hygiene_study.py --check

# Run Phase 15 unit & tampering regression suite
python3 -m unittest tests/test_pdf_incremental_shadow_object_hygiene_study.py -v
```
