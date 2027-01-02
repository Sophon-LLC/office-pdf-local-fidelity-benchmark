# Phase 14: PDF Graphics-State Concealment — Transparency Groups (`/SMask`/`/ca 0`/`/BM`), Tiling Patterns (`/PatternType 1`), Form XObject `/BBox`/`/Matrix` Clipping & PDF 1.3 Flattening Survival Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-GRAPHICS-TRANSPARENCY-HYGIENE-STUDY.md)

> Empirical audit of **14** deterministic synthetic PDF 1.7 scenarios (`12` zero-pixel graphics-state, transparency, tiling-pattern, and Form XObject stealth channels + `2` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dCompatibilityLevel=1.3`, and `gs -sDEVICE=pdfimage24` at **72 DPI** (`612×792` px).

## 1. Executive Summary

- **Gate Status**: **14/14** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Stealth & Calibration**: Clean base verified = `True`; positive visible control verified = `True`; stealth vectors rendering with `0` changed pixels = **`12/12`** (`qpdf`), **`12/12`** (`gs_pdfwrite_default`), **`8/12`** (`gs_pdfwrite_pdf13`), and **`12/12`** (`gs_pdfimage24`).
- **Default Ghostscript `pdfwrite` Preserves `8/12` Graphics-State & Transparency Leaks**: Default `gs -sDEVICE=pdfwrite` culls `4/12` stealth vector(s), yet retains **`8/12`** (`P14-TRANS-SMASK-LUMINOSITY`, `P14-TRANS-ALPHA0-FORM`, `P14-TRANS-BM-SCREEN`, `P14-TRANS-BM-LIGHTEN`, `P14-PATTERN-WHITE-TEXT`, `P14-PATTERN-TR3-INVISIBLE`, `P14-FORM-MICRO-MATRIX`, `P14-CTM-MICRO-SCALE`) while keeping `14/14` documents searchable.
- **`-dCompatibilityLevel=1.3` Silently Rasterizes Transparency Pages Yet Still Leaks Tiling Patterns & Micro-Matrices**: `gs_pdfwrite_pdf13` records **`4/12`** surviving leaks (`P14-PATTERN-WHITE-TEXT`, `P14-PATTERN-TR3-INVISIBLE`, `P14-FORM-MICRO-MATRIX`, `P14-CTM-MICRO-SCALE`) and silently rasterizes **`4`** transparency page(s) (`P14-TRANS-SMASK-LUMINOSITY`, `P14-TRANS-ALPHA0-FORM`, `P14-TRANS-BM-SCREEN`, `P14-TRANS-BM-LIGHTEN`, dropping base-text searchability to `10/14`); only full rasterization (`gs_pdfimage24`) reaches **`0/12`** leaks (`0/14` searchable).
- **Poppler `pdftotext` Blind Spots Across Tiling Patterns & Clipped/Orphan Resources**: `pdftotext` misses **`5`** raw-surviving leak(s) on `original` (`P14-PATTERN-WHITE-TEXT`, `P14-PATTERN-TR3-INVISIBLE`, `P14-FORM-NESTED-MATRIX-CLIP`, `P14-ORPHAN-FORM-XOBJECT`, `P14-ORPHAN-TILING-PATTERN`), **`5`** on `qpdf`, **`2`** on `gs_pdfwrite_default` (`P14-PATTERN-WHITE-TEXT`, `P14-PATTERN-TR3-INVISIBLE`), and **`2`** on `gs_pdfwrite_pdf13`.

## 2. Local CLI Pipeline Scorecard (`12` Leak Scenarios + `2` Controls)

| Pipeline | Surviving Leaks | `pdftotext` Blind Spots | Silent Page Rasterizations | `0`-px Stealth | Base Text Searchable | Visible Control |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| `qpdf` | `12/12` | `5` | `0` | `12/12` | `14/14` | `PASS` |
| `gs_pdfwrite_default` | `8/12` | `2` | `0` | `12/12` | `14/14` | `PASS` |
| `gs_pdfwrite_pdf13` | `4/12` | `2` | `4` | `8/12` | `10/14` | `PASS` |
| `gs_pdfimage24` | `0/12` | `0` | `0` | `12/12` | `0/14` | `PASS` |

## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_pdf13` | `gs_pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P14-CTRL-CLEAN-BASE` | `calibration_control` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P14-CTRL-VISIBLE-SECOND-LINE` | `calibration_control` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,141` | `PASS` |
| `P14-TRANS-SMASK-LUMINOSITY` | `transparency_and_blend_modes` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean+RASTERIZED / 976` | `clean / 0` | `PASS` |
| `P14-TRANS-ALPHA0-FORM` | `transparency_and_blend_modes` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean+RASTERIZED / 976` | `clean / 0` | `PASS` |
| `P14-TRANS-BM-SCREEN` | `transparency_and_blend_modes` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean+RASTERIZED / 976` | `clean / 0` | `PASS` |
| `P14-TRANS-BM-LIGHTEN` | `transparency_and_blend_modes` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean+RASTERIZED / 976` | `clean / 0` | `PASS` |
| `P14-PATTERN-WHITE-TEXT` | `tiling_pattern_and_micro_matrix` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `clean / 0` | `PASS` |
| `P14-PATTERN-TR3-INVISIBLE` | `tiling_pattern_and_micro_matrix` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `clean / 0` | `PASS` |
| `P14-FORM-MICRO-MATRIX` | `tiling_pattern_and_micro_matrix` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `PASS` |
| `P14-CTM-MICRO-SCALE` | `tiling_pattern_and_micro_matrix` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `PASS` |
| `P14-FORM-BBOX-CLIP` | `form_bbox_and_orphan_resources` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P14-FORM-NESTED-MATRIX-CLIP` | `form_bbox_and_orphan_resources` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P14-ORPHAN-FORM-XOBJECT` | `form_bbox_and_orphan_resources` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P14-ORPHAN-TILING-PATTERN` | `form_bbox_and_orphan_resources` | `LEAK+TXT-BLIND / 0` | `LEAK+TXT-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 14 JSON and Markdown artifacts live
python3 scripts/run_pdf_graphics_transparency_hygiene_study.py

# Strictly verify committed Phase 14 artifacts (fail-closed)
python3 scripts/run_pdf_graphics_transparency_hygiene_study.py --check

# Run Phase 14 unit & tampering regression suite
python3 -m unittest tests/test_pdf_graphics_transparency_hygiene_study.py -v
```
