# Phase 11: PDF Optional Content Groups (OCG / Layers), Usage-Intent (`View` vs. `Print`) Divergence & Flattening Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-OCG-LAYER-HYGIENE-STUDY.md)

> Empirical audit of **12** deterministic synthetic PDF 1.6 scenarios (`10` OCG/OCMD/usage-intent vectors + `2` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfimage24 -dPrinted=false` (View intent), and default `gs -sDEVICE=pdfimage24` (Print intent) at **150 DPI** (`1275×1650` px).

## 1. Executive Summary

- **Gate Status**: **12/12** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Calibration Controls**: Clean base verified = `True`; positive visible `/ON` OCG control verified = `True`.
- **Ghostscript `pdfwrite` Materializes Hidden `/Form` XObject `/OC` Layers**: `gs -sDEVICE=pdfwrite` preserves **`10/10`** `/OCProperties` dictionaries and retains hidden canary leaks on **`10/10`** leak scenarios — AND on `P11-OCG-FORM-XOBJ-OFF`, it jumps from `0` diff pixels (`pdftotext` leak = `False`) to **`3,360`** visible pixels (`pdftotext` leak = `True`), while `gs_pdfimage24_view` keeps it at `0` diff pixels!
- **Ghostscript Rasterization Still Materializes Hidden OCG Layers Even With `-dPrinted=false`**: `gs_pdfimage24_view` (`-dPrinted=false`) purges **`10/10`** raw/text canary leaks and **`10/10`** `/OCProperties` dictionaries, recording **`2`** visually materialized hidden layer(s) (`P11-OCG-ANNOT-OFF`, `P11-OCG-OCMD-VE-NOT`) and `0` cover drop(s).
- **Default Print-Intent Rasterization Amplifies Materialization and Cover Exposure**: Default `gs_pdfimage24_print` records **`0/10`** raw/text canary leaks, visually materializes **`3`** hidden layer(s) (`P11-OCG-ANNOT-OFF`, `P11-OCG-VIEW-OFF-PRINT-ON`, `P11-OCG-OCMD-VE-NOT`) and drops the `PrintState /OFF` black redaction cover on `P11-OCG-VIEW-ON-PRINT-OFF-COVER` (`diff_px` `24,886` -> `4,633`, vs. `26,112` under `-dPrinted=false`), visibly exposing the underlying confidential text.
- **Pipeline Tradeoff Summary**: `qpdf` leaks **`10/10`** (`0` materialized, `12/12` searchable), `gs_pdfwrite_default` leaks **`10/10`** (`1` materialized, `2` in `pdftotext`, `12/12` searchable), `gs_pdfimage24_view` leaks **`0/10`** (`2` materialized, `0` cover drops, `0/12` searchable), and `gs_pdfimage24_print` leaks **`0/10`** (`3` materialized, `1` cover drops, `0/12` searchable).

## 2. Local CLI Pipeline Scorecard (`10` Leak Scenarios + `2` Controls)

| Pipeline | Hidden Canary Leaks | `pdftotext` Leaks | Surviving `/OCProperties` | Visually Materialized | Print-OFF Cover Dropped | Base Text Searchable | Visible OCG Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `qpdf` | `10/10` | `1/10` | `10/10` | `0` | `0` | `12/12` | `PASS` |
| `gs_pdfwrite_default` | `10/10` | `2/10` | `10/10` | `1` | `0` | `12/12` | `PASS` |
| `gs_pdfimage24_view` | `0/10` | `0/10` | `0/10` | `2` | `0` | `0/12` | `PASS` |
| `gs_pdfimage24_print` | `0/10` | `0/10` | `0/10` | `3` | `1` | `0/12` | `PASS` |

## 3. Per-Scenario Forensic & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` diff_px | `qpdf` leak / diff_px | `gs_pdfwrite_default` leak / diff_px | `gs_pdfimage24_view` mat / diff_px | `gs_pdfimage24_print` mat / diff_px | Gate |
| --- | --- | ---: | --- | --- | --- | --- | :---: |
| `P11-CTRL-CLEAN-BASE` | `calibration_control` | 0 | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P11-CTRL-VISIBLE-OCG-ON` | `calibration_control` | 3,016 | `clean / 3,016` | `clean / 3,016` | `clean / 3,173` | `clean / 3,173` | `PASS` |
| `P11-OCG-INLINE-OFF` | `default_off_layer` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P11-OCG-BASESTATE-OFF` | `default_off_layer` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P11-OCG-FORM-XOBJ-OFF` | `xobject_and_annot_oc` | 0 | `LEAK / 0` | `MAT+TXT+LEAK / 3,360` | `clean / 0` | `clean / 0` | `PASS` |
| `P11-OCG-IMAGE-XOBJ-OFF` | `xobject_and_annot_oc` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P11-OCG-ANNOT-OFF` | `xobject_and_annot_oc` | 0 | `LEAK / 0` | `LEAK / 0` | `MATERIALIZED / 3,238` | `MATERIALIZED / 3,238` | `PASS` |
| `P11-OCG-VIEW-OFF-PRINT-ON` | `usage_intent_divergence` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `MATERIALIZED / 3,818` | `PASS` |
| `P11-OCG-VIEW-ON-PRINT-OFF-COVER` | `usage_intent_divergence` | 24,886 | `LEAK / 24,886` | `LEAK / 24,886` | `clean / 26,112` | `COVER-DROP / 4,633` | `PASS` |
| `P11-OCG-OCMD-ALLOFF` | `ocmd_membership_policy` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P11-OCG-OCMD-VE-NOT` | `ocmd_membership_policy` | 0 | `LEAK / 0` | `LEAK / 0` | `MATERIALIZED / 3,107` | `MATERIALIZED / 3,107` | `PASS` |
| `P11-OCG-LOCKED-OFF-METADATA` | `default_off_layer` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 11 JSON and Markdown artifacts live
python3 scripts/run_pdf_ocg_layer_hygiene_study.py

# Strictly verify committed Phase 11 artifacts (fail-closed)
python3 scripts/run_pdf_ocg_layer_hygiene_study.py --check

# Run Phase 11 unit & tampering regression suite
python3 -m unittest tests/test_pdf_ocg_layer_hygiene_study.py -v
```
