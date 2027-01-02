# Phase 12: PDF Structure Tree (`/StructTreeRoot`), Accessibility Overrides (`/ActualText`/`/Alt`/`/E`), Navigation Metadata (`/Outlines`/`/PageLabels`/`/Dests`/`/Threads`) & `/PieceInfo` Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-STRUCT-NAV-METADATA-HYGIENE-STUDY.md)

> Empirical audit of **12** deterministic synthetic PDF 1.6 scenarios (`10` zero-pixel structural/accessibility/navigation/private-app channels + `2` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dPreserveMarkedContent=false -dNOOUTLINES`, and `gs -sDEVICE=pdfimage24` at **72 DPI** (`612×792` px).

## 1. Executive Summary

- **Gate Status**: **12/12** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Stealth & Calibration**: Clean base verified = `True`; positive visible control verified = `True`; stealth vectors rendering with `0` changed pixels = **`10/10`** (`qpdf`), **`10/10`** (`gs_pdfwrite_default`), **`10/10`** (`gs_pdfwrite_no_mc`), and **`10/10`** (`gs_pdfimage24`).
- **Inline `/Span /ActualText` Hijacks `pdftotext` Until `-dPreserveMarkedContent=false`**: On `P12-INLINE-SPAN-ACTUALTEXT`, `0` pixels change visually, yet `pdftotext` drops `Public Base Document Line` (`base_text_preserved = False`) and outputs the hidden canary across `original`, `qpdf`, and `gs_pdfwrite_default`; adding `-dPreserveMarkedContent=false` (`gs_pdfwrite_no_mc`) strips the spoof AND restores searchable base text (`12/12` searchable).
- **Asymmetric Ghostscript `pdfwrite` Survival (`5/10` Leaks)**: Default `gs -sDEVICE=pdfwrite` strips `5/10` hidden structural/navigation/private-app channels, yet retains **`5/10`** (`P12-INLINE-SPAN-ACTUALTEXT`, `P12-INLINE-SPAN-ALT`, `P12-INLINE-SPAN-EXPANSION-E`, `P12-NAV-OUTLINES-BOOKMARK`, `P12-NAV-PAGELABELS-PREFIX`).
- **`-dPreserveMarkedContent=false -dNOOUTLINES` Still Leaks Navigation Metadata**: `gs_pdfwrite_no_mc` drops leaks to **`2/10`** (`P12-NAV-OUTLINES-BOOKMARK`, `P12-NAV-PAGELABELS-PREFIX`) while keeping `12/12` documents searchable; only full rasterization (`gs_pdfimage24`) reaches **`0/10`** leaks at the cost of text searchability (`0/12`).

## 2. Local CLI Pipeline Scorecard (`10` Leak Scenarios + `2` Controls)

| Pipeline | Hidden Canary Leaks | `pdftotext` Hijacks | `0`-px Stealth Vectors | Base Text Searchable | Visible Control |
| --- | ---: | ---: | ---: | ---: | :---: |
| `qpdf` | `10/10` | `1/10` | `10/10` | `11/12` | `PASS` |
| `gs_pdfwrite_default` | `5/10` | `1/10` | `10/10` | `11/12` | `PASS` |
| `gs_pdfwrite_no_mc` | `2/10` | `0/10` | `10/10` | `12/12` | `PASS` |
| `gs_pdfimage24` | `0/10` | `0/10` | `10/10` | `0/12` | `PASS` |

## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` diff_px | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_no_mc` | `gs_pdfimage24` | Gate |
| --- | --- | ---: | --- | --- | --- | --- | :---: |
| `P12-CTRL-CLEAN-BASE` | `calibration_control` | 0 | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-CTRL-VISIBLE-SECOND-LINE` | `calibration_control` | 1,065 | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,141` | `PASS` |
| `P12-STRUCT-ACTUALTEXT` | `struct_tree_tagged_pdf` | 0 | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-STRUCT-ALT` | `struct_tree_tagged_pdf` | 0 | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-STRUCT-EXPANSION-E` | `struct_tree_tagged_pdf` | 0 | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-INLINE-SPAN-ACTUALTEXT` | `inline_marked_content` | 0 | `HIJACK+LEAK / 0` | `HIJACK+LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-INLINE-SPAN-ALT` | `inline_marked_content` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-INLINE-SPAN-EXPANSION-E` | `inline_marked_content` | 0 | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-NAV-OUTLINES-BOOKMARK` | `navigation_metadata` | 0 | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `PASS` |
| `P12-NAV-PAGELABELS-PREFIX` | `navigation_metadata` | 0 | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `PASS` |
| `P12-NAV-NAMED-DESTS-THREADS` | `navigation_metadata` | 0 | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P12-APP-PIECEINFO-PRIVATE` | `application_private_data` | 0 | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 12 JSON and Markdown artifacts live
python3 scripts/run_pdf_struct_nav_metadata_hygiene_study.py

# Strictly verify committed Phase 12 artifacts (fail-closed)
python3 scripts/run_pdf_struct_nav_metadata_hygiene_study.py --check

# Run Phase 12 unit & tampering regression suite
python3 -m unittest tests/test_pdf_struct_nav_metadata_hygiene_study.py -v
```
