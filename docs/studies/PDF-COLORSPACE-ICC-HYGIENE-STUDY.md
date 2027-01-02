# Phase 17: PDF Color-Space & ICC Profile Forensics — Embedded `/ICCBased` Binary Tags (`desc`/`cprt`/`dmnd`/Private `xPRV`), Catalog `/OutputIntents`, `/Separation /None` & Named Spot Colorants (`/Separation`, `/DeviceN`), `/FunctionType 4` Streams, `/Indexed` LUTs & `sRGB` Color-Conversion Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-COLORSPACE-ICC-HYGIENE-STUDY.md)

> Empirical audit of **15** deterministic synthetic PDF 1.7 scenarios (`13` zero-pixel stealth color-space & ICC forensic channels + `2` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -sColorConversionStrategy=sRGB -dProcessColorModel=/DeviceRGB`, and `gs -sDEVICE=pdfimage24` at **72 DPI** (`612×792` px) with `pdftotext`, `pdfinfo`, and `pdftoppm`.

## 1. Executive Summary

- **Gate Status**: **15/15** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Stealth & Calibration**: Clean base verified = `True`; positive visible control verified = `True`; stealth vectors rendering with `0` changed pixels = **`13/13`** (`qpdf`), **`13/13`** (`gs_pdfwrite_default`), **`13/13`** (`gs_pdfwrite_srgb`), and **`13/13`** (`gs_pdfimage24`).
- **`qpdf` Structural Rewrite Retains `13/13` Color-Space & ICC Leak(s)**: `qpdf` records **`13/13`** surviving leak(s) (`P17-UNREFERENCED-ICC-RESOURCE`, `P17-OUTPUT-INTENT-CONDITION-INFO`, `P17-SEPARATION-NONE-TEXT`, `P17-FUNC4-TINT-COMMENT`, `P17-ICC-STREAM-XMP`, `P17-ICC-DESC-TAG`, `P17-ICC-COPYRIGHT-TAG`, `P17-ICC-DEVICE-MFG-TAG`, `P17-ICC-PRIVATE-TAG`, `P17-SEPARATION-SPOT-COLORANT`, `P17-DEVICEN-COLORANT-NAMES`, `P17-INDEXED-PALETTE-LUT`, `P17-ICC-WHITE-ON-WHITE-TEXT`) with `15/15` searchable documents.
- **Default Ghostscript `pdfwrite` Retains `8/13` Active ICC Binary, Spot/Indexed & White-Text Leaks**: `gs_pdfwrite_default` leaves **`8/13`** leak(s) (`P17-ICC-DESC-TAG`, `P17-ICC-COPYRIGHT-TAG`, `P17-ICC-DEVICE-MFG-TAG`, `P17-ICC-PRIVATE-TAG`, `P17-SEPARATION-SPOT-COLORANT`, `P17-DEVICEN-COLORANT-NAMES`, `P17-INDEXED-PALETTE-LUT`, `P17-ICC-WHITE-ON-WHITE-TEXT`) while keeping `15/15` documents searchable.
- **Ghostscript `sRGB` Conversion Strips Active ICC Profiles Yet Retains `4/13` Spot/Indexed & White-Text Leaks**: `gs_pdfwrite_srgb` leaves **`4/13`** leak(s) (`P17-SEPARATION-SPOT-COLORANT`, `P17-DEVICEN-COLORANT-NAMES`, `P17-INDEXED-PALETTE-LUT`, `P17-ICC-WHITE-ON-WHITE-TEXT`) while keeping `15/15` searchable; only full rasterization (`gs_pdfimage24`) reaches **`0/13`** leaks (`0/15` searchable).
- **Combined Poppler (`pdftotext` + `pdfinfo`) Blind Spots**: Running both `pdftotext` and `pdfinfo` still misses **`11/13`** raw color-space/ICC leaks on `original`, **`11`** on `qpdf`, **`7`** on `gs_pdfwrite_default`, and **`3`** on `gs_pdfwrite_srgb` (`P17-SEPARATION-SPOT-COLORANT`, `P17-DEVICEN-COLORANT-NAMES`, `P17-INDEXED-PALETTE-LUT`).

## 2. Local CLI Pipeline Scorecard (`13` Stealth Scenarios + `2` Controls)

| Pipeline | Surviving Leaks | Poppler (`pdftotext`+`pdfinfo`) Blind Spots | `0`-px Stealth | Base Text Searchable | Visible Control |
| --- | ---: | ---: | ---: | ---: | :---: |
| `qpdf` | `13/13` | `11` | `13/13` | `15/15` | `PASS` |
| `gs_pdfwrite_default` | `8/13` | `7` | `13/13` | `15/15` | `PASS` |
| `gs_pdfwrite_srgb` | `4/13` | `3` | `13/13` | `15/15` | `PASS` |
| `gs_pdfimage24` | `0/13` | `0` | `13/13` | `0/15` | `PASS` |

## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_srgb` | `gs_pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P17-CTRL-CLEAN-BASE` | `control` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-CTRL-VISIBLE-SECOND-LINE` | `control` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,141` | `PASS` |
| `P17-UNREFERENCED-ICC-RESOURCE` | `colorspace_dict_outputintent_and_none_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-OUTPUT-INTENT-CONDITION-INFO` | `colorspace_dict_outputintent_and_none_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-SEPARATION-NONE-TEXT` | `colorspace_dict_outputintent_and_none_channels` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-FUNC4-TINT-COMMENT` | `colorspace_dict_outputintent_and_none_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-ICC-STREAM-XMP` | `colorspace_dict_outputintent_and_none_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-ICC-DESC-TAG` | `active_icc_binary_profile_tags` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-ICC-COPYRIGHT-TAG` | `active_icc_binary_profile_tags` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-ICC-DEVICE-MFG-TAG` | `active_icc_binary_profile_tags` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-ICC-PRIVATE-TAG` | `active_icc_binary_profile_tags` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P17-SEPARATION-SPOT-COLORANT` | `spot_indexed_and_white_text_surviving_srgb` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `PASS` |
| `P17-DEVICEN-COLORANT-NAMES` | `spot_indexed_and_white_text_surviving_srgb` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `PASS` |
| `P17-INDEXED-PALETTE-LUT` | `spot_indexed_and_white_text_surviving_srgb` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `PASS` |
| `P17-ICC-WHITE-ON-WHITE-TEXT` | `spot_indexed_and_white_text_surviving_srgb` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 17 JSON and Markdown artifacts live
python3 scripts/run_pdf_colorspace_icc_hygiene_study.py

# Strictly verify committed Phase 17 artifacts (fail-closed)
python3 scripts/run_pdf_colorspace_icc_hygiene_study.py --check

# Run Phase 17 unit & tampering regression suite
python3 -m unittest tests/test_pdf_colorspace_icc_hygiene_study.py -v
```
