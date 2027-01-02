# Phase 16: PDF Embedded Font Forensics — TrueType/OpenType `name` & Private SFNT Tables (`/FontFile2`), `/CIDSystemInfo`, Unreferenced `/Font` Resources, Type 3 `/CharProcs`, `/ToUnicode` CMap Spoofing & Outline-Conversion (`-dNoOutputFonts`) Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-FONT-FORENSICS-HYGIENE-STUDY.md)

> Empirical audit of **14** deterministic synthetic PDF 1.7 scenarios (`12` zero-pixel stealth font-layer forensic channels + `2` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dNoOutputFonts`, and `gs -sDEVICE=pdfimage24` at **72 DPI** (`612×792` px) with `pdffonts`, `pdftotext`, and `pdftoppm`.

## 1. Executive Summary

- **Gate Status**: **14/14** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Stealth & Calibration**: Clean base verified = `True`; positive visible control verified = `True`; stealth vectors rendering with `0` changed pixels = **`12/12`** (`qpdf`), **`12/12`** (`gs_pdfwrite_default`), **`12/12`** (`gs_pdfwrite_no_output_fonts`), and **`12/12`** (`gs_pdfimage24`).
- **`qpdf` Structural Rewrite Retains `12/12` Font-Layer Leak(s)**: `qpdf` records **`12/12`** surviving leak(s) (`P16-UNREFERENCED-PAGE-FONT`, `P16-FONT-DESCRIPTOR-FAMILY`, `P16-FONT-XMP-METADATA`, `P16-ENCODING-DIFF-GLYPH`, `P16-TYPE3-UNUSED-CHARPROC`, `P16-TOUNICODE-SPOOF-CMAP`, `P16-TTF-NAME-COPYRIGHT`, `P16-TTF-NAME-DESIGNER`, `P16-TTF-PRIVATE-SFNT-TABLE`, `P16-TTF-BASEFONT-PSNAME`, `P16-TTF-INVISIBLE-3TR-FONT`, `P16-CID-SYSTEM-INFO`) with `13/14` base-text searchable documents.
- **Default Ghostscript `pdfwrite` Retains `6/12` Embedded TrueType & CIDFont Leak(s)**: `gs_pdfwrite_default` leaves **`6/12`** leak(s) (`P16-TTF-NAME-COPYRIGHT`, `P16-TTF-NAME-DESIGNER`, `P16-TTF-PRIVATE-SFNT-TABLE`, `P16-TTF-BASEFONT-PSNAME`, `P16-TTF-INVISIBLE-3TR-FONT`, `P16-CID-SYSTEM-INFO`) while keeping `14/14` documents searchable.
- **Vector Outline Conversion (`-dNoOutputFonts`) Matches Full Rasterization at `0` Font-Layer Leaks**: `gs_pdfwrite_no_output_fonts` records **`0/12`** leaks (`14/14` zero-font vector outputs, `0/14` searchable), matching `gs_pdfimage24` (`0/12` leaks, `14/14` zero-font outputs, `0/14` searchable) without 72 DPI bitmap rasterization.
- **Combined Poppler (`pdftotext` + `pdffonts`) Blind Spots**: Running both `pdftotext` and `pdffonts` still misses **`9/12`** raw font-layer leaks on `original`, **`9`** on `qpdf`, and **`5`** on `gs_pdfwrite_default` (`P16-TTF-NAME-COPYRIGHT`, `P16-TTF-NAME-DESIGNER`, `P16-TTF-PRIVATE-SFNT-TABLE`, `P16-TTF-INVISIBLE-3TR-FONT`, `P16-CID-SYSTEM-INFO`).

## 2. Local CLI Pipeline Scorecard (`12` Stealth Scenarios + `2` Controls)

| Pipeline | Surviving Leaks | Poppler (`pdftotext`+`pdffonts`) Blind Spots | `0`-px Stealth | Zero-Font Docs | Base Text Searchable | Visible Control |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| `qpdf` | `12/12` | `9` | `12/12` | `0/14` | `13/14` | `PASS` |
| `gs_pdfwrite_default` | `6/12` | `5` | `12/12` | `0/14` | `14/14` | `PASS` |
| `gs_pdfwrite_no_output_fonts` | `0/12` | `0` | `12/12` | `14/14` | `0/14` | `PASS` |
| `gs_pdfimage24` | `0/12` | `0` | `12/12` | `14/14` | `0/14` | `PASS` |

## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_no_output_fonts` | `gs_pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P16-CTRL-CLEAN-BASE` | `control` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-CTRL-VISIBLE-SECOND-LINE` | `control` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,178` | `clean / 1,141` | `PASS` |
| `P16-UNREFERENCED-PAGE-FONT` | `font_dict_and_encoding_channels` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-FONT-DESCRIPTOR-FAMILY` | `font_dict_and_encoding_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-FONT-XMP-METADATA` | `font_dict_and_encoding_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-ENCODING-DIFF-GLYPH` | `font_dict_and_encoding_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-TYPE3-UNUSED-CHARPROC` | `font_dict_and_encoding_channels` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-TOUNICODE-SPOOF-CMAP` | `font_dict_and_encoding_channels` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-TTF-NAME-COPYRIGHT` | `embedded_ttf_and_cid_surviving_pdfwrite` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-TTF-NAME-DESIGNER` | `embedded_ttf_and_cid_surviving_pdfwrite` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-TTF-PRIVATE-SFNT-TABLE` | `embedded_ttf_and_cid_surviving_pdfwrite` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-TTF-BASEFONT-PSNAME` | `embedded_ttf_and_cid_surviving_pdfwrite` | `LEAK / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-TTF-INVISIBLE-3TR-FONT` | `embedded_ttf_and_cid_surviving_pdfwrite` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P16-CID-SYSTEM-INFO` | `embedded_ttf_and_cid_surviving_pdfwrite` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `LEAK+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 16 JSON and Markdown artifacts live
python3 scripts/run_pdf_font_forensics_hygiene_study.py

# Strictly verify committed Phase 16 artifacts (fail-closed)
python3 scripts/run_pdf_font_forensics_hygiene_study.py --check

# Run Phase 16 unit & tampering regression suite
python3 -m unittest tests/test_pdf_font_forensics_hygiene_study.py -v
```
