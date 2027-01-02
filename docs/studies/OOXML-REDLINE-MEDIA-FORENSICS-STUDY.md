# Phase 19: OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Original-Pixel Leaks, Revision-ID (`rsid`) Fingerprinting & Orphan OPC Package Forensics Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-REDLINE-MEDIA-FORENSICS-STUDY.md)

> Empirical audit of **11** deterministic synthetic OOXML fixtures (`10` threat scenarios across DOCX/PPTX/XLSX + `1` benign clean control, `23` synthetic canaries, `120×120` px cropped-media fixtures with `7,200` hidden crimson pixels under `<a:srcRect b="50000"/>`) evaluated across `raw_ooxml`, `naive_body_xml_strip`, real headless LibreOffice (`soffice_pdf_export` audited with Poppler `pdftotext`, `pdfimages`, `pdfinfo`, and `qpdf`), and `strict_opc_media_sanitizer`.

## 1. Executive Summary

- **Baseline Forensic Coverage & Zero False Positives (`raw_ooxml`)**: Detects **`10/10`** threat fixtures (`23/23` synthetic canaries, `2` cropped-media original-pixel fixture(s) carrying `7,200` hidden crimson pixels each) with **`0/1`** false positive(s) on the benign control.
- **Naïve Body-Only XML Sanitization Fails Broadly (`naive_body_xml_strip`)**: Stripping only `<w:del>` in `word/document.xml` and clearing `docProps/core.xml` leaves **`10/10`** threat scenario(s) leaking (`22/23` canaries surviving; leaking IDs: `P19-DOCX-SRCRECT-MEDIA`, `P19-PPTX-SRCRECT-MEDIA`, `P19-DOCX-BODY-REDLINE-SPOOF`, `P19-DOCX-HDR-FTR-FN-REDLINE`, `P19-DOCX-RSID-EXT-TEMPLATE`, `P19-XLSX-PIVOT-CACHE-PII`, `P19-XLSX-COMMENTS-VERYHIDDEN`, `P19-PPTX-HIDDEN-SLIDE-NOTES`, `P19-DOCX-PNG-ITXT-THUMBNAIL`, `P19-DOCX-ORPHAN-OPC-PART`) and `2` cropped-media original-pixel leak(s).
- **Headless LibreOffice PDF Export (`soffice_pdf_export`) Retains `5/10` Leak(s), Including `2` Uncropped `<a:srcRect>` Media Pixel Leak(s)**: Real `soffice --headless --convert-to pdf` leaks on `P19-DOCX-SRCRECT-MEDIA`, `P19-PPTX-SRCRECT-MEDIA`, `P19-DOCX-BODY-REDLINE-SPOOF`, `P19-DOCX-HDR-FTR-FN-REDLINE`, `P19-XLSX-COMMENTS-VERYHIDDEN` (`6/23` raw PDF canary hit(s), `6/23` `pdftotext`+`pdfinfo` hit(s), `2` PDF image-XObject crimson-pixel leak(s): `P19-DOCX-SRCRECT-MEDIA`, `P19-PPTX-SRCRECT-MEDIA`); standard text/info Poppler inspection (`pdftotext`+`pdfinfo`) has **`2`** blind spot(s) (`P19-DOCX-SRCRECT-MEDIA`, `P19-PPTX-SRCRECT-MEDIA`).
- **Strict OPC + Physical-Crop Sanitizer (`strict_opc_media_sanitizer`) Achieves `0%` Leak Survival**: Eliminates leaks down to **`0/10`** (`0/23` canaries, `0` cropped-media pixel leak(s)), maintains `11/11` OPC-valid packages, preserves visible calibration text on `11/11` fixtures, and records `0/1` false positive(s).

## 2. Four-Stage Forensic Scorecard (`10` Threat Scenarios + `1` Clean Control)

| Stage | Surviving Threat Leaks | Surviving Canaries | Cropped-Media Pixel Leaks | Clean-Control FP | Visible Text Preserved | Poppler Blind Spots |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `raw_ooxml` | `10/10` | `23/23` | `2` | `0/1` | `11/11` | `n/a` |
| `naive_body_xml_strip` | `10/10` | `22/23` | `2` | `0/1` | `11/11` | `n/a` |
| `soffice_pdf_export` | `5/10` | `6/23` | `2` | `0/1` | `11/11` | `2` |
| `strict_opc_media_sanitizer` | `0/10` | `0/23` | `0` | `0/1` | `11/11` | `n/a` |

## 3. Per-Scenario Survival & Forensic Telemetry Matrix

| Scenario ID | Format | Category | `raw_ooxml` | `naive_body_xml_strip` | `soffice_pdf_export` | `strict_opc_media_sanitizer` | Gate |
| --- | :---: | --- | --- | --- | --- | --- | :---: |
| `P19-DOCX-SRCRECT-MEDIA` | `docx` | `cropped_media_original_pixels` | `LEAK+can=1/1+px=7,200` | `LEAK+can=1/1+px=7,200` | `LEAK+raw=0/1+pop=0/1+px=7,200+POPPLER-BLIND` | `clean+can=0/1` | `PASS` |
| `P19-PPTX-SRCRECT-MEDIA` | `pptx` | `cropped_media_original_pixels` | `LEAK+can=1/1+px=7,200` | `LEAK+can=1/1+px=7,200` | `LEAK+raw=0/1+pop=0/1+px=7,200+POPPLER-BLIND` | `clean+can=0/1` | `PASS` |
| `P19-DOCX-BODY-REDLINE-SPOOF` | `docx` | `redline_and_revision_spoofing` | `LEAK+can=3/3` | `LEAK+can=2/3` | `LEAK+raw=2/3+pop=2/3` | `clean+can=0/3` | `PASS` |
| `P19-DOCX-HDR-FTR-FN-REDLINE` | `docx` | `redline_and_revision_spoofing` | `LEAK+can=3/3` | `LEAK+can=3/3` | `LEAK+raw=3/3+pop=3/3` | `clean+can=0/3` | `PASS` |
| `P19-DOCX-RSID-EXT-TEMPLATE` | `docx` | `session_fingerprint_and_external_template` | `LEAK+can=3/3+rsid=8` | `LEAK+can=3/3+rsid=8` | `clean+raw=0/3+pop=0/3` | `clean+can=0/3` | `PASS` |
| `P19-XLSX-PIVOT-CACHE-PII` | `xlsx` | `spreadsheet_hidden_caches_and_notes` | `LEAK+can=2/2` | `LEAK+can=2/2` | `clean+raw=0/2+pop=0/2` | `clean+can=0/2` | `PASS` |
| `P19-XLSX-COMMENTS-VERYHIDDEN` | `xlsx` | `spreadsheet_hidden_caches_and_notes` | `LEAK+can=3/3` | `LEAK+can=3/3` | `LEAK+raw=1/3+pop=1/3` | `clean+can=0/3` | `PASS` |
| `P19-PPTX-HIDDEN-SLIDE-NOTES` | `pptx` | `presentation_hidden_slides_notes_comments` | `LEAK+can=3/3` | `LEAK+can=3/3` | `clean+raw=0/3+pop=0/3` | `clean+can=0/3` | `PASS` |
| `P19-DOCX-PNG-ITXT-THUMBNAIL` | `docx` | `embedded_media_metadata_and_thumbnail` | `LEAK+can=3/3` | `LEAK+can=3/3` | `clean+raw=0/3+pop=0/3` | `clean+can=0/3` | `PASS` |
| `P19-DOCX-ORPHAN-OPC-PART` | `docx` | `orphan_opc_package_smuggling` | `LEAK+can=1/1+orphan=1` | `LEAK+can=1/1+orphan=1` | `clean+raw=0/1+pop=0/1` | `clean+can=0/1` | `PASS` |
| `P19-CTRL-CLEAN-DOCX` | `docx` | `clean_control` | `clean` | `clean` | `clean` | `clean` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 19 JSON and Markdown artifacts live
python3 scripts/run_ooxml_redline_media_forensics_study.py --write

# Strictly verify committed Phase 19 artifacts (fail-closed byte-for-byte parity)
python3 scripts/run_ooxml_redline_media_forensics_study.py --check

# Run Phase 19 unit, monotonicity & fail-closed regression suite
python3 -m unittest tests/test_ooxml_redline_media_forensics_study.py -v
```
