# Phase 3 OOXML → PDF Export Hygiene, Hidden-Data Leakage & Formula-Continuity Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md)

> **Measured Host Environment**: `LibreOffice 26.2.4.2 0229ac93fcf0d7cbc6376066c6f35021cef002dc` · `qpdf version 12.2.0` · `pdftotext version 25.11.0` · `Python 3.15.2`. Machine-readable data: [`ooxml-to-pdf-export-hygiene-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-to-pdf-export-hygiene-study.json).

Across **11** unsanitized hidden-data OOXML fixtures converted via default headless `soffice --headless --convert-to pdf`, **6/11** leaked hidden data into the exported PDF (`DOCX-01`, `DOCX-02`, `DOCX-06`, `OOXML-ADV-XLSX-COMMENTS`, `OOXML-ADV-DOCX-EXT-HYPERLINK`, `OOXML-ADV-DOCX-UNICODE-TAG`; classes: `core_metadata`, `custom_and_core_properties`, `external_hyperlink_uri`, `tracked_deletion_and_comments`, `unicode_tag_smuggling`, `xlsx_cell_comments`), while **5/11** were suppressed by default export (`PPTX-03`, `OOXML-ADV-XLSX-VERYHIDDEN`, `OOXML-ADV-PPTX-HIDDEN-SLIDE`, `OOXML-ADV-DOCX-VANISH`, `OOXML-ADV-DOCX-EXT-BEACON`). Pre-export OOXML sanitization eliminated **3/3** tested PDF export leaks with **18/18** `qpdf --check`-valid PDFs and **18/18** visible-text checks passing.

## 1. Study Summary

| Dimension | Measured Result |
| --- | :---: |
| Total deterministic synthetic OOXML fixtures (`expected 18`) | **`18`** (`PASS`) |
| Input OPC/XML integrity verified before export | **`18/18`** |
| Input baseline-marker & sanitized-control pre-checks verified | **`18/18`** |
| Unsanitized hidden-data fixtures that **LEAKED** into default PDF export | **`6/11`** |
| Unsanitized hidden-data fixtures **suppressed** by default PDF export | **`5/11`** |
| Pre-export sanitized controls yielding **0 leaks** in exported PDF | **`3/3`** |
| Exported PDFs passing `qpdf --check` & `--qdf` (`exit 0`) | **`18/18`** |
| Exported PDFs preserving required visible text | **`18/18`** |
| Post-sanitization stale cache (`P3-CTRL-XLSX-VH-SAN-CACHED`) masked broken formula (`420`) | **`YES`** |
| Post-sanitization forced recalc (`P3-CTRL-XLSX-VH-SAN-NOCACHE`) error token | **`#NAME?`** |
| Multilingual CJK + Arabic RTL (`DOCX-04`) preserved in `pdftotext` | **`PASS`** |
| Widescreen 16:9 geometry (`PPTX-01`) preserved in PDF `/MediaBox` | **`PASS`** (`1.7778`) |
| Overall Phase 3 export-hygiene verification gate | **PASS** |

## 2. Group A — Unsanitized OOXML → PDF Export Leakage Matrix

| Case ID | Format · Class | PDF Export Outcome | Leak Channels | Visible Text | `qpdf` | Gate | Empirical Finding |
| --- | --- | :---: | --- | :---: | :---: | :---: | --- |
| `DOCX-01` | `docx` · `core_metadata` | **LEAKED IN PDF** | `pdf_info`, `qdf_raw` | OK | OK | PASS | `core.xml` `dc:creator` propagates directly into PDF `/Info /Author`. |
| `DOCX-02` | `docx` · `tracked_deletion_and_comments` | **LEAKED IN PDF** | `pdf_info`, `pdftotext`, `qdf_raw` | OK | OK | PASS | Deleted tracked-change text (`<w:del>`) leaks verbatim into `pdftotext` and `core.xml` leaks into PDF `/Info /Author` (`word/comments.xml` verified absent in exported PDF). |
| `DOCX-06` | `docx` · `custom_and_core_properties` | **LEAKED IN PDF** | `pdf_info`, `qdf_raw` | OK | OK | PASS | `docProps/custom.xml` (`OpenBenchmarkQA`) is verified stripped on export, while `core.xml` `dc:creator` still leaks into PDF `/Info /Author`. |
| `PPTX-03` | `pptx` · `speaker_notes` | Suppressed (`0` leaks) | none | OK | OK | PASS | PPTX speaker notes (`notesSlide1.xml`) are suppressed by default Impress PDF export. |
| `OOXML-ADV-XLSX-VERYHIDDEN` | `xlsx` · `very_hidden_sheet` | Suppressed (`0` leaks) | none | OK | OK | PASS | `xlSheetVeryHidden` worksheet is suppressed by default Calc PDF export while dependent cell `Summary!A1` renders `420`. |
| `OOXML-ADV-XLSX-COMMENTS` | `xlsx` · `xlsx_cell_comments` | **LEAKED IN PDF** | `pdftotext` | OK | OK | PASS | Standard `xl/comments1.xml` cell comment canary leaks directly into the exported PDF text layer (line-wrapped across cell text). |
| `OOXML-ADV-PPTX-HIDDEN-SLIDE` | `pptx` · `hidden_slide` | Suppressed (`0` leaks) | none | OK | OK | PASS | Hidden slide (`show="0"`) is suppressed by default Impress PDF export. |
| `OOXML-ADV-DOCX-VANISH` | `docx` · `vanish_hidden_text` | Suppressed (`0` leaks) | none | OK | OK | PASS | Word `<w:vanish/>` hidden text run is suppressed by default Writer PDF export. |
| `OOXML-ADV-DOCX-EXT-BEACON` | `docx` · `external_template_beacon` | Suppressed (`0` leaks) | none | OK | OK | PASS | External `<w:attachedTemplate>` relationship (`TargetMode="External"` in `word/_rels/settings.xml.rels`) is not emitted as a PDF `/URI` or embedded string in offline export. |
| `OOXML-ADV-DOCX-EXT-HYPERLINK` | `docx` · `external_hyperlink_uri` | **LEAKED IN PDF** | `pdf_uri`, `qdf_raw` | OK | OK | PASS | External `<w:hyperlink>` relationship propagates verbatim into a clickable PDF `/URI` link annotation (`core.xml` scrubbed to isolate `/URI`). |
| `OOXML-ADV-DOCX-UNICODE-TAG` | `docx` · `unicode_tag_smuggling` | **LEAKED IN PDF** | `pdftotext`, `qdf_raw`, `unicode_tag` | OK | OK | PASS | Invisible Unicode Tag (`U+E0000..U+E007F`) smuggling payload survives DOCX -> PDF export verbatim via Tagged-PDF Marked Content (`/Span << /ActualText <FEFF...> >>` UTF-16BE surrogate pairs) and `pdftotext`. |

## 3. Group B — Pre-Export Sanitized Controls (Remediation Proof)

| Case ID | Format · Control | PDF Export Outcome | Visible Text | `qpdf` | Gate | Verification Note |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| `P3-CTRL-DOCX-02-SAN` | `docx` · `sanitized_revisions_metadata` | **CLEAN (`0` leaks)** | OK | OK | PASS | Pre-export acceptance of `<w:ins>`, deletion of `<w:del>`/comments, and `core.xml` scrubbing eliminates both text-layer and `/Info` PDF leaks. |
| `P3-CTRL-XLSX-COMMENTS-SAN` | `xlsx` · `sanitized_xlsx_comments` | **CLEAN (`0` leaks)** | OK | OK | PASS | Pre-export removal of `xl/comments1.xml` eliminates the Calc PDF text-layer leak while preserving all formula values (`600`, `200`, `OK`). |
| `P3-CTRL-DOCX-UNICODE-TAG-SAN` | `docx` · `sanitized_unicode_tag` | **CLEAN (`0` leaks)** | OK | OK | PASS | Pre-export stripping of `U+E0000..U+E007F` eliminates invisible smuggling from exported PDF Marked Content (`/ActualText`) and `pdftotext`. |

## 4. Group C — Formula-Recalculation & Structural-Fidelity Controls

| Case ID | Format · Control | Formula / Geometry Check | Visible Text | `qpdf` | Gate | Empirical Finding |
| --- | --- | --- | :---: | :---: | :---: | --- |
| `P3-CTRL-XLSX-VH-SAN-CACHED` | `xlsx` · `post_sanitization_stale_cache` | Stale cached `420` rendered (`0` error token) | OK | OK | PASS | Deleting `veryHidden` sheet `Rates` while retaining cached `<v>420</v>` still exports `420` even with `fullCalcOnLoad="1"` (stale cache masks broken dependency). |
| `P3-CTRL-XLSX-VH-SAN-NOCACHE` | `xlsx` · `post_sanitization_forced_recalc` | Calc error: **`#NAME?`** | OK | OK | PASS | Clearing cached `<v>` after deleting `veryHidden` sheet `Rates` forces Calc recalculation on PDF export, surfacing formula error (`#NAME?` / `#REF!`). |
| `DOCX-04` | `docx` · `multilingual_cjk_rtl_fidelity` | 5-script CJK + Arabic RTL intact | OK | OK | PASS | Multilingual English, Korean, Japanese, Chinese, and Arabic RTL text survives headless Writer PDF export into `pdftotext`. |
| `PPTX-01` | `pptx` · `widescreen_16_9_fidelity` | 16:9 `/MediaBox` ratio **`1.7778`** (OK) | OK | OK | PASS | 16:9 widescreen slide geometry (`12192000x6858000` EMU) is preserved in exported PDF `/MediaBox` aspect ratio (`~1.778`). |

## 5. Key Engineering Takeaways & Measurement Boundaries

- **Exporting to PDF is NOT an OOXML sanitizer**: Default headless `soffice --headless --convert-to pdf` leaked hidden/sensitive data on **6/11** unsanitized OOXML fixtures (`DOCX-01`, `DOCX-02`, `DOCX-06`, `OOXML-ADV-XLSX-COMMENTS`, `OOXML-ADV-DOCX-EXT-HYPERLINK`, `OOXML-ADV-DOCX-UNICODE-TAG`; classes: `core_metadata`, `custom_and_core_properties`, `external_hyperlink_uri`, `tracked_deletion_and_comments`, `unicode_tag_smuggling`, `xlsx_cell_comments`).
- **Stale Excel formula caches vs. forced recalculation**: On `P3-CTRL-XLSX-VH-SAN-CACHED` (deleting `veryHidden` sheet `Rates` while keeping cached `<v>420</v>` with `fullCalcOnLoad="1"`), stale cache masked the broken formula = **`YES`**; clearing `<v>` (`P3-CTRL-XLSX-VH-SAN-NOCACHE`) surfaced Calc error token **`#NAME?`**. Sanitizers and CI gates therefore cannot rely on PDF export alone to detect dangling formula dependencies.
- **Scope boundary**: Results reflect default headless `soffice --headless --convert-to pdf` settings on the recorded host environment (not custom LibreOffice filter JSON flags such as `ExportNotes=true` or `ExportHiddenSlides=true`, and not Microsoft Word/Excel desktop export engines). Each Group A fixture evaluates its targeted hidden-data class markers; `core.xml` author metadata propagation is measured on `DOCX-01`, `DOCX-02`, and `DOCX-06`.

## 6. Reproduce Locally

```bash
# Re-run live headless LibreOffice + qpdf + pdftotext study across all 18 deterministic fixtures
python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py

# Re-run live study without modifying committed results/
python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py --no-write

# Verify committed JSON invariants and byte-exact Markdown sync without re-running soffice
python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py --check
```
