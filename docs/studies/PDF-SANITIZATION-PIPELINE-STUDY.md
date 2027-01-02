# Phase 4 PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-SANITIZATION-PIPELINE-STUDY.md)

> **Measured Host Environment**: `qpdf version 12.2.0` · `Ghostscript 10.08.0` · `pdftotext version 25.11.0` · `Python 3.15.2`. Machine-readable data: [`pdf-sanitization-pipeline-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-sanitization-pipeline-study.json).

Across **12** deterministic synthetic PDF hidden-data and active-threat fixtures (plus **1** clean searchable control, **52** live CLI runs), `qpdf` structural rewrite purged only **1/12** (`8.3%`), default Ghostscript `pdfwrite` purged **4/12** (`33.3%`), hardened Ghostscript `pdfwrite` (`-dUseCropBox -dDOPDFMARKS=false -dPreserveAnnots=false -dPreserveMarkedContent=false`) purged **7/12** (`58.3%`) while preserving **13/13** searchable text, and Ghostscript `pdfimage24` (`150 DPI` rasterization) purged **12/12** (`100.0%`) with **0/13** text searchability and **`10.27×`** median file-size ratio.

## 1. Pipeline-Level Comparison Matrix

| Remediation Pipeline | Threats Purged | Threats Still Leaking | Searchable Text (`pdftotext`) | `qpdf` Valid | Benign Control | Median Size Ratio |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `qpdf_rewrite` (qpdf structural rewrite) | **`1/12 (8.3%)`** | `11/12` | `13/13 (100.0%)` | `13/13` | `1/1 clean` | `1.08x` |
| `gs_pdfwrite_default` (Ghostscript pdfwrite (default)) | **`4/12 (33.3%)`** | `8/12` | `13/13 (100.0%)` | `13/13` | `1/1 clean` | `3.59x` |
| `gs_pdfwrite_hardened` (Ghostscript pdfwrite (hardened flags)) | **`7/12 (58.3%)`** | `5/12` | `13/13 (100.0%)` | `13/13` | `1/1 clean` | `3.58x` |
| `gs_pdfimage24_raster` (Ghostscript pdfimage24 (150 DPI raster)) | **`12/12 (100.0%)`** | `0/12` | `0/13 (0.0%)` | `13/13` | `1/1 clean` | `10.27x` |

## 2. Per-Fixture Threat Survival Matrix (`13` Deterministic PDFs × `4` Pipelines)

| Fixture ID | Class | Original | `qpdf_rewrite` | `gs_pdfwrite_default` | `gs_pdfwrite_hardened` | `gs_pdfimage24_raster` | Gate | Description |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `P4-PDF-INCREMENTAL-HIST` | `incremental_eof_history` | **LEAK** | PURGED | PURGED | PURGED | PURGED | PASS | Incremental `%%EOF` revision 1 page stream orphaned by revision 2 update. |
| `P4-PDF-XMP-METADATA` | `xmp_metadata_stream` | **LEAK** | **LEAK** | PURGED | PURGED | PURGED | PASS | Catalog `/Metadata` XMP XML packet containing `<dc:creator>` canary. |
| `P4-PDF-INFO-METADATA` | `info_dictionary_author` | **LEAK** | **LEAK** | **LEAK** | **LEAK** | PURGED | PASS | Trailer `/Info` dictionary `/Author` metadata entry. |
| `P4-PDF-EMBEDDED-FILE` | `embedded_file_attachment` | **LEAK** | **LEAK** | **LEAK** | **LEAK** | PURGED | PASS | Catalog `/Names /EmbeddedFiles` `/EF` embedded text file attachment. |
| `P4-PDF-ANNOT-POPUP` | `sticky_note_annotation` | **LEAK** | **LEAK** | **LEAK** | PURGED | PURGED | PASS | Page `/Annots` sticky-note `/Subtype /Text` review comment (`/Contents`). |
| `P4-PDF-UNFLATTENED-FORM` | `unflattened_acroform_field` | **LEAK** | **LEAK** | PURGED | PURGED | PURGED | PASS | Unflattened `/AcroForm` `/Widget` text field value (`/V`) without static appearance stream. |
| `P4-PDF-CROPBOX-MARGIN` | `cropbox_hidden_margin` | **LEAK** | **LEAK** | PURGED | PURGED | PURGED | PASS | Text positioned outside `/CropBox` (`y=740` > `650`) inside `/MediaBox`. |
| `P4-PDF-BLACK-OVERLAY` | `black_rectangle_fake_redaction` | **LEAK** | **LEAK** | **LEAK** | **LEAK** | PURGED | PASS | Fake redaction: opaque black rectangle (`0 0 0 rg ... re f`) painted over live text stream. |
| `P4-PDF-WHITE-ON-WHITE` | `white_on_white_invisible_text` | **LEAK** | **LEAK** | **LEAK** | **LEAK** | PURGED | PASS | Invisible white text (`1 1 1 rg`) on white background (prompt-injection / ATS-stuffing vector). |
| `P4-PDF-ACTUALTEXT-TAG` | `actualtext_unicode_tag_smuggling` | **LEAK** | **LEAK** | **LEAK** | PURGED | PURGED | PASS | Tagged-PDF Marked Content `/Span << /ActualText <FEFF...> >>` carrying `U+E0000..U+E007F` Unicode Tags. |
| `P4-PDF-JAVASCRIPT-OPENACTION` | `openaction_javascript` | **LEAK** | **LEAK** | **LEAK** | **LEAK** | PURGED | PASS | Active PDF threat: Catalog `/OpenAction << /S /JavaScript /JS (...) >>` payload. |
| `P4-PDF-EXT-URI-LINK` | `external_uri_annotation` | **LEAK** | **LEAK** | **LEAK** | PURGED | PURGED | PASS | Clickable external `/Subtype /Link` `/A << /S /URI /URI (...) >>` annotation. |
| `P4-PDF-BENIGN-CLEAN-CTRL` | `clean_benign_control` | CLEAN (`searchable`) | CLEAN (`searchable`) | CLEAN (`searchable`) | CLEAN (`searchable`) | CLEAN (`no-text`) | PASS | Clean searchable control PDF measuring false-positive rate, text searchability, and file-size overhead. |

## 3. Key Engineering Takeaways & Measurement Boundaries

- **`qpdf` structural rewrite**: Purged **1/12** threat fixtures (`P4-PDF-INCREMENTAL-HIST`) and left **11/12** reachable hidden-data/active-threat classes intact.
- **Default Ghostscript `pdfwrite`**: Purged **4/12** and left **8/12** threats intact (`P4-PDF-INFO-METADATA`, `P4-PDF-EMBEDDED-FILE`, `P4-PDF-ANNOT-POPUP`, `P4-PDF-BLACK-OVERLAY`, `P4-PDF-WHITE-ON-WHITE`, `P4-PDF-ACTUALTEXT-TAG`, `P4-PDF-JAVASCRIPT-OPENACTION`, `P4-PDF-EXT-URI-LINK`).
- **Hardened Ghostscript `pdfwrite` (`-dUseCropBox -dDOPDFMARKS=false -dPreserveAnnots=false -dPreserveMarkedContent=false`)**: improved purge coverage from **4/12** to **7/12** while keeping **13/13** text searchable, with **5/12** classes still leaking (`P4-PDF-INFO-METADATA`, `P4-PDF-EMBEDDED-FILE`, `P4-PDF-BLACK-OVERLAY`, `P4-PDF-WHITE-ON-WHITE`, `P4-PDF-JAVASCRIPT-OPENACTION`).
- **Full pixel rasterization (`pdfimage24`, `150 DPI`)**: Purged **12/12** threats (`100.0%`), with **0/13** `pdftotext` searchability and **`10.27×`** median file-size ratio.
- **Scope boundary**: Results reflect the recorded host versions of `qpdf`, `gs`, and `pdftotext` on synthetic PDF 1.7 fixtures (no third-party documents, no OCR post-pass on rasterized outputs, and no commercial PDF redaction suites).
- **Verification gate**: Overall Phase 4 study verification = **PASS** (`13/13` fixtures passed, `12/12` baseline threats detected, `1/1` clean controls).

## 4. Reproduce Locally

```bash
# Re-run live 13-fixture x 4-pipeline study (qpdf + Ghostscript + pdftotext)
python3 scripts/run_pdf_sanitization_pipeline_study.py

# Re-run live study without overwriting committed results/
python3 scripts/run_pdf_sanitization_pipeline_study.py --no-write

# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs
python3 scripts/run_pdf_sanitization_pipeline_study.py --check
```
