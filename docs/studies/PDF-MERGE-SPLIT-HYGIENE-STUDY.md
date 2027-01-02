# Phase 7 PDF Page-Splitting, Cross-Document Merging & Linearization Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-MERGE-SPLIT-HYGIENE-STUDY.md)

> **Measured Host Environment**: `qpdf version 12.2.0` · `Ghostscript 10.08.0` · `pdfseparate version 25.11.0` · `pdfunite version 25.11.0` · `pdfdetach version 25.11.0` · `pdfinfo version 25.11.0` · `pdftotext version 25.11.0` · `Python 3.15.2`. Machine-readable data: [`pdf-merge-split-hygiene-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-merge-split-hygiene-study.json).

Across **12** deterministic synthetic PDF split, merge, and linearization scenarios evaluated live with local `qpdf`, Poppler (`pdfseparate`, `pdfunite`, `pdfdetach`, `pdfinfo`, `pdftotext`), and Ghostscript (`gs -sDEVICE=pdfwrite`), **3/4** Page-1-only extraction workflows silently leaked catalog-level secrets (including extractable `/EmbeddedFiles` attachments) from the source PDF into the 1-page output; only `qpdf --empty --pages` achieved zero leaks (verified = **`YES`**). On cross-document merges, using a confidential PDF as `qpdf`'s primary template copied all 5 catalog leaks onto a clean PDF even when zero confidential pages were selected (verified = **`YES`**), while both `pdfunite` and Ghostscript carried embedded attachments (and Ghostscript also carried the `/JavaScript` action payload under non-standard Catalog `/A`) regardless of input order (order symmetry = **`YES`**).

## 1. Study Summary

| Dimension | Measured Result |
| --- | :---: |
| Total deterministic PDF split/merge/linearization scenarios (`expected 12`) | **`12`** (`PASS`) |
| Deterministic synthetic source pre-checks verified | **`12/12`** |
| Page-1-only split workflows leaking catalog-level secrets | **`3/4`** |
| Safe split idiom (`qpdf --empty --pages toxic.pdf 1 --`) achieved 0 leaks & 0 attachments | **`YES`** |
| `qpdf` primary-template trap copied 5/5 catalog leaks with 0 toxic pages selected | **`YES`** |
| Safe merge idiom (`qpdf --empty --pages clean.pdf 1 toxic.pdf 1 --`) achieved 0 leaks | **`YES`** |
| `pdfunite` carried `/EmbeddedFiles` in both input orders (`clean+toxic` & `toxic+clean`) | **`YES`** |
| Ghostscript `pdfwrite` carried `/EmbeddedFiles` + `/JavaScript` payload in both input orders | **`YES`** |
| `qpdf --linearize` preserved 6/6 toxic leaks (linearization ≠ sanitization) | **`YES`** |
| `qpdf --linearize` purged overwritten incremental `%%EOF` shadow history | **`YES`** |
| Overall Phase 7 merge/split/linearization verification gate | **PASS** |

## 2. Group A — Page-1-Only Extraction (`split_catalog_inheritance`)

| Scenario ID | Operation | Pages | Attachments (`pdfdetach`) | Surviving Leaks | Gate | Empirical Finding |
| --- | --- | :---: | :---: | --- | :---: | --- |
| `P7-SPLIT-QPDF-PRIMARY` | `qpdf toxic.pdf --pages toxic.pdf 1 --` | `1` | `1` | `/EmbeddedFiles`, `/Info`, `JS action`, `/Outlines`, `XMP-creator` | PASS | Extracting only Page 1 with `toxic.pdf` as `qpdf`'s primary input drops Page 2 body text yet silently inherits all 5 catalog leaks (`/Info`, XMP, `/EmbeddedFiles`, `/Outlines`, `/OpenAction /JavaScript`) and `1` extractable attachment. |
| `P7-SPLIT-QPDF-EMPTY` | `qpdf --empty --pages toxic.pdf 1 --` | `1` | `0` | **0 leaks** | PASS | Extracting Page 1 from an `--empty` catalog drops Page 2 and all 5 catalog-level leaks (0 leaks, 0 attachments) while preserving Page 1 visible text. |
| `P7-SPLIT-PDFSEPARATE` | `pdfseparate -f 1 -l 1 toxic.pdf` | `1` | `1` | `/EmbeddedFiles`, `/Info`, `XMP-creator` | PASS | Poppler `pdfseparate -f 1 -l 1` removes Page 2, `/Outlines`, and `/OpenAction` yet silently carries `/Info`, XMP, and the extractable `/EmbeddedFiles` attachment into the split page. |
| `P7-SPLIT-GS-PDFWRITE` | `gs -dFirstPage=1 -dLastPage=1 -sDEVICE=pdfwrite` | `1` | `1` | `/EmbeddedFiles`, `/Info`, `JS action` | PASS | Ghostscript `pdfwrite` with `-dFirstPage=1 -dLastPage=1` drops Page 2, source XMP-only `<dc:creator>`, and the dangling Page-2 outline yet retains `/Info` (mirrored into regenerated XMP), `/EmbeddedFiles`, and the `/JavaScript` action payload (rewritten under non-standard Catalog `/A` rather than `/OpenAction`). |

## 3. Group B & C — Cross-Document Merge Contamination & Input-Order Symmetry

| Scenario ID | Operation | Pages | Attachments (`pdfdetach`) | Surviving Leaks | Gate | Empirical Finding |
| --- | --- | :---: | :---: | --- | :---: | --- |
| `P7-MERGE-QPDF-TOXIC-TEMPLATE` | `qpdf toxic.pdf --pages clean.pdf 1 --` | `1` | `1` | `/EmbeddedFiles`, `/Info`, `JS action`, `/Outlines`, `XMP-creator` | PASS | Primary-template inheritance trap: selecting ZERO pages of `toxic.pdf` (only `clean.pdf` Page 1) still copies all 5 catalog leaks + attachment from `toxic.pdf` onto the clean output. |
| `P7-MERGE-QPDF-EMPTY-CLEAN-P1` | `qpdf --empty --pages clean.pdf 1 toxic.pdf 1 --` | `2` | `0` | **0 leaks** | PASS | Merging `clean.pdf` Page 1 + `toxic.pdf` Page 1 into `--empty` preserves both public pages with 0/6 leaks and 0 attachments. |
| `P7-MERGE-PDFUNITE-CLEAN-TOXIC` | `pdfunite clean.pdf toxic.pdf` | `3` | `1` | `/EmbeddedFiles`, `Page2` | PASS | Poppler `pdfunite clean.pdf toxic.pdf` drops `/Info`, XMP, `/Outlines`, and `/OpenAction` yet silently carries `secret-appendix.txt` (`/EmbeddedFiles`) into the merged output. |
| `P7-MERGE-GS-CLEAN-TOXIC` | `gs -sDEVICE=pdfwrite clean.pdf toxic.pdf` | `3` | `1` | `/EmbeddedFiles`, `/Info`, `JS action`, `/Outlines`, `Page2` | PASS | Ghostscript `pdfwrite` merging `clean.pdf` then `toxic.pdf` carries `/Info` (mirrored into regenerated XMP), `/EmbeddedFiles`, `/Outlines`, and the `/JavaScript` action payload (rewritten under non-standard Catalog `/A`) into the merged document. |
| `P7-MERGE-PDFUNITE-TOXIC-FIRST` | `pdfunite toxic.pdf clean.pdf` | `3` | `1` | `/EmbeddedFiles`, `Page2` | PASS | Reversing input order (`pdfunite toxic.pdf clean.pdf`) produces the exact same `/EmbeddedFiles` carry-over (order-independent attachment inheritance). |
| `P7-MERGE-GS-TOXIC-FIRST` | `gs -sDEVICE=pdfwrite toxic.pdf clean.pdf` | `3` | `1` | `/EmbeddedFiles`, `/Info`, `JS action`, `/Outlines`, `Page2` | PASS | Reversing input order (`gs pdfwrite toxic.pdf clean.pdf`) carries the exact same `/Info`, `/EmbeddedFiles`, `/Outlines`, and `/JavaScript` (Catalog `/A`) payload. |

## 4. Group D — Linearization & Incremental `%%EOF` Shadow History

| Scenario ID | Operation | Pages · `%%EOF` | Linearized | Attachments | Surviving Leaks | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | --- | :---: | --- |
| `P7-LINEARIZE-QPDF-TOXIC` | `qpdf --linearize toxic.pdf` | `2` · `2` | `YES` | `1` | `/EmbeddedFiles`, `/Info`, `JS action`, `/Outlines`, `Page2`, `XMP-creator` | PASS | Fast Web View linearization (`qpdf --linearize`) is NOT a sanitizer: all 6 leaks (`/Info`, XMP, `/EmbeddedFiles`, `/Outlines`, `/OpenAction /JavaScript`, Page 2) survive intact. |
| `P7-LINEARIZE-QPDF-INCR` | `qpdf --linearize incr.pdf` | `1` · `2` | `YES` | `0` | **0 leaks** | PASS | Full xref reconstruction under `qpdf --linearize` purges overwritten incremental `%%EOF` shadow history (`SYNTH-P7-INCR-HISTORY-7707`) while preserving the final public revision (its 2 `%%EOF` markers are ISO 32000 Annex F linearized xref sections, not prior revisions). |

## 5. Key Engineering Takeaways & Measurement Boundaries

- **Always start `qpdf` page extraction from `--empty` (`qpdf --empty --pages src.pdf 1 -- out.pdf`)**: Using `src.pdf` as `qpdf`'s primary input inherited all 5 catalog leaks (`/Info`, XMP, `/EmbeddedFiles`, `/Outlines`, `/OpenAction /JavaScript`), while both `pdfseparate` and `gs -dFirstPage=1 -dLastPage=1` carried extractable `/EmbeddedFiles` attachments (and Ghostscript also retained `/Info` and the `/JavaScript` payload rewritten under non-standard Catalog `/A`) into the 1-page output.
- **Never use a confidential PDF as `qpdf`'s primary input template when assembling clean pages**: `qpdf toxic.pdf --pages clean.pdf 1 -- out.pdf` copied 5/5 catalog leaks onto `clean.pdf` despite selecting 0 pages from `toxic.pdf`, whereas `qpdf --empty --pages clean.pdf 1 toxic.pdf 1 -- out.pdf` yielded 0 leaks.
- **Merging a clean cover PDF first does NOT shield downstream recipients in `pdfunite` or Ghostscript**: `pdfunite` carried `/EmbeddedFiles` (`secret-appendix.txt`) and Ghostscript `pdfwrite` carried `/Info` (mirrored into regenerated XMP), `/EmbeddedFiles`, `/Outlines`, and the `/JavaScript` action payload (rewritten under non-standard Catalog `/A`) identically in both `clean+toxic` and `toxic+clean` orders.
- **Linearization (`qpdf --linearize`) purges overwritten `%%EOF` shadow history, NOT live catalog/page leaks**: Fast Web View reconstruction eliminated the overwritten Rev-1 stream on `SRC-INCR-1P` (`0` leaks), yet preserved 6/6 live catalog and page leaks on `SRC-TOXIC-2P`.
- **Scope boundary**: Measurements cover deterministic synthetic PDF 1.4 fixtures processed with local `qpdf`, Poppler (`pdfseparate`, `pdfunite`, `pdfdetach`, `pdfinfo`, `pdftotext`), and Ghostscript (`pdfwrite`). Page-level redaction leaks inside kept pages (e.g., `/CropBox` or black-rectangle overlays) are not removed by `qpdf --empty --pages` and require Phase 4 sanitization/rasterization.

## 6. Reproduce Locally

```bash
# Re-run live local qpdf + Poppler + Ghostscript merge/split/linearization study (12 scenarios)
python3 scripts/run_pdf_merge_split_hygiene_study.py

# Re-run live study without overwriting committed results/
python3 scripts/run_pdf_merge_split_hygiene_study.py --no-write

# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs
python3 scripts/run_pdf_merge_split_hygiene_study.py --check
```
