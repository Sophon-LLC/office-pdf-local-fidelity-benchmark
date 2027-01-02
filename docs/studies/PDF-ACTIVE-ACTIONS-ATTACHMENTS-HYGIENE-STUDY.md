# Phase 13: PDF Active Actions (`/OpenAction`/`/AA`/`/Names /JavaScript`), External-Action Links (`/URI`/`/Launch`/`/GoToR`/`/SubmitForm`), Embedded Attachments (`/EmbeddedFiles`/`/FileAttachment`/`/AF`) & Sanitization Survival Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-ACTIVE-ACTIONS-ATTACHMENTS-HYGIENE-STUDY.md)

> Empirical audit of **13** deterministic synthetic PDF 1.7 scenarios (`11` zero-pixel active-action & embedded-attachment threat channels + `2` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dShowAnnots=false`, and `gs -sDEVICE=pdfimage24` at **72 DPI** (`612×792` px) with `pdfdetach`, `pdftotext`, and `pdftoppm`.

## 1. Executive Summary

- **Gate Status**: **13/13** (`PASS`) scenarios matched expected empirical invariants.
- **Visual Stealth & Calibration**: Clean base verified = `True`; positive visible control verified = `True`; stealth vectors rendering with `0` changed pixels = **`11/11`** (`qpdf`), **`11/11`** (`gs_pdfwrite_default`), **`11/11`** (`gs_pdfwrite_no_annots`), and **`11/11`** (`gs_pdfimage24`).
- **Default Ghostscript `pdfwrite` Preserves `7/11` Active Threats & Attachments**: Default `gs -sDEVICE=pdfwrite` strips `4/11` vectors, yet retains **`7/11`** (`P13-ACTION-OPENACTION-JS`, `P13-ANNOT-LINK-URI`, `P13-ANNOT-LINK-LAUNCH`, `P13-ANNOT-LINK-GOTOR`, `P13-ANNOT-LINK-SUBMITFORM`, `P13-EMBED-NAMES-FILES`, `P13-EMBED-ANNOT-FILEATTACH`), leaving `2` extractable attachment scenario(s) (`pdfdetach`) and `1` Catalog `/OpenAction` → `/A` rewrite(s) (`P13-ACTION-OPENACTION-JS`).
- **`-dShowAnnots=false` Still Leaks Catalog Actions & Embedded Files**: Adding `-dShowAnnots=false` drops leaks from `7/11` to **`2/11`** (`P13-ACTION-OPENACTION-JS`, `P13-EMBED-NAMES-FILES`) while keeping `13/13` documents searchable; only full rasterization (`gs_pdfimage24`) reaches **`0/11`** leaks at the cost of text searchability (`0/13`).
- **Poppler `pdfdetach` Blind Spot on PDF/A-3 Catalog `/AF`**: `pdfdetach -list` reports `0` embedded files on `P13-EMBED-CATALOG-AF` across both `original` and `qpdf` (`original_pdfdetach_blind_spot_count = 1`, `qpdf` blind spots = `1`: `P13-EMBED-CATALOG-AF`) even while raw `/EmbeddedFile` bytes survive intact.

## 2. Local CLI Pipeline Scorecard (`11` Threat Scenarios + `2` Controls)

| Pipeline | Surviving Threats | `pdfdetach` Extractable | `pdfdetach` Blind Spots | Catalog `/A` Rewrites | `0`-px Stealth | Base Text Searchable | Visible Control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `qpdf` | `11/11` | `2` | `1` | `0` | `11/11` | `13/13` | `PASS` |
| `gs_pdfwrite_default` | `7/11` | `2` | `0` | `1` | `11/11` | `13/13` | `PASS` |
| `gs_pdfwrite_no_annots` | `2/11` | `1` | `0` | `1` | `11/11` | `13/13` | `PASS` |
| `gs_pdfimage24` | `0/11` | `0` | `0` | `0` | `11/11` | `0/13` | `PASS` |

## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` (det / diff_px) | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_no_annots` | `gs_pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P13-CTRL-CLEAN-BASE` | `calibration_control` | `det=0 / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-CTRL-VISIBLE-SECOND-LINE` | `calibration_control` | `det=0 / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,065` | `clean / 1,141` | `PASS` |
| `P13-ACTION-OPENACTION-JS` | `document_trigger_js` | `det=0 / 0` | `LEAK / 0` | `LEAK+REWRITE:/A / 0` | `LEAK+REWRITE:/A / 0` | `clean / 0` | `PASS` |
| `P13-ACTION-NAMES-JS` | `document_trigger_js` | `det=0 / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-ACTION-PAGE-AA-OPEN` | `document_trigger_js` | `det=0 / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-ACTION-CATALOG-AA-WC` | `document_trigger_js` | `det=0 / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-ANNOT-LINK-URI` | `annot_external_action` | `det=0 / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-ANNOT-LINK-LAUNCH` | `annot_external_action` | `det=0 / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-ANNOT-LINK-GOTOR` | `annot_external_action` | `det=0 / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-ANNOT-LINK-SUBMITFORM` | `annot_external_action` | `det=0 / 0` | `LEAK / 0` | `LEAK / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-EMBED-NAMES-FILES` | `embedded_attachments` | `det=1 / 0` | `LEAK+det=1 / 0` | `LEAK+det=1 / 0` | `LEAK+det=1 / 0` | `clean / 0` | `PASS` |
| `P13-EMBED-ANNOT-FILEATTACH` | `embedded_attachments` | `det=1 / 0` | `LEAK+det=1 / 0` | `LEAK+det=1 / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P13-EMBED-CATALOG-AF` | `embedded_attachments` | `det=0+BLIND / 0` | `LEAK+DETACH-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 13 JSON and Markdown artifacts live
python3 scripts/run_pdf_active_actions_attachments_hygiene_study.py

# Strictly verify committed Phase 13 artifacts (fail-closed)
python3 scripts/run_pdf_active_actions_attachments_hygiene_study.py --check

# Run Phase 13 unit & tampering regression suite
python3 -m unittest tests/test_pdf_active_actions_attachments_hygiene_study.py -v
```
