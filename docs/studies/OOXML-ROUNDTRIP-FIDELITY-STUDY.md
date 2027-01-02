# Phase 5 OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-ROUNDTRIP-FIDELITY-STUDY.md)

> **Measured Host Environment**: `LibreOffice 26.2.4.2 0229ac93fcf0d7cbc6376066c6f35021cef002dc` · `Python 3.15.2`. Machine-readable data: [`ooxml-roundtrip-fidelity-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-roundtrip-fidelity-study.json).

Across **14** deterministic synthetic OOXML fixtures (**4** structural-fidelity probes + **10** hidden-data/state probes) executed through **3** real headless LibreOffice round-trip pipelines (**42** total round-trips: native OOXML resave, OpenDocument `.odt`/`.ods`/`.odp` round-trip, and Legacy Binary 97–2003 `.doc`/`.xls`/`.ppt` round-trip), OpenDocument round-trips preserved **4/4** structural-fidelity fixtures with **0/3** PPTX geometry drifts, whereas Legacy Binary 97–2003 round-trips degraded **3/4** structural fixtures (collapsing a bare DOCX table into plain text, truncating Excel column 261 `JA10` into `#REF!`, and introducing slide-geometry EMU quantization drift on **3/3** PPTX decks). On hidden-data hygiene, native resave retained **9/10**, ODF retained **8/10**, and Legacy Binary retained **8/10** sensitive payloads (including invisible `U+E0000` Unicode Tag smuggling even through 1997 `.doc`, valid ECMA-376 `customXml/item1.xml` persisting on native `docx→docx` resave but stripped by `.odt`/`.doc`, and Excel `state="veryHidden"` silently downgraded to user-unhidable `state="hidden"`).

## 1. Study Summary & Pipeline Comparison

| Dimension | Measured Result |
| --- | :---: |
| Total deterministic synthetic OOXML fixtures (`expected 14`) | **`14`** (`PASS`) |
| Total live LibreOffice round-trip runs (`14 x 3 pipelines`) | **`42`** |
| Input OPC/XML integrity & baseline pre-checks verified | **`14/14`** OPC · **`14/14`** pre-check |
| Round-tripped OOXML outputs passing OPC/XML integrity & visible-text checks | **`42/42`** OPC · **`42/42`** visible text |
| Bare `<w:tbl>` (`DOCX-03`) collapsed in `.doc` vs. trailing-`<w:p>` control (`P5-CTRL-DOCX-03-WRAPPED`) preserved | **`YES`** |
| Excel col 261 (`JA10`) truncated to `#REF!` in `.xls` while preserved in `.ods` & resave | **`YES`** |
| 16:9 PPTX geometry exact in `.odp` & resave vs. quantization drift in `.ppt` (`3/3` decks) | **`YES`** |
| Excel `state="veryHidden"` silently downgraded to `state="hidden"` across all 3 pipelines | **`YES`** |
| Valid ECMA-376 `customXml` persisted on `docx→docx` resave, stripped on `.odt`/`.doc` (vs. `docProps/custom.xml` persisted in all 3) | **`YES`** |
| Invisible `U+E0000` Unicode Tag smuggling persisted across all 3 pipelines (including `.doc`) | **`YES`** |
| Overall Phase 5 round-trip fidelity verification gate | **PASS** |

| Pipeline | Structural Preserved | Structural Degraded | Hidden Persisted | State Downgraded (`veryHidden`→`hidden`) | Hidden Stripped | Hidden Unexpected | PPTX Geometry Drift | Runs Passed |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ooxml_direct_resave` (`OOXML→OOXML`) | **`4/4`** | **`0/4`** | **`8/10`** | **`1/10`** | **`1/10`** | **`0/10`** | **`0/3`** | **`14/14`** |
| `odf_roundtrip` (`OOXML→ODF→OOXML`) | **`4/4`** | **`0/4`** | **`7/10`** | **`1/10`** | **`2/10`** | **`0/10`** | **`0/3`** | **`14/14`** |
| `legacy_bin_roundtrip` (`OOXML→97-2003→OOXML`) | **`1/4`** | **`3/4`** | **`7/10`** | **`1/10`** | **`2/10`** | **`0/10`** | **`3/3`** | **`14/14`** |

## 2. Group A — Structural Fidelity & Cross-Format Silent Loss Matrix

| Case ID | Format · Probe | Direct Resave | ODF Round-Trip | Legacy Binary 97–2003 | Gate | Probe Scope & Finding |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| `DOCX-03` | `docx` · `bare_table_gridspan` | Preserved | Preserved | **TABLE LOST** (`0` tbl) | PASS | Bare `<w:tbl>` with `<w:gridSpan w:val="2"/>` directly before `<w:sectPr>` survives direct resave and `.odt` round-trip, but `.doc` collapses the entire table into one plain paragraph. |
| `P5-CTRL-DOCX-03-WRAPPED` | `docx` · `wrapped_table_gridspan_control` | Preserved | Preserved | Preserved | PASS | Single-variable causal control adding ONLY a trailing `<w:p>` between `DOCX-03`'s `<w:tbl>` and `<w:sectPr>`: survives all three pipelines including `.doc`. |
| `P5-XLSX-WIDE-COL261` | `xlsx` · `biff8_256_column_overflow` | Preserved | Preserved | **TRUNCATED** (`#REF!`) | PASS | Cell `JA10` (column 261 > BIFF8 256-column `IV` limit) referenced by `B10=A10+JA10`: preserved in direct resave and `.ods`, silently truncated with `#REF!` corruption in `.xls`. |
| `PPTX-01` | `pptx` · `widescreen_16_9_geometry` | Preserved | Preserved | **WIDTH DRIFT** (`+1588` EMU) | PASS | 16:9 widescreen slide geometry (`12192000 x 6858000` EMU) stays exact in direct resave and `.odp`, but `.ppt` introduces slide-width EMU quantization drift. |

## 3. Group B — Hidden-Data Persistence, State Downgrade & Selective Stripping Matrix

| Case ID | Format · Class | Direct Resave | ODF Round-Trip | Legacy Binary 97–2003 | Gate | Probe Scope & Finding |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| `DOCX-02` | `docx` · `tracked_changes_and_comments` | **PERSISTED** | **PERSISTED** | **PERSISTED** | PASS | Tracked deletions (`<w:del>`), insertions (`<w:ins>`), and `word/comments.xml` survive all three pipelines including `.odt` and `.doc`. |
| `DOCX-06` | `docx` · `custom_document_properties` | **PERSISTED** | **PERSISTED** | **PERSISTED** | PASS | `docProps/custom.xml` (`OpenBenchmarkQA`) survives direct resave, `.odt`, and `.doc` round-trips. |
| `OOXML-ADV-DOCX-VANISH` | `docx` · `vanish_hidden_text` | **PERSISTED** | **PERSISTED** | **PERSISTED** | PASS | Hidden `<w:vanish/>` run text survives all three pipelines (`resave`, `.odt`, `.doc`) with both `<w:vanish/>` and canary intact. |
| `OOXML-ADV-DOCX-UNICODE-TAG` | `docx` · `unicode_tag_smuggling` | **PERSISTED** | **PERSISTED** | **PERSISTED** | PASS | Invisible `U+E0000..U+E007F` Unicode Tag smuggling survives all three pipelines — even 1997 Word `.doc` binary round-trip. |
| `P5-DOCX-CUSTOMXML` | `docx` · `custom_xml_datastore` | **PERSISTED** | Stripped (`0` left) | Stripped (`0` left) | PASS | Valid ECMA-376 `customXml/item1.xml` + `customXml/itemProps1.xml` datastore persists on native `docx->docx` resave (`InteropGrabBag`), but is stripped by `.odt` and `.doc` round-trips. |
| `OOXML-ADV-DOCX-EXT-BEACON` | `docx` · `external_template_beacon` | Stripped (`0` left) | Stripped (`0` left) | Stripped (`0` left) | PASS | External `attachedTemplate` relationship beacon (`TargetMode="External"`) is stripped across all three pipelines. |
| `OOXML-ADV-XLSX-VERYHIDDEN` | `xlsx` · `veryhidden_sheet_state_downgrade` | **DOWNGRADED** (`veryHidden`→`hidden`) | **DOWNGRADED** (`veryHidden`→`hidden`) | **DOWNGRADED** (`veryHidden`→`hidden`) | PASS | `state="veryHidden"` worksheet (`Rates`) is silently downgraded to user-unhidable `state="hidden"` across all three pipelines while its canary and cross-sheet formula (`Rates!B1*10`) persist. |
| `OOXML-ADV-XLSX-COMMENTS` | `xlsx` · `worksheet_comments_and_formulas` | **PERSISTED** | **PERSISTED** | **PERSISTED** | PASS | `xl/comments1.xml` canary and core `SUM`/`AVERAGE`/`IF` formulas survive all three pipelines (`resave`, `.ods`, `.xls`). |
| `PPTX-03` | `pptx` · `speaker_notes` | **PERSISTED** | **PERSISTED** | **PERSISTED + WIDTH DRIFT** (`+1588` EMU) | PASS | Speaker notes (`notesSlide1.xml`) survive all three pipelines, with `.ppt` additionally introducing 16:9 width quantization drift. |
| `OOXML-ADV-PPTX-HIDDEN-SLIDE` | `pptx` · `hidden_slide_show_zero` | **PERSISTED** | **PERSISTED** | **PERSISTED + WIDTH DRIFT** (`+1588` EMU) | PASS | Hidden slide (`show="0"`) and its canary text survive all three pipelines, with `.ppt` additionally introducing 16:9 width quantization drift. |

## 4. Key Engineering Takeaways & Measurement Boundaries

- **OpenDocument (`.odt`/`.ods`/`.odp`) vs. Legacy Binary (`.doc`/`.xls`/`.ppt`) structural fidelity**: ODF preserved **4/4** structural probes with **0/3** PPTX geometry drifts, while Legacy Binary 97–2003 degraded **3/4** probes (collapsing a bare DOCX table into plain text, truncating Excel column 261 `JA10` into `#REF!`, and introducing slide-geometry EMU quantization drift on **3/3** PPTX decks).
- **Single-variable causal proof on `.doc` table collapse**: `DOCX-03` (bare `<w:tbl>` immediately before `<w:sectPr>`) collapsed to plain text in `.doc`, whereas `P5-CTRL-DOCX-03-WRAPPED` (adding ONLY a trailing `<w:p>` before `<w:sectPr>`) survived all three pipelines (verified = **`YES`**). Programmatic OOXML generators should always emit a trailing `<w:p>` before `<w:sectPr>` for legacy Word compatibility.
- **Format conversion is NOT a hidden-data sanitizer**: Native resave retained **9/10** hidden payloads while ODF and Legacy Binary each retained **8/10** — tracked changes (`<w:del>`/`<w:ins>`), review comments, `docProps/custom.xml`, `<w:vanish/>` hidden runs, invisible `U+E0000` Unicode Tag smuggling, speaker notes, and `show="0"` hidden slides survived all three pipelines. Valid ECMA-376 `customXml/item1.xml` + `itemProps1.xml` persisted on `docx→docx` resave via `InteropGrabBag` but was stripped on `.odt`/`.doc`, while external `attachedTemplate` beacons were stripped across all three.
- **Silent security-state downgrade on `xlSheetVeryHidden`**: Opening and re-saving an `.xlsx` workbook through LibreOffice (direct OOXML resave, `.ods`, or `.xls`) silently downgraded `Rates` from VBA-only `state="veryHidden"` to ordinary user-unhidable `state="hidden"` (verified = **`YES`**), leaving the sensitive sheet and cross-sheet formula intact but exposed to one-click Unhide in Excel.
- **Scope boundary**: Results reflect default headless `soffice --headless --convert-to ...` filters on the recorded host environment (not Microsoft Office desktop COM automation or third-party cloud converters). Visual rendering differences (font metrics, line wrapping, theme color interpolation) are outside this XML/OPC structural study.

## 5. Reproduce Locally

```bash
# Re-run live headless LibreOffice round-trip study (14 fixtures x 3 pipelines = 42 runs)
python3 scripts/run_ooxml_roundtrip_fidelity_study.py

# Re-run live study without overwriting committed results/
python3 scripts/run_ooxml_roundtrip_fidelity_study.py --no-write

# Verify committed JSON invariants and byte-exact Markdown sync without re-running soffice
python3 scripts/run_ooxml_roundtrip_fidelity_study.py --check
```
