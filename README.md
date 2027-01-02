# Office & PDF Local Fidelity and Redaction Hygiene Benchmark

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/notebooks/pdf-redaction-leak-audit.ipynb) · [View rendered notebook (nbviewer)](https://nbviewer.org/github/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/notebooks/pdf-redaction-leak-audit.ipynb)

> **Live Zero-Upload Web Inspectors (15 locales)**: Explore all zero-upload client-side checkers at [cueoffice.ai/tools](https://cueoffice.ai/tools) — [PDF Redaction Checker](https://cueoffice.ai/tools/pdf-redaction-checker) & [OOXML/PDF Security, Sanitizer & Redline Checker (`v1.12.0`)](https://cueoffice.ai/tools/ooxml-security-checker) (CSP `connect-src 'none'` · [GitHub Pages Mirror](https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/)) · [Security Architecture & Benchmarks](https://cueoffice.ai/docs/security) · Official Docs: [Read the Docs](https://office-pdf-local-fidelity-benchmark.readthedocs.io/en/latest/)


An open, deterministic 25-fixture diagnostic corpus and CLI verification harness for testing **PDF redaction hygiene** (`/CropBox` hidden margins, black-rectangle overlay fake redactions, unflattened `/AcroForm` fields, `/Info` + XMP metadata leaks) and **OOXML structural fidelity** (`.docx`, `.xlsx`, `.pptx`) across desktop office and PDF tools.

> **Status**: Reproducible diagnostic corpus and CLI auditor, not a commercial vendor leaderboard. Every fixture is generated deterministically from Python 3.10+ standard-library code (`MIT` license) using synthetic canary tokens (`SYNTH-CANARY-*`) with zero personal or third-party data.

---

## Why This Corpus Exists

Desktop users, journalists, and IT teams evaluating local `.docx` / `.xlsx` / `.pptx` editors and PDF utilities regularly encounter two distinct failure modes that look identical on screen:

1. **Visual Masking vs. Byte-Level PDF Hygiene**:
   - Cropping a PDF page in many viewers sets a non-destructive `/CropBox` rectangle while leaving cropped text streams intact (`PDF-01`).
   - Drawing a black rectangle over sensitive text (`0 0 0 rg ... re f`) hides it visually while `pdftotext` or `Ctrl+F` extracts the underlying bytes immediately (`PDF-02` vs. true byte-removed control `PDF-03`).
   - Saving a filled PDF form without flattening leaves `/AcroForm` `/V` values editable and extractable (`PDF-04` vs. `PDF-05`), and document properties/XMP streams often retain author history (`PDF-06`).
2. **Basic Text Opening vs. Round-Trip OOXML Structural Preservation**:
   - Opening a `.docx`, `.xlsx`, or `.pptx` file without errors does not guarantee preservation of tracked changes (`<w:ins>` / `<w:del>`), review comments, `gridSpan` merged table cells, CJK + Arabic RTL paragraphs (`w:bidi`), cross-sheet spreadsheet formulas, custom currency/ISO-date number formats, 16:9 slide geometry, or speaker notes (`DOCX-01..06`, `XLSX-01..06`, `PPTX-01..05`).

---

## Quick Start (Zero External Dependencies Required)

```bash
# 1. Deterministically generate all 25 synthetic fixtures + data/fixtures.jsonl
python3 scripts/generate_corpus.py

# 2. Run PDF byte-leak / qpdf / pdftotext + OOXML structural audit
python3 scripts/audit_suite.py

# 3. Optional: also test headless LibreOffice (`soffice`) PDF export across all 17 OOXML files
python3 scripts/audit_suite.py --roundtrip-soffice

# 4. Run unit test suite (verifies bit-for-bit SHA-256 determinism & 25/25 ground-truth assertions)
python3 -m unittest discover -s tests -v
```

When `qpdf`, `pdftotext` (Poppler), `gs` (Ghostscript), or `soffice` (LibreOffice) are installed on `PATH`, `audit_suite.py` automatically runs cross-validation checks (`qpdf --check` syntax verification and `pdftotext` extraction parity).

---

## Corpus Summary (`25` Deterministic Synthetic Fixtures)

| ID Range | Format | Count | Diagnostic Focus |
| --- | :---: | :---: | --- |
| `PDF-01` .. `PDF-08` | `.pdf` | `8` | `/CropBox` hidden-margin leak, black-rectangle fake redaction vs. true byte removal, unflattened vs. flattened `/AcroForm`, `/Info` + XMP metadata leak, 5-page extraction, uncompressed stream baseline |
| `DOCX-01` .. `DOCX-06` | `.docx` | `6` | Heading styles, tracked changes (`w:ins`/`w:del`) & comments, `gridSpan` merged tables, CJK + Arabic RTL (`w:bidi`), running header `PAGE` fields, `custom.xml` properties |
| `XLSX-01` .. `XLSX-06` | `.xlsx` | `6` | `SUM`/`AVERAGE`/`IF` formulas, multi-sheet cross-references, CJK `sharedStrings`, currency & ISO-8601 date `numFmts`, `mergeCells`, 1,000-row checksum table |
| `PPTX-01` .. `PPTX-05` | `.pptx` | `5` | 16:9 widescreen slide geometry (`12192000×6858000` EMU), 3-slide master/layout deck, speaker notes preservation/hygiene, dual vector cards, multilingual CJK typography |

Machine-readable checksums and expected assertions are written to [`data/fixtures.jsonl`](data/fixtures.jsonl).

---

## Empirical Forensic Suite & Master Matrix (24 Reports · 353 Scenarios)

> **Start Here — Unified Master Forensic Matrix**: See [`results/MASTER-FORENSIC-MATRIX.md`](results/MASTER-FORENSIC-MATRIX.md) (machine-readable index: [`results/master-forensic-matrix.json`](results/master-forensic-matrix.json)) for the auto-generated cross-study survival matrix, Poppler extractor blind-spot rollup, and SHA-256 verification ledger (`python3 scripts/build_master_matrix.py --check`).

### Pillar 1 — PDF Redaction & Visual Deception

| Phase | Study Report & Reproducible Runner | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `Base` | [Empirical CLI Remediation Matrix](results/CLI-REMEDIATION-MATRIX.md) (`scripts/benchmark_cli_remediations.py`) | `5` tests | `gs -sDEVICE=pdfwrite` and `qpdf` preserve hidden overlays/`/CropBox` leaks; `gs -sDEVICE=pdfimage24 -r150` yields `0` leaks; `qpdf` lossless stream compression reaches `-80.2%`. |
| `P1` | [Phase 1 PDF Redaction Reliability Study](results/PDF-REDACTION-RELIABILITY-STUDY.md) (`scripts/run_redaction_reliability_study.py`) | `16` fixtures · `5` workflows | Evaluates `/ToUnicode` CMap + `/Encoding`, incremental `%%EOF`, dark-banner & true-black benign false-positive controls, empty-text `INCONCLUSIVE_NO_TEXT` OCR boundary, and searchability vs. file-size tradeoffs (`6.94x`–`40.91x`). |
| `P1.1` | [Phase 1.1 Post-Study Engineering Verification Addendum](results/PHASE-1.1-POST-STUDY-VERIFICATION.md) (`scripts/run_post_study_remediation_check.py`) | `16` + `6` adversarial | Reproducible before/after comparison of `sophon-pdf-audit` `v1.14.5` vs. `PR #6`: benign false positives cut from `2/8` to `0/8`, `STUDY-IMG-01` flagged, and `6/6` adversarial PDF-spec regressions pass. |
| `P8` | [Phase 8 PDF Invisible-Text Injection & Text-vs-Visual Divergence](results/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md) (`scripts/run_pdf_text_visual_divergence_study.py`) | `12` scenarios × `4` CLIs | Pixel-exact `pdftoppm -gray -r 72` P5 PGM comparison (`484,704` px) proves `10/10` stealth vectors render with `0` changed pixels; `qpdf` keeps `10/10`, `gs pdfwrite` keeps `6/10`, `gs -dNoOutputFonts` drops `pdftotext` to `0/10` yet leaves `1/10` raw `/Properties` `/ActualText` + `3/10` hidden vector Bézier outlines (`6/10` truly clean); only `gs pdfimage24` achieves `0/10` leaks. |
| `P9` | [Phase 9 PDF Embedded-Image Forensics & Hidden Pixel Concealment](results/PDF-IMAGE-FORENSICS-STUDY.md) (`scripts/run_pdf_image_forensics_study.py`) | `14` scenarios × `4` CLIs | Pure-Python ISO/IEC 10918-1 baseline DCT JPEG encoder proves default `gs pdfwrite` leaks embedded JPEG `COM` + `APP1 XMP` + `APP1 EXIF` (`2/2`) while stripping PDF-level Image `/Metadata`; `-dPassThroughJPEGImages=false` scrubs `2/2` JPEG metadata leaks yet retains `9/10` hidden-pixel vectors (`W n` clips, `/CropBox`, `/SMask`, `/ca 0`, white covers, off-`/MediaBox`, `/OCG` `/OFF`); Poppler `pdfimages` misses `2/2` blind spots; only `gs pdfimage24 -dUseCropBox` purges `12/12`. |
| `P10` | [Phase 10 PDF Annotation, AcroForm `/V` vs. `/AP`, `/Redact` & `/F` Divergence](results/PDF-ANNOT-FORM-HYGIENE-STUDY.md) (`scripts/run_pdf_annot_form_hygiene_study.py`) | `12` scenarios × `4` CLIs | Default `gs pdfwrite` flattens `/Widget`s by baking spoofed `/AP` while dropping `/V`+`/TU`, yet preserves `7/10` non-Widget `/Annots` and `8/10` hidden leaks; `gs pdfimage24` purges `10/10` raw leaks YET **materializes invisible `/F 36` (`NoView+Print`) annotations visibly onto the page** and drops `/F 0` screen-only annotations; `-dShowAnnots=false` drops `4` visible overlays and strips the black cover off unapplied `/Subtype /Redact`. |
| `P11` | [Phase 11 PDF OCG Layers & `View` vs. `Print` Usage-Intent Divergence](results/PDF-OCG-LAYER-HYGIENE-STUDY.md) (`scripts/run_pdf_ocg_layer_hygiene_study.py`) | `12` scenarios × `4` CLIs | Default `gs pdfwrite` preserves `10/10` `/OCProperties` leaks AND **materializes hidden `/Form` XObject `/OC` layers into visible pixels + `pdftotext`**; `gs pdfimage24 -dPrinted=false` purges `10/10` raw leaks yet visually materializes `2` hidden layers (`/Annot /OC`, `/OCMD /VE [/Not ...]`); default `gs pdfimage24` print intent materializes `3` hidden layers (`ViewState /OFF + PrintState /ON`) and **drops `PrintState /OFF` black redaction covers**. |
| `P12` | [Phase 12 PDF Structure Tree, Accessibility Overrides & Nav Metadata](results/PDF-STRUCT-NAV-METADATA-HYGIENE-STUDY.md) (`scripts/run_pdf_struct_nav_metadata_hygiene_study.py`) | `12` scenarios × `4` CLIs | `10/10 → 5/10 → 2/10 → 0/10` staircase at `0` changed pixels: default `gs pdfwrite` strips `/StructTreeRoot`, `/Dests`/`/Threads`, and `/PieceInfo` yet preserves inline `/Span` (`/ActualText`/`/Alt`/`/E`, including `pdftotext` hijack) + `/Outlines` + `/PageLabels`; `-dPreserveMarkedContent=false -dNOOUTLINES` restores `12/12` base text yet STILL leaks `/Outlines` & `/PageLabels`; only `gs pdfimage24` reaches `0/10`. |
| `P14` | [Phase 14 PDF Graphics-State, Transparency & Tiling-Pattern Concealment](results/PDF-GRAPHICS-TRANSPARENCY-HYGIENE-STUDY.md) (`scripts/run_pdf_graphics_transparency_hygiene_study.py`) | `14` scenarios × `4` CLIs | `12/12 → 8/12 → 4/12 → 0/12` staircase across `/SMask`, `/ca 0`, `/BM`, `/PatternType 1`, and Form `/BBox`/`/Matrix`: `-dCompatibilityLevel=1.3` purges `4` transparency vectors yet **silently rasterizes all 4 transparency pages** (`14/14 → 10/14` searchability) while still leaking `4/4` tiling-pattern & micro-matrix vectors; `pdftotext` misses `5/12` raw leaks on `original`/`qpdf` and `2` on `gs`; only `gs pdfimage24` reaches `0/12`. |

### Pillar 2 — PDF Crypto, Structure & Forensic Hygiene

| Phase | Study Report & Reproducible Runner | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `P4` | [Phase 4 PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival](results/PDF-SANITIZATION-PIPELINE-STUDY.md) (`scripts/run_pdf_sanitization_pipeline_study.py`) | `13` fixtures × `4` CLIs | Benchmarks `qpdf` (`11/12` leaks), default `gs pdfwrite` (`8/12`), hardened `gs pdfwrite` (`5/12`), and `gs pdfimage24` (`0/12`) across incremental `%%EOF`, XMP, `/Info`, `/EmbeddedFiles`, sticky notes, `/AcroForm`, `/CropBox`, overlays, white text, `/ActualText` Unicode Tags, `/OpenAction /JavaScript`, and `/URI`. |
| `P6` | [Phase 6 PDF Encryption, Owner-DRM Bypass & Cleartext-Metadata Exposure](results/PDF-ENCRYPTION-HYGIENE-STUDY.md) (`scripts/run_pdf_encryption_hygiene_study.py`) | `12` scenarios | Proves `4/4` passwordless owner-DRM stripping across `R=2` RC4-40 through `R=6` AES-256, `2/2` `--cleartext-metadata` raw plaintext `<x:xmpmeta>`/canary exposure under AES-128/256 vs. `0`-byte exposure under `EncryptMetadata=true`, Ghostscript's silent `rc=0` blank-PDF trap vs. `-dPDFSTOPONERROR`, and why `qpdf --decrypt` preserves `/CropBox`/`/AcroForm`/overlay leaks while `gs pdfwrite` still leaks black-box overlays. |
| `P7` | [Phase 7 PDF Page-Splitting, Merging & Linearization Hygiene](results/PDF-MERGE-SPLIT-HYGIENE-STUDY.md) (`scripts/run_pdf_merge_split_hygiene_study.py`) | `12` scenarios | Proves `3/4` Page-1-only split workflows leak catalog-level secrets including `/EmbeddedFiles`; `qpdf` primary-template inheritance copies `5/5` catalog leaks onto a clean PDF even with `0` toxic pages selected (only `qpdf --empty --pages` yields `0` leaks); `pdfunite` carries `/EmbeddedFiles` and `gs` carries `/Info` + `/EmbeddedFiles` + `/JavaScript` rewritten under Catalog `/A` in both merge orders; `qpdf --linearize` purges `%%EOF` shadow history yet keeps `6/6` live leaks. |
| `P13` | [Phase 13 PDF Active Actions, External Links & Embedded Attachments](results/PDF-ACTIVE-ACTIONS-ATTACHMENTS-HYGIENE-STUDY.md) (`scripts/run_pdf_active_actions_attachments_hygiene_study.py`) | `13` scenarios × `4` CLIs | `11/11 → 7/11 → 2/11 → 0/11` staircase at `0` changed pixels: default `gs pdfwrite` preserves `7/11` threats (`/URI`, `/Launch`, `/GoToR`, `/SubmitForm`, `/Names /EmbeddedFiles`, hidden `/F 2` `/FileAttachment`, and Catalog `/OpenAction /JavaScript` rewritten under Catalog `/A`); `-dShowAnnots=false` still leaks `2/11`; Poppler `pdfdetach -list` reports `0` files on PDF/A-3 Catalog `/AF`; only `gs pdfimage24` purges `11/11`. |
| `P15` | [Phase 15 PDF Incremental Revisions, Shadow Objects & Custom Extensions](results/PDF-INCREMENTAL-SHADOW-OBJECT-HYGIENE-STUDY.md) (`scripts/run_pdf_incremental_shadow_object_hygiene_study.py`) | `14` scenarios × `4` CLIs | `12/12 → 6/12 → 6/12 → 1/12 → 0/12` staircase at `0` changed pixels: `qpdf` and `qpdf --linearize` purge all `6` incremental `%%EOF`/freed-object/dropped-page/orphan-xref/comment/post-EOF vectors yet keep `6/12` reachable custom-extension/Page-XMP/`/Info` leaks; default `gs pdfwrite` still carries live `/Info` (`1/12`) into `/Info` + synthesized XMP; Poppler `pdfinfo` misses `11/12` raw leaks on `original` and `5/6` on `qpdf`; only `gs pdfimage24` reaches `0/12`. |
| `P16` | [Phase 16 PDF Embedded Font Forensics & `-dNoOutputFonts` Outlines](results/PDF-FONT-FORENSICS-HYGIENE-STUDY.md) (`scripts/run_pdf_font_forensics_hygiene_study.py`) | `14` scenarios × `4` CLIs | Pure-Python TrueType SFNT generator proves `12/12 → 12/12 → 6/12 → 0/12 → 0/12` staircase: default `gs pdfwrite` still leaks `6/12` TrueType `name` Copyright/Designer records, custom private SFNT table (`XPRV`), `/BaseFont` PSName, `3 Tr` TrueType fonts, and `/CIDSystemInfo`; combined `pdftotext` + `pdffonts` misses `9/12` on `original`/`qpdf` and `5/6` on `gs`; vector outline conversion `gs -dNoOutputFonts` matches `gs pdfimage24` at `0/12` leaks (`14/14` zero-font vector PDFs). |
| `P17` | [Phase 17 PDF Color-Space, ICC Profiles & `sRGB` Conversion Forensics](results/PDF-COLORSPACE-ICC-HYGIENE-STUDY.md) (`scripts/run_pdf_colorspace_icc_hygiene_study.py`) | `15` scenarios × `4` CLIs | Pure-Python ICC v2.1.0 generator proves `13/13 → 13/13 → 8/13 → 4/13 → 0/13` staircase: default `gs pdfwrite` retains `8/13` active ICC binary tags (including private `xPRV`), `/Separation`/`/DeviceN` spot colorants, hex-re-encoded `/Indexed` LUTs, and `/ICCBased` white text; `-sColorConversionStrategy=sRGB` strips all `4` ICC profiles yet still leaks `4/13`; combined `pdftotext` + `pdfinfo` misses `11/13` on `original`/`qpdf`, `7/8` on `gs-def`, `3/4` on `sRGB`; only `gs pdfimage24` reaches `0/13`. |
| `P18` | [Phase 18 PDF Digital Signature Forensics & Post-Signature Updates](results/PDF-SIGNATURE-FORENSICS-HYGIENE-STUDY.md) (`scripts/run_pdf_signature_forensics_hygiene_study.py`) | `15` scenarios × `4` CLIs | Pure-Python RSA-2048 SHA-256 + ASN.1 DER X.509/CMS SignedData generator proves `13/13` signed PDFs verify as `Signature is Valid.` under `pdfsig` (including `3` post-signature incremental updates outside `/ByteRange`) in a `13/13 → 12/13 → 3/13 → 1/13 → 0/13` staircase: `qpdf` breaks `13/13` signatures to `Digest Mismatch.` while leaking `12/13`; `gs pdfwrite` strips `13/13` signatures yet leaks `3/13` and creates an unsigned visible stamp on `P18-CTRL-VISIBLE-STAMP`; `-dShowAnnots=false` still leaks `1/13` while erasing the stamp; `pdfsig` misses `12/13` (`9/13` missed by all 3 Poppler tools combined); only `gs pdfimage24` reaches `0/13`. |

### Pillar 3 — OOXML Fidelity & Export Hygiene

| Phase | Study Report & Reproducible Runner | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `P2` | [Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study](results/OOXML-HIDDEN-DATA-PARITY-REPORT.md) (`scripts/run_ooxml_hidden_data_parity_study.py`) | `24` DOCX/XLSX/PPTX | `24/24` structured parity between Node.js ESM and Python 3 stdlib covering `xlSheetVeryHidden`, review comments, hidden slides, `<w:vanish/>`, external relationship beacons, and invisible `U+E0000` Unicode Tag payloads. |
| `P2.1` | [Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Parity Study](results/OOXML-REMEDIATION-STUDY.md) (`scripts/run_ooxml_remediation_study.py`) | `12` fixtures | Before-vs-after leak purge, canary elimination, format-bound OPC/XML integrity, visible text & formula-dependency checks, and `12/12` bit-exact sanitized ZIP parity across Node.js ESM and Python 3 stdlib. |
| `P3` | [Phase 3 OOXML → PDF Export Hygiene & Formula-Continuity Study](results/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md) (`scripts/run_ooxml_to_pdf_export_hygiene_study.py`) | `18` fixtures (live `soffice`) | Headless LibreOffice `--convert-to pdf` + `qpdf` + `pdftotext` measuring `<w:del>`, `xl/comments1.xml`, `U+E0000` Unicode Tag smuggling, `/Info`, `/URI`, pre-export sanitized controls (`3/3` clean), stale Excel `<v>` formula caches under `fullCalcOnLoad="1"`, multilingual CJK/RTL, and 16:9 slide geometry. |
| `P5` | [Phase 5 OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study](results/OOXML-ROUNDTRIP-FIDELITY-STUDY.md) (`scripts/run_ooxml_roundtrip_fidelity_study.py`) | `14` fixtures × `3` formats (`42` runs) | Native OOXML resave vs. OpenDocument (`.odt`/`.ods`/`.odp`) vs. Legacy Binary 97–2003 (`.doc`/`.xls`/`.ppt`): isolates bare-table `.doc` collapse vs. trailing-`<w:p>` control, BIFF8 256-column `JA10` `#REF!` truncation, PPT97 16:9 EMU width quantization drift, `xlSheetVeryHidden` downgrade to `hidden`, ECMA-376 `customXml` persistence on resave vs. cross-format stripping, and `U+E0000` Unicode Tag persistence. |
| `P19` | [Phase 19 OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Pixel Leaks, `rsid` & Orphan OPC Forensics](results/OOXML-REDLINE-MEDIA-FORENSICS-STUDY.md) (`scripts/run_ooxml_redline_media_forensics_study.py`) | `11` fixtures × `4` stages (`23` canaries) | Proves `10/10` threat fixtures leak under naïve body-only XML stripping (`22/23` canaries + `2` uncropped `<a:srcRect>` images with `7,200` hidden crimson pixels each); real headless LibreOffice PDF export retains `5/10` leaks including both uncropped media pixel leaks (invisible to Poppler `pdftotext`+`pdfinfo`: `2/5` blind spots); strict OPC + physical-crop sanitizer reaches `0/10` leaks (`0/23` canaries, `11/11` OPC-valid). |

### Baseline & Cross-Runtime Parity

| Phase | Study Report & Reproducible Runner | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `Base` | [Baseline Verification Report](results/BASELINE-REPORT.md) (`scripts/audit_suite.py`) | `25` fixtures | `25/25` deterministic PASS across `8` PDF + `6` DOCX + `6` XLSX + `5` PPTX fixtures with `qpdf`, `pdftotext`, Ghostscript, and headless LibreOffice cross-validation. |
| `Base` | [22-Fixture Node.js vs. Python Stdlib Cross-Runtime Parity Report](results/CROSS-RUNTIME-PARITY-REPORT.md) (`scripts/run_cross_runtime_parity_check.py`) | `22` PDF fixtures | `22/22` structured parity between zero-dependency Node.js ESM and Python 3 stdlib across all `16` Phase 1 fixtures + `6` PDF-spec adversarial regressions. |

![PDF Fake-Redaction Byte Leak Audit Across CLI Tools](docs/pdf-redaction-leak-comparison.svg)

![Deterministic 25-Fixture Diagnostic Corpus Coverage Matrix](docs/ooxml-and-pdf-corpus-coverage.svg)

*Hugging Face Datasets Mirror Card*: [`huggingface/README.md`](huggingface/README.md) · *GitHub Actions Verification CI*: [`.github/workflows/ci.yml`](.github/workflows/ci.yml)

---

## Maintainer & Scope Disclosure

Maintained by [Sophon LLC](https://sophoninc.com/) (Sheridan, Wyoming), makers of [Cue Office](https://cueoffice.ai/) (desktop Docs, Sheets, Slides, and PDF suite; free document viewing, Premium editing/export/AI/advanced PDF utilities per [terms](https://cueoffice.ai/terms)). This corpus is a vendor-neutral diagnostic suite; Cue Office is not ranked against third-party tools here.

Issues and pull requests adding reproducible public-domain edge cases or open CLI verification adapters are welcome under the [MIT License](LICENSE).

## Automated CI, pre-commit & MCP Integration

To run these PDF redaction and OOXML structural checks offline in pull requests, local commits, or MCP clients:

- **MIT CLI, GitHub Action & MCP Server**: [Sophon-LLC/sophon-mcp](https://github.com/Sophon-LLC/sophon-mcp) (OASIS SARIF 2.1.0 output; pin to a release tag such as `Sophon-LLC/sophon-mcp@v1.14.5` with `allow-empty: 'false'` for strict CI gates; see [`examples/integrations/github-actions-pdf-gate.yml`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/github-actions-pdf-gate.yml) and [`examples/integrations/pre-commit-config.yaml`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/pre-commit-config.yaml)).
- **Remediation Loop (`qpdf` / `mat2` / `Dangerzone` / `Stirling-PDF`)**: [remediation-loop-qpdf-mat2.md](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/remediation-loop-qpdf-mat2.md).
