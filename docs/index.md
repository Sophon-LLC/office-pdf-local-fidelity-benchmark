# Office & PDF Local Fidelity and Redaction Hygiene Benchmark

> **Live Zero-Upload Web Inspectors (15 locales)**: Explore all browser-only zero-upload tools at [cueoffice.ai/tools](https://cueoffice.ai/tools) — [PDF Redaction Checker](https://cueoffice.ai/tools/pdf-redaction-checker) & [OOXML/PDF Security, Sanitizer & Redline Checker (`v1.12.0`)](https://cueoffice.ai/tools/ooxml-security-checker) (CSP `connect-src 'none'` · [GitHub Pages Mirror](https://sophon-llc.github.io/office-pdf-local-fidelity-benchmark/)) · [Security Architecture & Benchmarks](https://cueoffice.ai/docs/security) · Official Docs: [Read the Docs](https://office-pdf-local-fidelity-benchmark.readthedocs.io/en/latest/)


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

Machine-readable checksums and expected assertions are written to [`data/fixtures.jsonl`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/data/fixtures.jsonl).

---

## Empirical Forensic Suite & Master Matrix (24 Reports · 353 Scenarios)

> **Start Here — Unified Master Forensic Matrix**: Open the [Master Forensic Matrix](MASTER_FORENSIC_MATRIX.md) (machine-readable JSON: [`results/master-forensic-matrix.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/master-forensic-matrix.json)) for the auto-generated cross-study survival matrix, Poppler extractor blind-spot rollup, and SHA-256 verification ledger. Every empirical study below is indexed directly on Read the Docs.

### Pillar 1 — PDF Redaction & Visual Deception

| Phase | Study Report (Read the Docs) | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `Base` | [Empirical CLI Remediation Matrix](studies/CLI-REMEDIATION-MATRIX.md) | `5` tests | `gs -sDEVICE=pdfwrite` and `qpdf` preserve hidden overlays/`/CropBox` leaks; `gs -sDEVICE=pdfimage24 -r150` yields `0` leaks; `qpdf` lossless stream compression reaches `-80.2%`. |
| `P1` | [Phase 1 PDF Redaction Reliability Study](studies/PDF-REDACTION-RELIABILITY-STUDY.md) | `16` fixtures · `5` workflows | Evaluates `/ToUnicode` CMap + `/Encoding`, incremental `%%EOF`, dark-banner & true-black benign false-positive controls, empty-text `INCONCLUSIVE_NO_TEXT` OCR boundary, and searchability vs. file-size tradeoffs (`6.94x`–`40.91x`). |
| `P1.1` | [Phase 1.1 Post-Study Engineering Verification Addendum](studies/PHASE-1.1-POST-STUDY-VERIFICATION.md) | `16` + `6` adversarial | Before/after verification of `sophon-pdf-audit` `v1.14.5` vs. `PR #6`: benign false positives reduced from `2/8` to `0/8`, `STUDY-IMG-01` flagged, and `6/6` adversarial PDF-spec regressions pass. |
| `P8` | [Phase 8 PDF Invisible-Text Injection & Text-vs-Visual Divergence](studies/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md) | `12` scenarios × `4` CLIs | Pixel-exact `pdftoppm -gray -r 72` P5 PGM comparison (`484,704` px) proves `10/10` stealth vectors render with `0` changed pixels; `qpdf` keeps `10/10`, `gs pdfwrite` keeps `6/10`, `gs -dNoOutputFonts` drops `pdftotext` to `0/10` yet leaves `1/10` raw `/Properties` `/ActualText` + `3/10` hidden vector Bézier outlines (`6/10` truly clean); only `gs pdfimage24` achieves `0/10` leaks. |
| `P9` | [Phase 9 PDF Embedded-Image Forensics & Hidden Pixel Concealment](studies/PDF-IMAGE-FORENSICS-STUDY.md) | `14` scenarios × `4` CLIs | Pure-Python baseline DCT JPEG encoder proves default `gs pdfwrite` leaks embedded JPEG `COM`/`APP1 XMP`/`APP1 EXIF` (`2/2`) while stripping PDF-level Image `/Metadata`; `-dPassThroughJPEGImages=false` scrubs `2/2` JPEG metadata leaks yet retains `9/10` hidden-pixel vectors; `pdfimages` misses `2/2` blind spots (default-OFF `/OCG` and orphaned `/XObject`); only `gs pdfimage24 -dUseCropBox` purges `12/12`. |
| `P10` | [Phase 10 PDF Annotation, AcroForm `/V` vs. `/AP`, `/Redact` & `/F` Divergence](studies/PDF-ANNOT-FORM-HYGIENE-STUDY.md) | `12` scenarios × `4` CLIs | Default `gs pdfwrite` flattens `/Widget`s while preserving `7/10` non-Widget `/Annots` and `8/10` hidden leaks; `gs pdfimage24` purges `10/10` raw leaks YET **burns invisible `/F 36` (`NoView+Print`) annotations visibly onto the page** and drops `/F 0` screen-only annotations; `-dShowAnnots=false` drops `4` visible overlays and uncovers unapplied `/Subtype /Redact` text. |
| `P11` | [Phase 11 PDF OCG Layers & `View` vs. `Print` Usage-Intent Divergence](studies/PDF-OCG-LAYER-HYGIENE-STUDY.md) | `12` scenarios × `4` CLIs | Default `gs pdfwrite` preserves `10/10` `/OCProperties` leaks AND **materializes hidden `/Form` XObject `/OC` layers into visible pixels + `pdftotext`**; `gs pdfimage24 -dPrinted=false` still materializes `2` hidden layers (`/Annot /OC`, `/OCMD /VE [/Not ...]`); default `gs pdfimage24` print intent materializes `3` hidden layers (`ViewState /OFF + PrintState /ON`) and **drops `PrintState /OFF` black redaction covers**. |
| `P12` | [Phase 12 PDF Structure Tree, Accessibility Overrides & Nav Metadata](studies/PDF-STRUCT-NAV-METADATA-HYGIENE-STUDY.md) | `12` scenarios × `4` CLIs | `10/10 → 5/10 → 2/10 → 0/10` staircase at `0` changed pixels: default `gs pdfwrite` strips `/StructTreeRoot`, `/Dests`/`/Threads`, and `/PieceInfo` yet preserves inline `/Span` (`/ActualText`/`/Alt`/`/E`, including `pdftotext` hijack) + `/Outlines` + `/PageLabels`; `-dPreserveMarkedContent=false -dNOOUTLINES` restores `12/12` base text yet STILL leaks `/Outlines` & `/PageLabels`; only `gs pdfimage24` reaches `0/10`. |
| `P14` | [Phase 14 PDF Graphics-State, Transparency & Tiling-Pattern Concealment](studies/PDF-GRAPHICS-TRANSPARENCY-HYGIENE-STUDY.md) | `14` scenarios × `4` CLIs | `12/12 → 8/12 → 4/12 → 0/12` staircase across `/SMask`, `/ca 0`, `/BM`, `/PatternType 1`, and Form `/BBox`/`/Matrix`: `-dCompatibilityLevel=1.3` purges `4` transparency vectors yet **silently rasterizes all 4 transparency pages** (`14/14 → 10/14` searchability) while still leaking `4/4` tiling-pattern & micro-matrix vectors; `pdftotext` misses `5/12` on `original`/`qpdf` and `2` on `gs`; only `gs pdfimage24` reaches `0/12`. |

### Pillar 2 — PDF Crypto, Structure & Forensic Hygiene

| Phase | Study Report (Read the Docs) | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `P4` | [Phase 4 PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival](studies/PDF-SANITIZATION-PIPELINE-STUDY.md) | `13` fixtures × `4` CLIs | Compares `qpdf` (`11/12` leaks), default `gs pdfwrite` (`8/12`), hardened `gs pdfwrite` (`5/12`), and `gs pdfimage24` (`0/12`) across threat survival, text searchability, and file-size overhead. |
| `P6` | [Phase 6 PDF Encryption, Owner-DRM Bypass & Cleartext-Metadata Exposure](studies/PDF-ENCRYPTION-HYGIENE-STUDY.md) | `12` scenarios | Measures `4/4` passwordless owner-DRM stripping across `R=2..6`, `2/2` `--cleartext-metadata` raw plaintext XMP exposure under AES-128/256, user-password owner-DRM stripping, Ghostscript's silent `rc=0` blank-PDF trap vs. `-dPDFSTOPONERROR`, and decryption redaction hygiene. |
| `P7` | [Phase 7 PDF Page-Splitting, Merging & Linearization Hygiene](studies/PDF-MERGE-SPLIT-HYGIENE-STUDY.md) | `12` scenarios | Measures `3/4` Page-1-only catalog-leak inheritance, `qpdf` primary-template contamination (`5/5` leaks) vs. `--empty --pages` (`0` leaks), order-independent `/EmbeddedFiles` & `/JavaScript` merge carry-over, and Fast Web View linearization vs. incremental `%%EOF` shadow history. |
| `P13` | [Phase 13 PDF Active Actions, External Links & Embedded Attachments](studies/PDF-ACTIVE-ACTIONS-ATTACHMENTS-HYGIENE-STUDY.md) | `13` scenarios × `4` CLIs | `11/11 → 7/11 → 2/11 → 0/11` staircase at `0` changed pixels: default `gs pdfwrite` preserves `7/11` threats (`/URI`, `/Launch`, `/GoToR`, `/SubmitForm`, `/Names /EmbeddedFiles`, hidden `/F 2` `/FileAttachment`, and Catalog `/OpenAction /JavaScript` rewritten under Catalog `/A`); `-dShowAnnots=false` still leaks `2/11`; Poppler `pdfdetach -list` reports `0` files on PDF/A-3 Catalog `/AF`; only `gs pdfimage24` purges `11/11`. |
| `P15` | [Phase 15 PDF Incremental Revisions, Shadow Objects & Custom Extensions](studies/PDF-INCREMENTAL-SHADOW-OBJECT-HYGIENE-STUDY.md) | `14` scenarios × `4` CLIs | `12/12 → 6/12 → 6/12 → 1/12 → 0/12` staircase at `0` changed pixels: `qpdf` and `qpdf --linearize` purge `6` incremental/orphan/comment/post-EOF vectors yet keep `6/12` reachable custom-extension/Page-XMP/`/Info` leaks; default `gs pdfwrite` retains live `/Info` (`1/12`); Poppler `pdfinfo` misses `11/12` raw leaks on `original` and `5/6` on `qpdf`; only `gs pdfimage24` reaches `0/12`. |
| `P16` | [Phase 16 PDF Embedded Font Forensics & `-dNoOutputFonts` Outlines](studies/PDF-FONT-FORENSICS-HYGIENE-STUDY.md) | `14` scenarios × `4` CLIs | `12/12 → 12/12 → 6/12 → 0/12 → 0/12` staircase: default `gs pdfwrite` still leaks `6/12` embedded TrueType `name` Copyright/Designer records, private SFNT table (`XPRV`), `/BaseFont` PSName, `3 Tr` TrueType fonts, and `/CIDSystemInfo`; combined `pdftotext` + `pdffonts` misses `9/12` on `original`/`qpdf` and `5/6` on `gs`; `gs -dNoOutputFonts` matches `gs pdfimage24` at `0/12` leaks (`14/14` zero-font vector outputs). |
| `P17` | [Phase 17 PDF Color-Space, ICC Profiles & `sRGB` Conversion Forensics](studies/PDF-COLORSPACE-ICC-HYGIENE-STUDY.md) | `15` scenarios × `4` CLIs | `13/13 → 13/13 → 8/13 → 4/13 → 0/13` staircase: default `gs pdfwrite` retains `8/13` active ICC binary tags (`xPRV`), spot colorants, hex-re-encoded `/Indexed` LUTs, and white text; `-sColorConversionStrategy=sRGB` purges all `4` ICC profiles while keeping `15/15` searchable yet retains `4/13` leaks; combined `pdftotext` + `pdfinfo` misses `11/13` on `original`/`qpdf`, `7/8` on `gs-def`, `3/4` on `sRGB`; only `gs pdfimage24` reaches `0/13`. |
| `P18` | [Phase 18 PDF Digital Signature Forensics & Post-Signature Updates](studies/PDF-SIGNATURE-FORENSICS-HYGIENE-STUDY.md) | `15` scenarios × `4` CLIs | `13/13` RSA-2048 signed PDFs verify as `Signature is Valid.` under `pdfsig` (including `3` post-signature incremental updates outside `/ByteRange`) in a `13/13 → 12/13 → 3/13 → 1/13 → 0/13` staircase: `qpdf` breaks `13/13` signatures to `Digest Mismatch.` while leaking `12/13`; `gs pdfwrite` strips `13/13` signatures yet leaks `3/13` and creates a counterfeit unsigned visible stamp on `P18-CTRL-VISIBLE-STAMP`; `-dShowAnnots=false` still leaks `1/13` while erasing the stamp; `pdfsig` misses `12/13` (`9/13` missed by all 3 Poppler tools combined); only `gs pdfimage24` reaches `0/13`. |

### Pillar 3 — OOXML Fidelity & Export Hygiene

| Phase | Study Report (Read the Docs) | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `P2` | [Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study](studies/OOXML-HIDDEN-DATA-PARITY-REPORT.md) | `24` DOCX/XLSX/PPTX | `24/24` structured parity between Node.js ESM and Python 3 stdlib covering `xlSheetVeryHidden`, review comments, hidden slides, `<w:vanish/>`, external relationship beacons, and invisible Unicode Tag payloads. |
| `P2.1` | [Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Parity Study](studies/OOXML-REMEDIATION-STUDY.md) | `12` fixtures | Before-vs-after leak purge, OPC/XML integrity, visible text & formula-dependency checks, and `12/12` bit-exact sanitized ZIP parity across Node.js ESM and Python 3 stdlib. |
| `P3` | [Phase 3 OOXML → PDF Export Hygiene & Formula-Continuity Study](studies/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md) | `18` fixtures (live `soffice`) | Headless LibreOffice PDF export + `qpdf` + `pdftotext` measuring `<w:del>`, `xl/comments1.xml`, `U+E0000` Unicode Tag smuggling, `/Info`, `/URI`, pre-export sanitized controls (`3/3` clean), stale Excel `<v>` caches under `fullCalcOnLoad="1"`, multilingual CJK/RTL, and 16:9 geometry. |
| `P5` | [Phase 5 OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study](studies/OOXML-ROUNDTRIP-FIDELITY-STUDY.md) | `14` fixtures × `3` formats (`42` runs) | Direct OOXML resave vs. OpenDocument (`.odt`/`.ods`/`.odp`) vs. Legacy Binary 97–2003 (`.doc`/`.xls`/`.ppt`): isolates bare-table `.doc` collapse vs. trailing-`<w:p>` control, BIFF8 column-261 `#REF!` truncation, PPT97 width quantization drift, `xlSheetVeryHidden` downgrade, ECMA-376 `customXml` resave persistence vs. cross-format stripping, and hidden-data persistence. |
| `P19` | [Phase 19 OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Pixel Leaks, `rsid` & Orphan OPC Forensics](studies/OOXML-REDLINE-MEDIA-FORENSICS-STUDY.md) | `11` fixtures × `4` stages (`23` canaries) | `10/10` threat fixtures leak under naïve body-only XML stripping (`22/23` canaries + `2` uncropped `<a:srcRect>` images with `7,200` hidden crimson pixels each); headless LibreOffice PDF export retains `5/10` leaks including both uncropped media pixel leaks (`2/5` Poppler `pdftotext`+`pdfinfo` blind spots); strict OPC + physical-crop sanitizer reaches `0/10` leaks (`11/11` OPC-valid). |

### Baseline & Cross-Runtime Parity

| Phase | Study Report (Read the Docs) | Scope | Key Empirical Findings |
| :---: | --- | :---: | --- |
| `Base` | [Baseline Verification Report](studies/BASELINE-REPORT.md) | `25` fixtures | `25/25` deterministic PASS across `8` PDF + `6` DOCX + `6` XLSX + `5` PPTX fixtures with `qpdf`, `pdftotext`, Ghostscript, and headless LibreOffice cross-validation. |
| `Base` | [22-Fixture Node.js vs. Python Stdlib Cross-Runtime Parity Report](studies/CROSS-RUNTIME-PARITY-REPORT.md) | `22` PDF fixtures | `22/22` structured parity between zero-dependency Node.js ESM and Python 3 stdlib across all `16` Phase 1 fixtures + `6` PDF-spec adversarial regressions. |

![PDF Fake-Redaction Byte Leak Audit Across CLI Tools](pdf-redaction-leak-comparison.svg)

![Deterministic 25-Fixture Diagnostic Corpus Coverage Matrix](ooxml-and-pdf-corpus-coverage.svg)

*Hugging Face Datasets Mirror Card*: [`huggingface/README.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/huggingface/README.md) · *GitHub Actions Verification CI*: [`.github/workflows/ci.yml`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/.github/workflows/ci.yml)

---

## Maintainer & Scope Disclosure

Maintained by **Sophon LLC** ([sophoninc.com](https://sophoninc.com/) · [GitHub](https://github.com/Sophon-LLC) · [Hugging Face](https://huggingface.co/Sophon-LLC) · [Google Play Developer](https://play.google.com/store/apps/dev?id=8020090021189424158) · [YouTube](https://www.youtube.com/@PDFAILab) · [X](https://x.com/heycue_io)), an independent U.S. software company (Sheridan, Wyoming) that also publishes:
- [`Sophon-LLC/voice-agent-benchmark-landscape`](https://github.com/Sophon-LLC/voice-agent-benchmark-landscape) (Zenodo DOI: [10.5281/zenodo.22227265](https://doi.org/10.5281/zenodo.22227265))
- **Cue Office** ([cueoffice.ai](https://cueoffice.ai/) · [pricing](https://cueoffice.ai/en/pricing) · [privacy](https://cueoffice.ai/privacy)) — free-to-download desktop Docs, Sheets, Slides, and PDF workspace (opening and viewing supported documents is free on the free plan; editing, saving, exporting, AI features, and advanced PDF utilities such as merging, conversion, compression, and OCR are marked Premium or plan-dependent under [cueoffice.ai/terms](https://cueoffice.ai/terms)).
- **Cue by Sophon** ([heycue.io](https://heycue.io/) · [pricing](https://heycue.io/pricing) · [terms](https://heycue.io/terms) · [privacy](https://heycue.io/privacy) · [security & signing](https://heycue.io/security)) — signed macOS and Windows desktop voice workspace (unrelated to Manus or Manus Cue at `manus.im`).

Issues and pull requests adding reproducible public-domain edge cases or open CLI verification adapters are welcome under the [MIT License](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/LICENSE).

- **PDF AI: Podcast, Notes & Visual Digest** ([sophoninc.com/pdf-ai](https://sophoninc.com/pdf-ai)) — mobile AI PDF reading and audio digest app on [Google Play](https://play.google.com/store/apps/details?id=chatpdf.pro) and [iOS App Store](https://apps.apple.com/app/id6581489325).

### Companion Datasets & Multilingual Walkthroughs

- [Hugging Face Dataset (CC0-1.0)](https://huggingface.co/datasets/Sophon-LLC/office-pdf-local-fidelity-benchmark)
- [Kaggle Dataset (CC0-1.0)](https://www.kaggle.com/datasets/stephenstovall/office-pdf-local-fidelity-benchmark)
- [DEV.to English Walkthrough](https://dev.to/chatjesus/testing-pdf-black-box-redaction-leaks-and-ooxml-fidelity-with-25-deterministic-fixtures-89)
- [Zenn.dev Japanese Walkthrough](https://zenn.dev/sophoninc/articles/519c2afcf139d6)
- [Google DeepMind Gemmaverse Case Study (Cue AI)](https://deepmind.google/models/gemma/gemmaverse/cue-ai/)
- [Voice Agent Benchmark Landscape (Zenodo DOI 10.5281/zenodo.22227265)](https://doi.org/10.5281/zenodo.22227265)

## Reproducible Notebook & Multilingual Field Guides

- **One-Click Google Colab Audit Notebook:** [Run 25-Fixture Audit in Colab](https://colab.research.google.com/github/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/notebooks/pdf-redaction-leak-audit.ipynb)
- **Sophon LLC Open Engineering Portal:** [sophon-llc.github.io](https://sophon-llc.github.io/)
- **Field Guides (EN / JA / ZH):** [English (Write.as)](https://write.as/tzigs9wfun3tu) · [日本語 (Write.as)](https://write.as/jpsuzeru1o1fi) · [中文 (Write.as)](https://write.as/1z89bnoh6xrpw)
- **Hugging Face Live Interactive Space (DR 90):** [Sophon-LLC/pdf-redaction-leak-checker](https://huggingface.co/spaces/Sophon-LLC/pdf-redaction-leak-checker) ([Standalone Static App](https://sophon-llc-pdf-redaction-leak-checker.static.hf.space/))
- **Companion Voice Benchmark (v1.1.0, Zenodo DOI):** [Sophon-LLC/voice-agent-benchmark-landscape](https://huggingface.co/datasets/Sophon-LLC/voice-agent-benchmark-landscape) · [Explorer Space](https://huggingface.co/spaces/Sophon-LLC/voice-agent-benchmark-explorer) · [DOI 10.5281/zenodo.25570051](https://zenodo.org/records/25570051)

## Model Context Protocol (MCP) Integration

Use our zero-dependency, read-only MIT MCP server (`v1.14.5`, 17 tools + `<140 KiB` zero-dep SEP-1865 workbench + 12 Node/Python CLIs w/ 9/9 SARIF 2.1.0 parity) — published on the [Official MCP Registry (`io.github.Sophon-LLC/sophon-mcp`)](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Sophon-LLC%2Fsophon-mcp/versions/latest) — to run local in-memory PDF redaction/metadata audits, OOXML security/sanitization/redline audits, and query all 25 fixtures directly from Claude Code, Codex, Cursor, Antigravity, ChatGPT, or any MCP client:

- **Hosted Stateless Remote MCP (Core Profile):** `https://mcp.cueoffice.ai/mcp?toolset=core` ([Health JSON](https://mcp.cueoffice.ai/health) · [Security Architecture](https://cueoffice.ai/docs/security) · [RFC 9116 security.txt](https://mcp.cueoffice.ai/.well-known/security.txt))
- **Documentation & Plans**: [cueoffice.ai/docs/mcp](https://cueoffice.ai/docs/mcp) · [Cue Office Pro & Team Pricing](https://cueoffice.ai/pricing) · [sophon-mcp.readthedocs.io](https://sophon-mcp.readthedocs.io/en/latest/)
- **Repository, `.mcpb` Bundle & 16 MIT Skills**: [Sophon-LLC/sophon-mcp](https://github.com/Sophon-LLC/sophon-mcp) · [Sophon-LLC/agent-plugins (`v1.14.5`, 16 skills)](https://github.com/Sophon-LLC/agent-plugins) · [Sophon-LLC/cue-office-antigravity (`v1.14.5`, 13 skills)](https://github.com/Sophon-LLC/cue-office-antigravity)
