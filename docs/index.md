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

Machine-readable checksums and expected assertions are written to [`data/fixtures.jsonl`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/data/fixtures.jsonl), the verified baseline report is written to [`results/BASELINE-REPORT.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/BASELINE-REPORT.md), empirical Ghostscript/`qpdf` remediation tests (`pdfwrite` vector leak vs. `pdfimage24` raster clean vs. `-80.2%` lossless stream compression) are recorded in [`results/CLI-REMEDIATION-MATRIX.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/CLI-REMEDIATION-MATRIX.md) via `python3 scripts/benchmark_cli_remediations.py`, the **Phase 1 PDF Redaction Reliability Study** (16 synthetic fixtures + 5 CLI remediation workflows) is published at [`results/PDF-REDACTION-RELIABILITY-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-REDACTION-RELIABILITY-STUDY.md), and the **Phase 1.1 Post-Study Engineering Verification Addendum** is published at [`results/PHASE-1.1-POST-STUDY-VERIFICATION.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PHASE-1.1-POST-STUDY-VERIFICATION.md), with **22-Fixture Node.js vs. Python Stdlib Cross-Runtime Parity Verification** published at [`results/CROSS-RUNTIME-PARITY-REPORT.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/CROSS-RUNTIME-PARITY-REPORT.md), and the **Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study** (24 deterministic DOCX/XLSX/PPTX fixtures across Node.js ESM and Python 3 stdlib) published at [`results/OOXML-HIDDEN-DATA-PARITY-REPORT.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-HIDDEN-DATA-PARITY-REPORT.md), with **Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Verification** published at [`results/OOXML-REMEDIATION-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-REMEDIATION-STUDY.md), and **Phase 3 OOXML → PDF Export Hygiene, Hidden-Data Leakage & Formula-Continuity Study** (18 deterministic synthetic fixtures tested live with headless LibreOffice, `qpdf`, and `pdftotext`) published at [`results/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md), and **Phase 4 PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival Study** (13 deterministic PDFs × 4 real `qpdf`/Ghostscript CLI pipelines measuring threat survival, text searchability, and file-size overhead) published at [`results/PDF-SANITIZATION-PIPELINE-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-SANITIZATION-PIPELINE-STUDY.md), and **Phase 5 OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study** (14 deterministic DOCX/XLSX/PPTX fixtures × 3 real headless LibreOffice round-trip pipelines — direct OOXML resave, OpenDocument `.odt`/`.ods`/`.odp`, and Legacy Binary 97–2003 `.doc`/`.xls`/`.ppt` — isolating bare-table `.doc` collapse vs. trailing-`<w:p>` control, BIFF8 column-261 `#REF!` truncation, PPT97 width quantization drift, `xlSheetVeryHidden` downgrade, ECMA-376 `customXml` resave persistence vs. cross-format stripping, and hidden-data persistence) published at [`results/OOXML-ROUNDTRIP-FIDELITY-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-ROUNDTRIP-FIDELITY-STUDY.md), and **Phase 6 PDF Encryption, Owner-Permission Bypass, Cleartext-Metadata Exposure & Decryption Hygiene Study** (12 deterministic synthetic PDF encryption scenarios evaluated live across `qpdf`, Poppler `pdfinfo`/`pdftotext`, and Ghostscript `pdfwrite` measuring passwordless owner-DRM stripping across `R=2..6`, `--cleartext-metadata` raw plaintext XMP exposure under AES-128/256, user-password owner-DRM stripping, Ghostscript's silent `rc=0` blank-PDF trap vs. `-dPDFSTOPONERROR`, and decryption redaction hygiene) published at [`results/PDF-ENCRYPTION-HYGIENE-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-ENCRYPTION-HYGIENE-STUDY.md), and **Phase 7 PDF Page-Splitting, Cross-Document Merging & Linearization Hygiene Study** (12 deterministic synthetic scenarios evaluated live across `qpdf`, Poppler `pdfseparate`/`pdfunite`/`pdfdetach`, and Ghostscript `pdfwrite` measuring Page-1-only catalog-leak inheritance, `qpdf` primary-template contamination vs. `--empty --pages`, order-independent `/EmbeddedFiles` & `/JavaScript` action payload merge carry-over, and Fast Web View linearization vs. incremental `%%EOF` shadow history) published at [`results/PDF-MERGE-SPLIT-HYGIENE-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-MERGE-SPLIT-HYGIENE-STUDY.md), and **Phase 8 PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence & Sanitization Survival Study** (12 deterministic synthetic scenarios × 4 local CLI pipelines combining pixel-exact `pdftoppm -gray -r 72` P5 PGM comparison with `pdftotext`, uncompressed `qpdf` raw-byte forensics, and non-XMP stream-identity checks, proving 10/10 stealth vectors render with `0` changed pixels out of `484,704` pixels across all 5 stages while `qpdf` preserves 10/10 raw payloads, `gs pdfwrite` purges 4/10 geometric/`/ToUnicode` vectors yet retains 6/10, `gs -dNoOutputFonts` drops `pdftotext` to 0/10 yet leaves 1/10 indirect `/Properties` `/ActualText` payload plus 3/10 recoverable hidden vector Bézier glyph-outline layers — only 6/10 truly clean — and only `gs pdfimage24` achieves 10/10 bit-exact clean raster outputs) published at [`results/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md), and **Phase 9 PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment & Re-Encoding Hygiene Study** (14 deterministic synthetic scenarios × 4 local CLI pipelines — `qpdf`, default `gs pdfwrite`, hardened `gs -dPassThroughJPEGImages=false`, and `gs -sDEVICE=pdfimage24 -dUseCropBox` — combining a pure-Python stdlib baseline DCT JPEG encoder with `pdftoppm -cropbox`, `pdfimages` / `pdfimages -all`, uncompressed `qpdf` stream forensics, and `pdftotext`, proving default `gs pdfwrite` leaks 2/2 embedded JPEG `COM`/`APP1 XMP`/`APP1 EXIF` payloads while stripping PDF-level Image `/Metadata` XMP, `-dPassThroughJPEGImages=false` scrubs 2/2 JPEG metadata leaks while keeping 14/14 PDFs searchable yet still leaks 9/10 hidden-pixel vectors, `pdfimages` misses 2/2 blind spots — default-OFF `/OCG` images and unreferenced `/Resources /XObject` images — and only `gs -sDEVICE=pdfimage24 -dUseCropBox` purges 12/12 leaks) published at [`results/PDF-IMAGE-FORENSICS-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-IMAGE-FORENSICS-STUDY.md), and **Phase 10 PDF Annotation, AcroForm `/V` vs. `/AP` Spoofing, Unapplied `/Redact`, Visibility-Flag (`/F`) Divergence & Flattening Hygiene Study** (12 deterministic synthetic scenarios × 4 local CLI pipelines — `qpdf`, default `gs pdfwrite`, `gs -dShowAnnots=false`, and `gs -sDEVICE=pdfimage24` — proving asymmetric Ghostscript flattening where `/Widget`s are flattened while 7/10 non-Widget `/Annots` and 8/10 hidden leaks survive, `gs pdfimage24` burns invisible `/F 36` `NoView+Print` annotations onto the page while silently dropping `/F 0` screen-only annotations, and `-dShowAnnots=false` drops 4 visible overlays and uncovers unapplied `/Redact` underlying text) published at [`results/PDF-ANNOT-FORM-HYGIENE-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-ANNOT-FORM-HYGIENE-STUDY.md), and **Phase 11 PDF Optional Content Groups (OCG / Layers), Usage-Intent (`View` vs. `Print`) Divergence & Flattening Hygiene Study** (12 deterministic synthetic PDF 1.6 scenarios × 4 local CLI pipelines — `qpdf`, default `gs pdfwrite`, `gs -sDEVICE=pdfimage24 -dPrinted=false`, and default `gs -sDEVICE=pdfimage24` — proving `gs pdfwrite` materializes hidden `/Form` XObject `/OC` layers into visible pixels + `pdftotext`, `gs pdfimage24 -dPrinted=false` still materializes hidden `/Annot /OC` and `/OCMD /VE [/Not ...]` layers, and default `gs pdfimage24` print intent additionally materializes `ViewState /OFF + PrintState /ON` layers while dropping `PrintState /OFF` black redaction covers to expose underlying confidential text) published at [`results/PDF-OCG-LAYER-HYGIENE-STUDY.md`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-OCG-LAYER-HYGIENE-STUDY.md).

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
