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

Machine-readable checksums and expected assertions are written to [`data/fixtures.jsonl`](data/fixtures.jsonl), the verified baseline report is written to [`results/BASELINE-REPORT.md`](results/BASELINE-REPORT.md), empirical Ghostscript/`qpdf` remediation tests are recorded in [`results/CLI-REMEDIATION-MATRIX.md`](results/CLI-REMEDIATION-MATRIX.md), the **Phase 1 PDF Redaction Reliability Study** (16 synthetic fixtures including `/ToUnicode` CMap + `/Encoding`, incremental `%%EOF`, dark-banner & true-black benign false-positive stress controls, empty-text `INCONCLUSIVE_NO_TEXT` OCR boundary, and searchability/file-size tradeoffs) is published at [`results/PDF-REDACTION-RELIABILITY-STUDY.md`](results/PDF-REDACTION-RELIABILITY-STUDY.md) via `python3 scripts/run_redaction_reliability_study.py`, and the **Phase 1.1 Post-Study Engineering Verification Addendum** (reproducible before/after comparison of `sophon-pdf-audit` `v1.14.5` vs. `PR #6` plus 6 adversarial PDF-spec regressions) is recorded at [`results/PHASE-1.1-POST-STUDY-VERIFICATION.md`](results/PHASE-1.1-POST-STUDY-VERIFICATION.md), with **22-Fixture Node.js vs. Python Stdlib Cross-Runtime Parity Verification** recorded at [`results/CROSS-RUNTIME-PARITY-REPORT.md`](results/CROSS-RUNTIME-PARITY-REPORT.md), and the **Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study** (24 deterministic DOCX/XLSX/PPTX fixtures across Node.js ESM and Python 3 stdlib covering `xlSheetVeryHidden`, review comments, hidden slides, `<w:vanish/>`, external relationship beacons, and invisible Unicode Tag payloads) published at [`results/OOXML-HIDDEN-DATA-PARITY-REPORT.md`](results/OOXML-HIDDEN-DATA-PARITY-REPORT.md), followed by the **Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study** (before-vs-after leak purge, canary elimination, format-bound OPC/XML integrity, XML-element visible text & formula-dependency checks, and 12/12 bit-exact sanitized ZIP parity across Node.js ESM and Python 3 stdlib) at [`results/OOXML-REMEDIATION-STUDY.md`](results/OOXML-REMEDIATION-STUDY.md), and the **Phase 3 OOXML → PDF Export Hygiene, Hidden-Data Leakage & Formula-Continuity Study** (live headless LibreOffice `soffice --headless --convert-to pdf` + `qpdf` + `pdftotext` empirical measurement across 18 deterministic fixtures covering `<w:del>`, `xl/comments1.xml`, `U+E0000` Unicode Tag smuggling, `/Info`, `/URI`, pre-export sanitized controls, stale Excel `<v>` formula caches under `fullCalcOnLoad="1"`, multilingual CJK/RTL, and 16:9 slide geometry) published at [`results/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md`](results/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md) via `python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py`, and the **Phase 4 PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival Study** (`qpdf` structural rewrite vs. default Ghostscript `pdfwrite` vs. hardened Ghostscript `pdfwrite` vs. `pdfimage24` rasterization across 13 deterministic synthetic PDFs covering incremental `%%EOF`, XMP, `/Info`, `/EmbeddedFiles`, sticky-note annotations, `/AcroForm`, `/CropBox`, black overlays, white-on-white text, `/ActualText` Unicode Tag smuggling, `/OpenAction /JavaScript`, `/URI`, and a clean searchability/size control) published at [`results/PDF-SANITIZATION-PIPELINE-STUDY.md`](results/PDF-SANITIZATION-PIPELINE-STUDY.md) via `python3 scripts/run_pdf_sanitization_pipeline_study.py`, and the **Phase 5 OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study** (native OOXML resave vs. OpenDocument `.odt`/`.ods`/`.odp` round-trip vs. Legacy Binary 97–2003 `.doc`/`.xls`/`.ppt` round-trip across 14 deterministic synthetic DOCX/XLSX/PPTX fixtures = 42 live headless LibreOffice round-trips measuring bare-table `.doc` collapse vs. single-variable trailing-`<w:p>` control, BIFF8 256-column `JA10` `#REF!` truncation, PPT97 16:9 EMU width quantization drift, `xlSheetVeryHidden` silent downgrade to `hidden`, valid ECMA-376 `customXml` persistence on `docx→docx` resave vs. stripping on `.odt`/`.doc`, and `U+E0000` Unicode Tag persistence) published at [`results/OOXML-ROUNDTRIP-FIDELITY-STUDY.md`](results/OOXML-ROUNDTRIP-FIDELITY-STUDY.md) via `python3 scripts/run_ooxml_roundtrip_fidelity_study.py`, and the **Phase 6 PDF Encryption, Owner-Permission Bypass, Cleartext-Metadata Exposure & Decryption Hygiene Study** (12 deterministic synthetic PDF encryption scenarios evaluated live across `qpdf`, Poppler `pdfinfo`/`pdftotext`, and Ghostscript `pdfwrite` proving 4/4 passwordless owner-DRM stripping across `R=2` RC4-40 through `R=6` AES-256, 2/2 `--cleartext-metadata` raw plaintext `<x:xmpmeta>`/canary exposure under AES-128/256 vs. 0-byte exposure under default `EncryptMetadata=true`, user-password stripping of owner restrictions, Ghostscript's silent `rc=0` blank-PDF trap vs. `-dPDFSTOPONERROR`, and why `qpdf --decrypt` preserves `/CropBox`/`/AcroForm`/overlay leaks while `gs pdfwrite` drops `/CropBox`/`/AcroForm` yet still leaks black-box overlays) published at [`results/PDF-ENCRYPTION-HYGIENE-STUDY.md`](results/PDF-ENCRYPTION-HYGIENE-STUDY.md) via `python3 scripts/run_pdf_encryption_hygiene_study.py`, and the **Phase 7 PDF Page-Splitting, Cross-Document Merging & Linearization Hygiene Study** (12 deterministic synthetic scenarios evaluated live across `qpdf`, Poppler `pdfseparate`/`pdfunite`/`pdfdetach`, and Ghostscript `pdfwrite` proving 3/4 Page-1-only split workflows leak catalog-level secrets including extractable `/EmbeddedFiles`, `qpdf` primary-template inheritance copies 5/5 catalog leaks onto a clean PDF even with 0 toxic pages selected, only `qpdf --empty --pages` yields 0 leaks, `pdfunite` carries `/EmbeddedFiles` and Ghostscript carries `/Info` + `/EmbeddedFiles` + `/JavaScript` payload rewritten under non-standard Catalog `/A` symmetrically in both merge orders, and `qpdf --linearize` purges overwritten incremental `%%EOF` shadow history yet preserves 6/6 live toxic leaks) published at [`results/PDF-MERGE-SPLIT-HYGIENE-STUDY.md`](results/PDF-MERGE-SPLIT-HYGIENE-STUDY.md) via `python3 scripts/run_pdf_merge_split_hygiene_study.py`, and the **Phase 8 PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence & Sanitization Survival Study** (12 deterministic synthetic PDF 1.4 scenarios × 4 local CLI sanitization pipelines comparing pixel-exact `pdftoppm -gray -r 72` P5 PGM bitmaps against `pdftotext`, uncompressed `qpdf` raw-byte forensics, and non-XMP stream-identity checks, proving 10/10 stealth vectors render with `0` changed pixels out of `484,704` pixels across all 5 stages while `qpdf` preserves 10/10 raw payloads, `gs -sDEVICE=pdfwrite` culls 4/10 geometric/clipping/`/ToUnicode` vectors yet preserves 6/10, `gs -dNoOutputFonts` drops `pdftotext` extraction to 0/10 yet leaves 1/10 raw indirect `/Properties` `/ActualText` payload plus 3/10 recoverable hidden vector Bézier glyph-outline layers — only 6/10 truly clean — and only `gs -sDEVICE=pdfimage24` achieves 10/10 bit-exact clean raster outputs) published at [`results/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md`](results/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md) via `python3 scripts/run_pdf_text_visual_divergence_study.py`, and the **Phase 9 PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment & Re-Encoding Hygiene Study** (14 deterministic synthetic PDF 1.4 scenarios × 4 local CLI pipelines — `qpdf`, default `gs -sDEVICE=pdfwrite`, hardened `gs -dPassThroughJPEGImages=false`, and `gs -sDEVICE=pdfimage24 -dUseCropBox` — combining a pure-Python stdlib ISO/IEC 10918-1 baseline DCT JPEG encoder with `pdftoppm -cropbox`, `pdfimages` / `pdfimages -all`, `qpdf --stream-data=uncompress` stream forensics, and `pdftotext`, proving default `gs pdfwrite` leaks embedded JPEG `COM` + `APP1 XMP` + `APP1 EXIF` on 2/2 JPEG scenarios while stripping PDF-level Image `/Metadata` XMP, `-dPassThroughJPEGImages=false` scrubs 2/2 JPEG metadata leaks while keeping 14/14 PDFs text-searchable yet still leaks 9/10 hidden-pixel vectors across `W n` clips, `/CropBox` margins, `/SMask` masks, `/ca 0`, white-box covers, off-`/MediaBox` placement, and default-OFF `/OCG` layers, Poppler `pdfimages` misses 2/2 blind spots — `/OCG` `/OFF` images and orphaned `/Resources /XObject` images — and only `gs -sDEVICE=pdfimage24 -dUseCropBox` eliminates 12/12 leaks at the cost of vector searchability) published at [`results/PDF-IMAGE-FORENSICS-STUDY.md`](results/PDF-IMAGE-FORENSICS-STUDY.md) via `python3 scripts/run_pdf_image_forensics_study.py`.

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
