# Master Forensic Matrix — Empirical PDF & OOXML Hygiene Suite

> **Auto-Generated & Deterministically Verified**: Built dynamically from every JSON study in `results/*.json` by `scripts/build_master_matrix.py` (`schema_version=1.0.0`). Zero hardcoded counts or manual edits — adding a new study JSON automatically updates this matrix.

## Aggregate Coverage Summary

| Metric | Measured Value |
| --- | ---: |
| Empirical Study Reports Aggregated | **24** (`21` phased studies + `3` baseline/parity reports) |
| Total Deterministic Scenarios / Fixtures | **353** |
| Total Hidden-Leak / Threat Scenarios | **185** |
| Studies with Multi-Pipeline Survival Rates | **14** |
| Studies Documenting Poppler / Extractor Blind Spots | **9** |
| Domain Split (`pdf` / `ooxml` / `cross-runtime` / `corpus-baseline`) | `17` / `5` / `1` / `1` |
| Committed Gate Status | **23/23 GATED PASS** (`1` ungated baseline) |

---

## Master Empirical Study Matrix

| Phase | Domain | Study Report | Scenarios | Pipeline Leak Survival | Poppler / Tool Blind Spots | JSON SHA-256 |
| :---: | :---: | --- | ---: | --- | --- | :---: |
| `Base` | `corpus-baseline` | [Baseline Verification Report — Office & PDF Local Fidelity Benchmark (`v1.0.0`)](studies/BASELINE-REPORT.md) | `25` | — | — | [`c3bd2957d22c`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/baseline-verification.json) |
| `Base` | `pdf` | [Empirical CLI Remediation Matrix (`Ghostscript` & `qpdf`)](studies/CLI-REMEDIATION-MATRIX.md) | `5` | — | — | [`07467d8a8dbb`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/cli-remediation-experiments.json) |
| `Base` | `cross-runtime` | [Cross-Runtime Parity Verification (Node.js ESM vs. Python 3 Stdlib)](studies/CROSS-RUNTIME-PARITY-REPORT.md) | `22` | — | — | [`bdbf59e77745`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/cross-runtime-parity-report.json) |
| `P1` | `pdf` | [PDF Redaction Reliability: A Reproducible Study of Document Sharing Workflows…](studies/PDF-REDACTION-RELIABILITY-STUDY.md) | `16` (7 leak) | — | — | [`8a5889ade262`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-redaction-reliability-study.json) |
| `P1.1` | `pdf` | [Post-Study Engineering Verification Addendum](studies/PHASE-1.1-POST-STUDY-VERIFICATION.md) | `22` | — | — | [`34e140f9009a`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/phase-1.1-post-study-verification.json) |
| `P2` | `ooxml` | [OOXML Hidden-Data & Cross-Runtime Parity Study (Node.js ESM vs. Python 3 Stdlib)](studies/OOXML-HIDDEN-DATA-PARITY-REPORT.md) | `24` | — | — | [`7dfcde8f36ad`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-hidden-data-parity-report.json) |
| `P2.1` | `ooxml` | [OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study](studies/OOXML-REMEDIATION-STUDY.md) | `12` (10 leak) | — | — | [`10d715005897`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-remediation-study.json) |
| `P3` | `ooxml` | [OOXML → PDF Export Hygiene, Hidden-Data Leakage & Formula-Continuity Study](studies/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md) | `18` (11 leak) | — | — | [`b9952b329505`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-to-pdf-export-hygiene-study.json) |
| `P4` | `pdf` | [PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival Study](studies/PDF-SANITIZATION-PIPELINE-STUDY.md) | `13` (12 leak) | qpdf:11/12 · gs-def:8/12 · gs-hard:5/12 · img24:0/12 | — | [`71f7fd79e3ef`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-sanitization-pipeline-study.json) |
| `P5` | `ooxml` | [OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study](studies/OOXML-ROUNDTRIP-FIDELITY-STUDY.md) | `14` (10 leak) | ooxml:9/10 · odf:8/10 · bin97:8/10 | — | [`5b17109d4bf7`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-roundtrip-fidelity-study.json) |
| `P6` | `pdf` | [PDF Encryption, Owner-Permission Bypass, Cleartext-Metadata Exposure & Decryption…](studies/PDF-ENCRYPTION-HYGIENE-STUDY.md) | `12` | — | — | [`8e73701065c4`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-encryption-hygiene-study.json) |
| `P7` | `pdf` | [PDF Page-Splitting, Cross-Document Merging & Linearization Hygiene Study](studies/PDF-MERGE-SPLIT-HYGIENE-STUDY.md) | `12` | — | — | [`cb5e585e2c46`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-merge-split-hygiene-study.json) |
| `P8` | `pdf` | [PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence &…](studies/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md) | `12` (10 leak) | qpdf:10/10 · gs-def:6/10 · gs-nofont:4/10 · img24:0/10 | pdftotext: 1/10 | [`ac0f09a94d87`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-text-visual-divergence-study.json) |
| `P9` | `pdf` | [PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment & Re-Encoding…](studies/PDF-IMAGE-FORENSICS-STUDY.md) | `14` (12 leak) | qpdf:12/12 · gs-def:10/12 · gs-reenc:9/12 · img24:0/12 | pdfimages (source): 2/12; pdfimages (gs-def): 1/10 | [`7ed9e9f287b4`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-image-forensics-study.json) |
| `P10` | `pdf` | [PDF Annotation, AcroForm `/V` vs. `/AP` Spoofing, Unapplied `/Redact`…](studies/PDF-ANNOT-FORM-HYGIENE-STUDY.md) | `12` (10 leak) | qpdf:10/10 · gs-def:8/10 · gs-noann:1/10 · img24:0/10 | — | [`24866cdf77ce`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-annot-form-hygiene-study.json) |
| `P11` | `pdf` | [PDF Optional Content Groups (OCG / Layers), Usage-Intent (`View` vs. `Print`)…](studies/PDF-OCG-LAYER-HYGIENE-STUDY.md) | `12` (10 leak) | qpdf:10/10 · gs-def:10/10 · img24-v:0/10 · img24-p:0/10 | — | [`a5842ccd0164`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-ocg-layer-hygiene-study.json) |
| `P12` | `pdf` | [PDF Structure Tree (`/StructTreeRoot`), Accessibility Overrides…](studies/PDF-STRUCT-NAV-METADATA-HYGIENE-STUDY.md) | `12` (10 leak) | qpdf:10/10 · gs-def:5/10 · gs-nomc:2/10 · img24:0/10 | — | [`0a3c1ee9ed13`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-struct-nav-metadata-hygiene-study.json) |
| `P13` | `pdf` | [PDF Active Actions (`/OpenAction`/`/AA`/`/Names /JavaScript`), External-Action…](studies/PDF-ACTIVE-ACTIONS-ATTACHMENTS-HYGIENE-STUDY.md) | `13` (11 leak) | qpdf:11/11 · gs-def:7/11 · gs-noann:2/11 · img24:0/11 | pdfdetach: 1/11 | [`7c17df503275`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-active-actions-attachments-hygiene-study.json) |
| `P14` | `pdf` | [PDF Graphics-State Concealment](studies/PDF-GRAPHICS-TRANSPARENCY-HYGIENE-STUDY.md) | `14` (12 leak) | qpdf:12/12 · gs-def:8/12 · gs-pdf13:4/12 · img24:0/12 | pdftotext: 5/12 | [`5940a3906f4e`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-graphics-transparency-hygiene-study.json) |
| `P15` | `pdf` | [PDF Incremental Revision History (`%%EOF`), Shadow/Freed Objects, Orphan XRef…](studies/PDF-INCREMENTAL-SHADOW-OBJECT-HYGIENE-STUDY.md) | `14` (12 leak) | qpdf:6/12 · qpdf-lin:6/12 · gs-def:1/12 · img24:0/12 | pdfinfo: 11/12 | [`7ee6cda843c9`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-incremental-shadow-object-hygiene-study.json) |
| `P16` | `pdf` | [PDF Embedded Font Forensics](studies/PDF-FONT-FORENSICS-HYGIENE-STUDY.md) | `14` (12 leak) | qpdf:12/12 · gs-def:6/12 · gs-nofont:0/12 · img24:0/12 | poppler: 9/12 | [`7ddbd21ddd7f`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-font-forensics-hygiene-study.json) |
| `P17` | `pdf` | [PDF Color-Space & ICC Profile Forensics](studies/PDF-COLORSPACE-ICC-HYGIENE-STUDY.md) | `15` (13 leak) | qpdf:13/13 · gs-def:8/13 · gs-srgb:4/13 · img24:0/13 | poppler: 11/13 | [`28a0faae4f3e`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-colorspace-icc-hygiene-study.json) |
| `P18` | `pdf` | [PDF Digital Signature Forensics](studies/PDF-SIGNATURE-FORENSICS-HYGIENE-STUDY.md) | `15` (13 leak) | qpdf:12/13 · gs-def:3/13 · gs-noann:1/13 · img24:0/13 | pdfsig: 12/13; poppler all: 9/13 | [`8ee1120a052a`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-signature-forensics-hygiene-study.json) |
| `P19` | `ooxml` | [OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Original-Pixel Leaks…](studies/OOXML-REDLINE-MEDIA-FORENSICS-STUDY.md) | `11` (10 leak) | naive-xml:10/10 · soffice-pdf:5/10 · strict-opc:0/10 | poppler (soffice-pdf): 2/5 | [`cc9bc8a8e36c`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-redline-media-forensics-study.json) |

---

## Pillar Synthesis

### PDF Redaction & Visual Deception (9 reports · 119 scenarios)

| Phase | Study | Scenarios | Status | Pipeline Survival Summary |
| :---: | --- | ---: | :---: | --- |
| `Base` | [Empirical CLI Remediation Matrix (`Ghostscript` & `qpdf`)](studies/CLI-REMEDIATION-MATRIX.md) | `5` | `PASS` | — |
| `P1` | [PDF Redaction Reliability: A Reproducible Study of Document Sharing Workflows…](studies/PDF-REDACTION-RELIABILITY-STUDY.md) | `16` | `BASELINE` | — |
| `P1.1` | [Post-Study Engineering Verification Addendum](studies/PHASE-1.1-POST-STUDY-VERIFICATION.md) | `22` | `PASS` | — |
| `P8` | [PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence &…](studies/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md) | `12` | `PASS` | qpdf:10/10 · gs-def:6/10 · gs-nofont:4/10 · img24:0/10 |
| `P9` | [PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment & Re-Encoding…](studies/PDF-IMAGE-FORENSICS-STUDY.md) | `14` | `PASS` | qpdf:12/12 · gs-def:10/12 · gs-reenc:9/12 · img24:0/12 |
| `P10` | [PDF Annotation, AcroForm `/V` vs. `/AP` Spoofing, Unapplied `/Redact`…](studies/PDF-ANNOT-FORM-HYGIENE-STUDY.md) | `12` | `PASS` | qpdf:10/10 · gs-def:8/10 · gs-noann:1/10 · img24:0/10 |
| `P11` | [PDF Optional Content Groups (OCG / Layers), Usage-Intent (`View` vs. `Print`)…](studies/PDF-OCG-LAYER-HYGIENE-STUDY.md) | `12` | `PASS` | qpdf:10/10 · gs-def:10/10 · img24-v:0/10 · img24-p:0/10 |
| `P12` | [PDF Structure Tree (`/StructTreeRoot`), Accessibility Overrides…](studies/PDF-STRUCT-NAV-METADATA-HYGIENE-STUDY.md) | `12` | `PASS` | qpdf:10/10 · gs-def:5/10 · gs-nomc:2/10 · img24:0/10 |
| `P14` | [PDF Graphics-State Concealment](studies/PDF-GRAPHICS-TRANSPARENCY-HYGIENE-STUDY.md) | `14` | `PASS` | qpdf:12/12 · gs-def:8/12 · gs-pdf13:4/12 · img24:0/12 |

### PDF Crypto, Structure & Forensic Hygiene (8 reports · 108 scenarios)

| Phase | Study | Scenarios | Status | Pipeline Survival Summary |
| :---: | --- | ---: | :---: | --- |
| `P4` | [PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival Study](studies/PDF-SANITIZATION-PIPELINE-STUDY.md) | `13` | `PASS` | qpdf:11/12 · gs-def:8/12 · gs-hard:5/12 · img24:0/12 |
| `P6` | [PDF Encryption, Owner-Permission Bypass, Cleartext-Metadata Exposure & Decryption…](studies/PDF-ENCRYPTION-HYGIENE-STUDY.md) | `12` | `PASS` | — |
| `P7` | [PDF Page-Splitting, Cross-Document Merging & Linearization Hygiene Study](studies/PDF-MERGE-SPLIT-HYGIENE-STUDY.md) | `12` | `PASS` | — |
| `P13` | [PDF Active Actions (`/OpenAction`/`/AA`/`/Names /JavaScript`), External-Action…](studies/PDF-ACTIVE-ACTIONS-ATTACHMENTS-HYGIENE-STUDY.md) | `13` | `PASS` | qpdf:11/11 · gs-def:7/11 · gs-noann:2/11 · img24:0/11 |
| `P15` | [PDF Incremental Revision History (`%%EOF`), Shadow/Freed Objects, Orphan XRef…](studies/PDF-INCREMENTAL-SHADOW-OBJECT-HYGIENE-STUDY.md) | `14` | `PASS` | qpdf:6/12 · qpdf-lin:6/12 · gs-def:1/12 · img24:0/12 |
| `P16` | [PDF Embedded Font Forensics](studies/PDF-FONT-FORENSICS-HYGIENE-STUDY.md) | `14` | `PASS` | qpdf:12/12 · gs-def:6/12 · gs-nofont:0/12 · img24:0/12 |
| `P17` | [PDF Color-Space & ICC Profile Forensics](studies/PDF-COLORSPACE-ICC-HYGIENE-STUDY.md) | `15` | `PASS` | qpdf:13/13 · gs-def:8/13 · gs-srgb:4/13 · img24:0/13 |
| `P18` | [PDF Digital Signature Forensics](studies/PDF-SIGNATURE-FORENSICS-HYGIENE-STUDY.md) | `15` | `PASS` | qpdf:12/13 · gs-def:3/13 · gs-noann:1/13 · img24:0/13 |

### OOXML Fidelity & Export Hygiene (5 reports · 79 scenarios)

| Phase | Study | Scenarios | Status | Pipeline Survival Summary |
| :---: | --- | ---: | :---: | --- |
| `P2` | [OOXML Hidden-Data & Cross-Runtime Parity Study (Node.js ESM vs. Python 3 Stdlib)](studies/OOXML-HIDDEN-DATA-PARITY-REPORT.md) | `24` | `PASS` | — |
| `P2.1` | [OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study](studies/OOXML-REMEDIATION-STUDY.md) | `12` | `PASS` | — |
| `P3` | [OOXML → PDF Export Hygiene, Hidden-Data Leakage & Formula-Continuity Study](studies/OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md) | `18` | `PASS` | — |
| `P5` | [OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study](studies/OOXML-ROUNDTRIP-FIDELITY-STUDY.md) | `14` | `PASS` | ooxml:9/10 · odf:8/10 · bin97:8/10 |
| `P19` | [OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Original-Pixel Leaks…](studies/OOXML-REDLINE-MEDIA-FORENSICS-STUDY.md) | `11` | `PASS` | naive-xml:10/10 · soffice-pdf:5/10 · strict-opc:0/10 |

### Baseline & Cross-Runtime Parity (2 reports · 47 scenarios)

| Phase | Study | Scenarios | Status | Pipeline Survival Summary |
| :---: | --- | ---: | :---: | --- |
| `Base` | [Baseline Verification Report — Office & PDF Local Fidelity Benchmark (`v1.0.0`)](studies/BASELINE-REPORT.md) | `25` | `PASS` | — |
| `Base` | [Cross-Runtime Parity Verification (Node.js ESM vs. Python 3 Stdlib)](studies/CROSS-RUNTIME-PARITY-REPORT.md) | `22` | `PASS` | — |

---

## Poppler & Standard-Extractor Blind-Spot Rollup

Empirical proof that relying on standard CLI text/metadata extractors (`pdftotext`, `pdfimages`, `pdfdetach`, `pdfinfo`, `pdffonts`, `pdfsig`) leaves hidden payloads undetected even when raw PDF streams carry extractable secrets:

| Phase | Study | Measured Blind Spots |
| :---: | --- | --- |
| `P8` | [PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence &…](studies/PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md) | pdftotext: 1/10 |
| `P9` | [PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment & Re-Encoding…](studies/PDF-IMAGE-FORENSICS-STUDY.md) | pdfimages (source): 2/12; pdfimages (gs-def): 1/10 |
| `P13` | [PDF Active Actions (`/OpenAction`/`/AA`/`/Names /JavaScript`), External-Action…](studies/PDF-ACTIVE-ACTIONS-ATTACHMENTS-HYGIENE-STUDY.md) | pdfdetach: 1/11 |
| `P14` | [PDF Graphics-State Concealment](studies/PDF-GRAPHICS-TRANSPARENCY-HYGIENE-STUDY.md) | pdftotext: 5/12 |
| `P15` | [PDF Incremental Revision History (`%%EOF`), Shadow/Freed Objects, Orphan XRef…](studies/PDF-INCREMENTAL-SHADOW-OBJECT-HYGIENE-STUDY.md) | pdfinfo: 11/12 |
| `P16` | [PDF Embedded Font Forensics](studies/PDF-FONT-FORENSICS-HYGIENE-STUDY.md) | poppler: 9/12 |
| `P17` | [PDF Color-Space & ICC Profile Forensics](studies/PDF-COLORSPACE-ICC-HYGIENE-STUDY.md) | poppler: 11/13 |
| `P18` | [PDF Digital Signature Forensics](studies/PDF-SIGNATURE-FORENSICS-HYGIENE-STUDY.md) | pdfsig: 12/13; poppler all: 9/13 |
| `P19` | [OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Original-Pixel Leaks…](studies/OOXML-REDLINE-MEDIA-FORENSICS-STUDY.md) | poppler (soffice-pdf): 2/5 |

---

## Reproducible Regeneration & Strict Verification

```bash
# Regenerate master matrix JSON, Markdown, and ReadTheDocs study mirrors
python3 scripts/build_master_matrix.py --write

# Strictly verify byte-for-byte determinism across all generated artifacts
python3 scripts/build_master_matrix.py --check
```
