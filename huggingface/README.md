---
license: cc0-1.0
language:
  - en
  - zh
  - ja
  - ko
pretty_name: Office & PDF Local Fidelity and Redaction Hygiene Benchmark
size_categories:
  - n<1K
task_categories:
  - other
tags:
  - pdf
  - redaction
  - security
  - ooxml
  - docx
  - xlsx
  - pptx
  - benchmark
  - document-hygiene
  - cli
configs:
  - config_name: default
    data_files:
      - split: train
        path: data/fixtures.jsonl
---

# Office & PDF Local Fidelity and Redaction Hygiene Benchmark

A deterministic, synthetic **25-fixture diagnostic corpus** (`8` PDF + `6` `.docx` + `6` `.xlsx` + `5` `.pptx`) and vendor-neutral CLI auditing harness (`qpdf`, `pdftotext`, `Ghostscript`, and headless `LibreOffice`) for testing:

1. **PDF Fake-Redaction & Hidden-Text Byte Leaks**: Black rectangle overlays, `CropBox` fake cropping, unflattened AcroForm fields, hidden annotations, incremental revisions, and XMP metadata leaks.
2. **OOXML Structural Fidelity**: Tracked changes, nested tables, UTF-8 CJK/RTL scripts, cross-sheet spreadsheet formulas, `1,000`-row tables, slide masters, speaker notes, and embedded assets.

## Key Empirical Finding (Reproducible via `scripts/benchmark_cli_remediations.py`)

Testing common CLI commands against fixture `PDF-02` (canary `SYNTH-CANARY-OVERLAY-9942` hidden beneath a black filled rectangle):

| CLI Method | Command / Device | Canary String Extracted by `pdftotext`? | Verdict |
| --- | --- | :---: | --- |
| Original fake-redacted PDF | Raw overlay rectangle | **YES (`100%` leaked)** | Unsafe |
| `qpdf` rewrite | `qpdf --linearize` | **YES (`100%` leaked)** | Unsafe |
| Ghostscript PDF rewrite | `gs -sDEVICE=pdfwrite` | **YES (`100%` leaked)** | Unsafe |
| Ghostscript rasterization | `gs -sDEVICE=pdfimage24 -r150` | **NO (`0` bytes)** | Flattened / Safe |
| True byte-stream removal | Strip text operator from PDF stream | **NO (`0` bytes)** | True Redaction / Safe |

## Load via Hugging Face `datasets`

```python
from datasets import load_dataset

ds = load_dataset("Sophon-LLC/office-pdf-local-fidelity-benchmark", split="train")
pdf_traps = ds.filter(lambda r: r["format"] == "pdf" and r["expected"]["expect_leak"])
print(pdf_traps.select_columns(["id", "filename", "category", "sha256"]))
```

## Empirical Forensic Suite (Phases 1–19) & Master Matrix

Beyond the 25-fixture baseline corpus, the repository includes **24 reproducible empirical study reports (`353` deterministic scenarios)** aggregated into the auto-generated **[Master Forensic Matrix](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/MASTER-FORENSIC-MATRIX.md)** ([JSON](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/master-forensic-matrix.json) · [Read the Docs](https://office-pdf-local-fidelity-benchmark.readthedocs.io/en/latest/MASTER_FORENSIC_MATRIX/)):

| Pillar | Covered Phases & Reports | Highlights |
| --- | --- | --- |
| **PDF Redaction & Visual Deception** | Phases `1`, `1.1`, `8`, `9`, `10`, `11`, `12`, `14`, `CLI Matrix` | Pixel-exact `pdftoppm` verification of invisible text, JPEG EXIF/XMP & hidden pixels, `/AcroForm` `/V` vs. `/AP` spoofing, `/F 36` `NoView+Print` materialization, OCG View vs. Print divergence, `/StructTreeRoot`/inline `/Span` overrides, and transparency/tiling-pattern concealment. |
| **PDF Crypto, Structure & Forensic Hygiene** | Phases `4`, `6`, `7`, `13`, `15`, `16`, `17`, `18` | Passwordless owner-DRM stripping (`R=2..6`), `--cleartext-metadata` XMP exposure, merge/split catalog inheritance, `/JavaScript` + `/AF` attachments, incremental `%%EOF` & shadow objects, TrueType SFNT `name`/`XPRV` font forensics (`-dNoOutputFonts`), ICC v2.1.0 & spot-colorant forensics, and RSA-2048 digital signature + post-signature incremental update forensics. |
| **OOXML Fidelity & Export Hygiene** | Phases `2`, `2.1`, `3`, `5`, `19` | `24/24` Node.js vs. Python parity on hidden OOXML data, `12/12` bit-exact sanitized ZIP parity, live LibreOffice OOXML → PDF export leak/formula-cache analysis, 42-run cross-format round-trip fidelity (`.docx`/`.xlsx`/`.pptx` vs. ODF vs. Legacy Binary 97–2003), and Phase 19 redline spoofing, `<a:srcRect>` cropped-media pixel leaks, `rsid` fingerprinting & orphan OPC forensics. |
| **Baseline & Cross-Runtime Parity** | `Baseline Report`, `Cross-Runtime Parity` | `25/25` baseline corpus verification + `22/22` structured parity between Node.js ESM and Python 3 stdlib. |

## Files

- `data/fixtures.jsonl`: Machine-readable catalog of all `25` synthetic fixtures, canary strings, and expected structural assertions.
- `corpus/`: Deterministic synthetic `.pdf`, `.docx`, `.xlsx`, and `.pptx` test files (CC0-1.0).
- `results/MASTER-FORENSIC-MATRIX.md` & `results/master-forensic-matrix.json`: Auto-generated master index across all `24` empirical reports (`353` scenarios).
- `results/BASELINE-REPORT.md` & `results/CLI-REMEDIATION-MATRIX.md`: Baseline corpus and CLI remediation audit outputs.

## Publisher & License

- **Code**: MIT License · **Synthetic Corpus & Metadata**: CC0-1.0 Public Domain.
- **Maintained by**: [Sophon LLC](https://sophoninc.com/) ([GitHub](https://github.com/Sophon-LLC) · [Hugging Face](https://huggingface.co/Sophon-LLC) · [Google Play Developer](https://play.google.com/store/apps/dev?id=8020090021189424158) · [YouTube](https://www.youtube.com/@PDFAILab) · [X](https://x.com/heycue_io) · Sheridan, Wyoming, United States) — independent publisher of [Cue Office](https://cueoffice.ai/) ([Pricing](https://cueoffice.ai/en/pricing) · [Privacy](https://cueoffice.ai/privacy); free to download and view supported documents; editing, saving, exporting, AI features, and advanced PDF utilities are marked Premium or plan-dependent under [cueoffice.ai/terms](https://cueoffice.ai/terms)) and [Cue by Sophon](https://heycue.io/) ([Pricing](https://heycue.io/pricing) · [Terms](https://heycue.io/terms) · [Privacy](https://heycue.io/privacy) · [Security & Signing](https://heycue.io/security); independent U.S. desktop voice workspace, unrelated to Manus or Manus Cue at `manus.im`).
- **Source Repository**: `https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark`
