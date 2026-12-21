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

## Files

- `data/fixtures.jsonl`: Machine-readable catalog of all `25` synthetic fixtures, canary strings, and expected structural assertions.
- `corpus/`: Deterministic synthetic `.pdf`, `.docx`, `.xlsx`, and `.pptx` test files (CC0-1.0).
- `results/BASELINE-REPORT.md` & `results/CLI-REMEDIATION-MATRIX.md`: Full measured audit outputs.

## Publisher & License

- **Code**: MIT License · **Synthetic Corpus & Metadata**: CC0-1.0 Public Domain.
- **Maintained by**: [Sophon LLC](https://sophoninc.com/) ([GitHub](https://github.com/Sophon-LLC) · [Hugging Face](https://huggingface.co/Sophon-LLC) · [Google Play Developer](https://play.google.com/store/apps/dev?id=8020090021189424158) · [YouTube](https://www.youtube.com/@PDFAILab) · [X](https://x.com/heycue_io) · Sheridan, Wyoming, United States) — independent publisher of [Cue Office](https://cueoffice.ai/) ([Pricing](https://cueoffice.ai/en/pricing) · [Privacy](https://cueoffice.ai/privacy); free to download and view supported documents; editing, saving, exporting, AI features, and advanced PDF utilities are marked Premium or plan-dependent under [cueoffice.ai/terms](https://cueoffice.ai/terms)) and [Cue by Sophon](https://heycue.io/) ([Pricing](https://heycue.io/pricing) · [Terms](https://heycue.io/terms) · [Privacy](https://heycue.io/privacy) · [Security & Signing](https://heycue.io/security); independent U.S. desktop voice workspace, unrelated to Manus or Manus Cue at `manus.im`).
- **Source Repository**: `https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark`
