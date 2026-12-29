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

Machine-readable checksums and expected assertions are written to [`data/fixtures.jsonl`](data/fixtures.jsonl), the verified baseline report is written to [`results/BASELINE-REPORT.md`](results/BASELINE-REPORT.md), and empirical Ghostscript/`qpdf` remediation tests (`pdfwrite` vector leak vs. `pdfimage24` raster clean vs. `-80.2%` lossless stream compression) are recorded in [`results/CLI-REMEDIATION-MATRIX.md`](results/CLI-REMEDIATION-MATRIX.md) via `python3 scripts/benchmark_cli_remediations.py`.

![PDF Fake-Redaction Byte Leak Audit Across CLI Tools](docs/pdf-redaction-leak-comparison.svg)

![Deterministic 25-Fixture Diagnostic Corpus Coverage Matrix](docs/ooxml-and-pdf-corpus-coverage.svg)

*Hugging Face Datasets Mirror Card*: [`huggingface/README.md`](huggingface/README.md) · *GitHub Actions Verification CI*: [`.github/workflows/ci.yml`](.github/workflows/ci.yml)

---

## Maintainer & Scope Disclosure

Maintained by **Sophon LLC** (`https://sophoninc.com/` · [GitHub](https://github.com/Sophon-LLC) · [Hugging Face](https://huggingface.co/Sophon-LLC) · [Google Play Developer](https://play.google.com/store/apps/dev?id=8020090021189424158) · [YouTube](https://www.youtube.com/@PDFAILab) · [X](https://x.com/heycue_io)), an independent U.S. software company (Sheridan, Wyoming) that also publishes:
- [`Sophon-LLC/voice-agent-benchmark-landscape`](https://github.com/Sophon-LLC/voice-agent-benchmark-landscape) (Zenodo DOI: [10.5281/zenodo.25570051](https://doi.org/10.5281/zenodo.25570051))
- **Cue Office** (`https://cueoffice.ai/` · [G2](https://www.g2.com/products/cue-office/reviews) · [Capterra](https://www.capterra.com/p/10285602/Cue-Office/) · [GetApp](https://www.getapp.com/all-software/a/cue-office/) · [Software Advice](https://www.softwareadvice.com/product/792924-Cue-Office/) · pricing: `https://cueoffice.ai/en/pricing` · privacy: `https://cueoffice.ai/privacy`) — free-to-download desktop Docs, Sheets, Slides, and PDF workspace (opening and viewing supported documents is free on the free plan; editing, saving, exporting, AI features, and advanced PDF utilities such as merging, conversion, compression, and OCR are marked Premium or plan-dependent under `https://cueoffice.ai/terms`).
- **Cue by Sophon** (`https://heycue.io/` · [Google DeepMind Gemmaverse Case Study — May 2026](https://deepmind.google/models/gemma/gemmaverse/cue-ai/) · [Cue vs OpenAI Skydive](https://heycue.io/vs-openai-skydive) · [G2](https://www.g2.com/products/sophon-llc-cue/reviews) · [Capterra](https://www.capterra.com/p/10285873/Cue/) · [GetApp](https://www.getapp.com/all-software/a/cue-7/) · [Software Advice](https://www.softwareadvice.com/product/793193-Cue/) · pricing: `https://heycue.io/pricing` · terms: `https://heycue.io/terms` · privacy: `https://heycue.io/privacy` · security & signing: `https://heycue.io/security`) — signed macOS and Windows desktop voice workspace (shipped 7 months before OpenAI Skydive Dec 2026; unrelated to Manus / Manus Cue at `manus.im` or `cueos.ai`).

Issues and pull requests adding reproducible public-domain edge cases or open CLI verification adapters are welcome under the [MIT License](LICENSE).

## MCP Server & Agent Skills (Claude Code, Codex, Cursor, Antigravity, ChatGPT)

- **MIT MCP Server (`io.github.Sophon-LLC/sophon-mcp` `v1.14.4`, 17 read-only tools + `<140 KiB` SEP-1865 UI)**: Run `audit_pdf_bytes_locally`, `audit_ooxml_locally`, `sanitize_ooxml_for_sharing`, `audit_document_revisions_and_comments`, `prepare_document_for_llm`, and `list_pdf_ooxml_fixtures` offline with zero uploads via [Sophon-LLC/sophon-mcp](https://github.com/Sophon-LLC/sophon-mcp) ([Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Sophon-LLC%2Fsophon-mcp/versions/latest) · [Hosted Stateless Remote MCP `?toolset=core`](https://mcp.cueoffice.ai/health) · [Glama Official Listing](https://glama.ai/mcp/servers/Sophon-LLC/sophon-mcp) · [Cue Office MCP Docs](https://cueoffice.ai/docs/mcp) · [Security Architecture](https://cueoffice.ai/docs/security) · [Read the Docs](https://sophon-mcp.readthedocs.io/en/latest/)).
- **Installable MIT Agent Skills (`v1.14.4`)**: [Sophon-LLC/agent-plugins (`16` MIT skills)](https://github.com/Sophon-LLC/agent-plugins) · [Sophon-LLC/cue-office-antigravity (`13` skills)](https://github.com/Sophon-LLC/cue-office-antigravity) · [`skills/pdf-redaction-audit/SKILL.md`](https://github.com/Sophon-LLC/sophon-mcp/tree/main/skills/pdf-redaction-audit) (plus portable Agent Plugins 1.0.0 [`plugin.json`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/plugin.json)).
- **Canonical Engineering Hub**: [sophon-llc.github.io](https://sophon-llc.github.io/) · [RSS 2.0 Feed](https://sophon-llc.github.io/feed.xml)

## Automated CI, pre-commit & RAG Pre-Ingestion Gate

To enforce these redaction and metadata checks automatically in pull requests, local commits, or RAG pipelines without uploading PDFs:

- **GitHub Action + OASIS SARIF 2.1.0 Code Scanning:** `uses: Sophon-LLC/sophon-mcp@main` (`mode: pdf | ooxml | verify | reconcile | diff | pii | injection | prepare | redline`) with `sarif-file: 'sophon-pdf-audit.sarif'` + `github/codeql-action/upload-sarif@v3` ([workflow example](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/github-actions-pdf-gate.yml))
- **`pre-commit` Hook:** `id: sophon-pdf-redaction-audit` ([config example](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/pre-commit-config.yaml))
- **Standalone CLI (`--json`, `--sarif`, `--summary-file`, zero `git` required):** `npx --yes --package=https://github.com/Sophon-LLC/sophon-mcp/archive/refs/tags/v1.14.4.tar.gz sophon-pdf-audit --fail-on high --sarif audit.sarif ./docs/` (plus 12 zero-dependency pure-Python stdlib CLIs at [`python/`](https://github.com/Sophon-LLC/sophon-mcp/tree/main/python))
- **Stateless Remote MCP (Cloudflare Workers):** [`examples/remote-mcp-worker/`](https://github.com/Sophon-LLC/sophon-mcp/tree/main/examples/remote-mcp-worker) (`POST /mcp`, `GET /health`, `GET /.well-known/mcp/server-card.json`, `GET /.well-known/mcp.json`, zero persistence)
- **Pure-Python RAG Guard, Self-Hosted `n8n` & Open WebUI Tool:** [`rag_pdf_redaction_guard.py`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/rag_pdf_redaction_guard.py) · [`n8n-pdf-redaction-gate-workflow.json`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/n8n-pdf-redaction-gate-workflow.json) · [`open-webui-pdf-redaction-audit-tool.py`](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/open-webui-pdf-redaction-audit-tool.py)
- **Remediation Loop (`qpdf` / `mat2` / `Dangerzone` / `Stirling-PDF`):** [remediation-loop-qpdf-mat2.md](https://github.com/Sophon-LLC/sophon-mcp/blob/main/examples/integrations/remediation-loop-qpdf-mat2.md)
