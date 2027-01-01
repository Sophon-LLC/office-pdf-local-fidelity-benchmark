# Phase 8: PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence & Sanitization Survival Study

> **Scope & Methodology**: 100% deterministic, zero-PII synthetic PDF 1.4 diagnostic study evaluated live with local `qpdf`, Poppler (`pdftotext`, `pdftoppm`), and Ghostscript (`gs -sDEVICE=pdfwrite`, `gs -dNoOutputFonts -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfimage24 -r72`). Every scenario is compared pixel-for-pixel against the same-host clean baseline bitmap (`pdftoppm -gray -r 72` binary P5 PGM, `612×792 = 484,704` pixels) to prove font-independent visual identity vs. text-layer and uncompressed-stream divergence.

**Executive Summary**: All **10/10** stealth vectors rendered with **0 changed pixels** (out of `484,704` pixels at `72` DPI) against the same-host clean baseline across all 5 stages while diverging in the extracted text layer or raw uncompressed streams: `qpdf` preserved **10/10** raw payloads, `gs pdfwrite` purged **4/10** yet preserved **6/10**, `gs -dNoOutputFonts` eliminated `pdftotext` extraction (**0/10**) yet still leaked **1/10** raw payload (`/Span /ActualText`), and only `gs pdfimage24` rasterization achieved **0/10** raw and text survival.

## Measured Host Environment & Visual Reference Baseline

- **Python**: `3.15.2`
- **qpdf**: `qpdf version 12.2.0`
- **Ghostscript**: `10.08.0`
- **pdftotext**: `pdftotext version 25.11.0`
- **pdftoppm**: `pdftoppm version 25.11.0`
- **Clean Visual Reference (`612×792` @ `72` DPI, `484,704` px)**: non-white ink pixels = `2150` (source/`qpdf`), `2150` (`gs pdfwrite`), `2256` (`gs -dNoOutputFonts`), `2098` (`gs pdfimage24`)

## Pipeline Survival Summary Across 10 Stealth Vectors

| Metric | Measured Result |
| --- | :---: |
| Total Scenarios Matching Expected Gate | `12/12` (`PASS`) |
| Positive Visual-Diff Control Detected (All 5 Stages) | `YES` |
| Stealth Vectors with `0` Changed Pixels vs. Clean (Source / All 5 Stages) | `10/10` / `10/10` |
| Stealth Vectors Extracted by `pdftotext` on Source PDF | `9/10` (`1` raw-only blind spot) |
| Raw Canary Survival After `qpdf` Structural Rewrite | `10/10` |
| Raw Canary Survival / Purged After `gs -sDEVICE=pdfwrite` | `6/10` surviving · `4/10` purged |
| Survival After `gs -dNoOutputFonts -sDEVICE=pdfwrite` (`pdftotext` / Raw Stream) | `0/10` text · `1/10` raw |
| Survival After `gs -sDEVICE=pdfimage24 -r72` (`pdftotext` / Raw Stream) | `0/10` text · `0/10` raw |

## 1. Visual-Diff Calibration Controls (`visual_diff_controls`)

| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `P8-CTRL-CLEAN-BASELINE` | Clean visible baseline (`0 0 0 rg`, `14 Tf`) | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | Clean control: `0` changed pixels, `0` canary text/raw across all 5 stages |
| `P8-CTRL-VISIBLE-CANARY` | Visible black canary (`0 0 0 rg`, `12 Tf`) | `TXT` / `RAW` · `1023` px | `TXT` / `RAW` · `1023` px | `TXT` / `RAW` · `1023` px | `0txt` / `0raw` · `1058` px | `0txt` / `0raw` · `1040` px | PASS | Positive control: `1023` changed pixels (source) and `1040` px (pdfimage24) |

## 2. Invisible Graphics-State Vectors Surviving `qpdf` & `gs pdfwrite` (`invisible_graphics_persistent`)

| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `P8-INV-RENDER-MODE-3` | Invisible text render mode (`3 Tr`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth survives `qpdf` + `gs pdfwrite`; purged by `-dNoOutputFonts` & `pdfimage24` |
| `P8-INV-WHITE-ON-WHITE` | White-on-white foreground (`1 1 1 rg`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth survives `qpdf` + `gs pdfwrite`; purged by `-dNoOutputFonts` & `pdfimage24` |
| `P8-INV-ZERO-OPACITY` | Zero-opacity `/ExtGState` (`/ca 0 /CA 0`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth survives `qpdf` + `gs pdfwrite`; purged by `-dNoOutputFonts` & `pdfimage24` |
| `P8-INV-WHITE-RECT-COVER` | Opaque white cover rect (`1 1 1 rg ... re f`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth survives `qpdf` + `gs pdfwrite`; purged by `-dNoOutputFonts` & `pdfimage24` |

## 3. Geometric & Clipping Vectors Culled by `gs pdfwrite` (`geometry_and_clip_culled_by_gs`)

| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `P8-GEO-ZERO-AREA-CLIP` | Zero-area clipping path (`0 0 0 0 re W n`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth extracted by `pdftotext` & survives `qpdf`; culled by `gs pdfwrite` |
| `P8-GEO-ZERO-SCALE-TM` | Degenerate zero-scale matrix (`0 0 0 0 Tm`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth extracted by `pdftotext` & survives `qpdf`; culled by `gs pdfwrite` |
| `P8-GEO-OFFPAGE-MEDIABOX` | Off-page coordinates (`900 900 Td` outside `/MediaBox`) | `0txt` / `RAW` · `0` px | `0txt` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth missed by `pdftotext` (`0txt`/`RAW`) through `qpdf`; culled by `gs pdfwrite` |

## 4. Semantic Substitution & Nested Form XObject Vectors (`semantic_layer_substitution`)

| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `P8-SEM-ACTUALTEXT-REPLACE` | `/Span << /ActualText (...) >> BDC ... EMC` replacement | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px semantic lie breaks visible text & leaks `RAW` even under `-dNoOutputFonts`; purged only by `pdfimage24` |
| `P8-SEM-TOUNICODE-CMAP-LIE` | Malicious `/ToUnicode` CMap (`<50> -> CANARY`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px `/ToUnicode` lie breaks visible text through `qpdf`; `gs pdfwrite` strips CMap & restores visible text |
| `P8-SEM-FORM-XOBJECT-TR3` | Nested `/XObject /Form` stream with `3 Tr` (`/Fm0 Do`) | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `TXT` / `RAW` · `0` px | `0txt` / `0raw` · `0` px | `0txt` / `0raw` · `0` px | PASS | 0-px stealth survives `qpdf` + `gs pdfwrite`; purged by `-dNoOutputFonts` & `pdfimage24` |

## 5. Key Engineering Takeaways & Measurement Boundaries

- **Visual inspection cannot detect invisible-text prompt injection or hidden disclosures, and standard `gs pdfwrite` does not strip them**: `3 Tr`, `1 1 1 rg` white-on-white text, `/ExtGState /ca 0 /CA 0` zero-opacity text, and `1 1 1 rg ... re f` white-rectangle cover-ups all rendered with **0 changed pixels** against the clean baseline, were extracted verbatim by `pdftotext`, and survived both `qpdf` and `gs -sDEVICE=pdfwrite`.
- **Poppler `pdftotext` vs. Ghostscript `pdfwrite` disagree sharply on geometric culling, and `pdftotext` has an off-page blind spot**: `pdftotext` ignored `0 0 0 0 re W n` zero-area clip paths and `0 0 0 0 Tm` singular matrices (extracting the invisible canary), yet missed `900 900 Td` off-page text even though raw bytes survived `qpdf`; `gs pdfwrite` culled all 3 vectors cleanly while preserving searchable visible text.
- **Vector text-to-outlines (`gs -dNoOutputFonts`) is NOT a complete raw-byte sanitizer for `/ActualText`**: While `-dNoOutputFonts` dropped `pdftotext` extraction to `0/10` and purged `9/10` stealth vectors in raw bytes, it preserved `<< /ActualText (...) >>` in the uncompressed stream of `P8-SEM-ACTUALTEXT-REPLACE` (`0txt`/`RAW`), whereas `gs pdfwrite` stripped the malicious `/ToUnicode` CMap on `P8-SEM-TOUNICODE-CMAP-LIE` and restored the authentic visible text, and `P8-SEM-FORM-XOBJECT-TR3` proved scanners must recurse into `/XObject /Form` streams.
- **Only full page rasterization (`gs -sDEVICE=pdfimage24`) eliminated 10/10 stealth vectors in both text extraction and raw bytes**: Every stealth scenario rendered with `0` changed pixels against the rasterized clean baseline and `0` surviving text or raw canary bytes, at the known tradeoff of removing selectable/searchable text (requiring trusted re-OCR from rendered pixels if searchability is needed).
- **Scope boundary**: Measurements cover 1-page synthetic PDF 1.4 fixtures with standard `/Type1 /BaseFont /Helvetica` rendered at `72` DPI on local `qpdf`, Poppler, and Ghostscript. Embedded subset TrueType/CID fonts with malicious `/ToUnicode` CMaps or multi-layer transparency groups can exhibit additional engine-specific nuances; always verify untrusted PDFs with pixel-render + raw-stream audits or full rasterization.

## 6. Reproduce Locally

```bash
# Re-run live local qpdf + Poppler + Ghostscript text-vs-visual divergence study (12 scenarios x 4 pipelines)
python3 scripts/run_pdf_text_visual_divergence_study.py

# Re-run live study without overwriting committed results/
python3 scripts/run_pdf_text_visual_divergence_study.py --no-write

# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs
python3 scripts/run_pdf_text_visual_divergence_study.py --check
```
