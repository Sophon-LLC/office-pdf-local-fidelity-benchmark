# Phase 1.1 Post-Study Engineering Verification Addendum

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PHASE-1.1-POST-STUDY-VERIFICATION.md)

> **Immutable Baseline & Verified Candidate Provenance**: The original Phase 1 study ([`PDF-REDACTION-RELIABILITY-STUDY.md`](PDF-REDACTION-RELIABILITY-STUDY.md) / [`pdf-redaction-reliability-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-redaction-reliability-study.json)) remains archived verbatim against **`sophon-pdf-audit 1.14.5`**. This addendum records a reproducible before/after verification of caller-labeled candidate **`Sophon-LLC/sophon-mcp@7876aa5 (PR #6)`** (CLI `--version`: `sophon-pdf-audit 1.14.5` · verified Git HEAD: `7876aa544bf732171d7d410a7f62b7b159e97860` · source digest: `f77df74e57dc`) across all **16 original Phase 1 fixtures** (byte/SHA-256/group/canary identity verified `16/16`) plus **6 PDF-spec adversarial regression fixtures**.

## 1. Before vs. After Summary (16 Original Phase 1 Fixtures)

| Dimension | Archived Baseline (`sophon-pdf-audit 1.14.5`) | Candidate (`Sophon-LLC/sophon-mcp@7876aa5 (PR #6)`) |
| --- | :---: | :---: |
| Phase 1 fixture identity match (bytes, SHA-256, group, canary) | — | **`16/16`** |
| Structural risk signal coverage (7 leaks) | `7/7` | **`7/7`** |
| Explicit `--canary` confirmation (7 leaks) | `7/7` | **`7/7`** |
| Benign control false positives (8 controls) | `2/8` (`STUDY-FP-BLACK-HEADER`, `STUDY-FP-BLACK-TABLE`) | **`0/8`** (none) |
| Image-only boundary (`STUDY-IMG-01`) | `clean` (0 findings) | **`low`** (1 finding, `image_only_unverified_without_ocr=True`) |
| Phase 1 fixtures with changed output (`risk`, `findings`, `canary`, or `shared_signals`) | — | `STUDY-FP-BLACK-HEADER`, `STUDY-FP-BLACK-TABLE`, `STUDY-IMG-01` |
| Adversarial PDF-spec regression suite | — | **`6/6`** passed (`qpdf --check == ok`) |
| Overall verification gate | — | **PASS** |

## 2. Case-by-Case Phase 1 Comparison (16 Synthetic Fixtures)

Columns compare archived baseline vs. candidate across `risk_level`, `findings_count`, `findings` strings, `canary_confirmed`, and all 7 shared Phase 1 `signals`.

| Case ID | Group | Baseline (`sophon-pdf-audit 1.14.5`) | Candidate (`Sophon-LLC/sophon-mcp@7876aa5 (PR #6)`) | Changed (`risk`/`findings`/`canary`/`signals`)? |
| --- | --- | :---: | :---: | :---: |
| `PDF-01` | `leak` | `low` (1) / `hit` | `low` (1) / `hit` | no |
| `PDF-02` | `leak` | `high` (1) / `hit` | `high` (1) / `hit` | no |
| `PDF-04` | `leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | no |
| `PDF-06` | `leak` | `medium` (2) / `hit` | `medium` (2) / `hit` | no |
| `STUDY-INCR-01` | `leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | no |
| `STUDY-ANNOT-01` | `leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | no |
| `STUDY-CMAP-01` | `leak` | `high` (1) / `hit` | `high` (1) / `hit` | no |
| `PDF-03` | `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | no |
| `PDF-05` | `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | no |
| `PDF-07` | `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | no |
| `STUDY-FP-DARK-HEADER` | `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | no |
| `STUDY-FP-DARK-TABLE` | `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | no |
| `STUDY-FP-BLACK-HEADER` | `benign_control` | `high` (1) / `n/a` | `clean` (0) / `n/a` | **YES** (`risk_level, findings_count, findings, shared_signals`) |
| `STUDY-FP-BLACK-TABLE` | `benign_control` | `high` (1) / `n/a` | `clean` (0) / `n/a` | **YES** (`risk_level, findings_count, findings, shared_signals`) |
| `STUDY-FP-STROKED-BORDER` | `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | no |
| `STUDY-IMG-01` | `inconclusive_no_text` | `clean` (0) / `n/a` | `low` (1) / `n/a` | **YES** (`risk_level, findings_count, findings`) |

## 3. Additional PDF-Spec Adversarial Regression Matrix (6 Deterministic Fixtures)

All fixtures below are bit-deterministic, zero-PII, and verified clean by `qpdf --check` (`ok`, exit 0). All **6/6** tested PDF-spec regression fixtures passed against this candidate, confirming that none of these 6 tested graphics-state, matrix, or indirect-object cases regressed under paint-order dark-banner handling.

| Case ID | Category | `qpdf --check` | Expected Risk / Overlay | Actual Risk / Overlay | Result | Description |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| `ADV-MULTI-TR-01` | `evasion` | `ok` | `high` / `True` | `high` / `True` | **PASS** | Multi-stream /Contents [4 0 R 5 0 R] inheriting 3 Tr invisible text over dark rect |
| `ADV-STROKE-2TR-01` | `evasion` | `ok` | `high` / `True` | `high` / `True` | **PASS** | Thick black stroke (0 G 5 w 2 Tr) covering white fill over dark rect |
| `ADV-SINGULAR-TM-01` | `evasion` | `ok` | `high` / `True` | `high` / `True` | **PASS** | Degenerate collinear text matrix (1 0 1 0 20 30 Tm, det=0) collapsing glyphs over dark rect (structural risk check) |
| `ADV-EXTGS-RESTORE-01` | `benign_control` | `ok` | `clean` / `False` | `clean` / `False` | **PASS** | Per-page /ExtGState /B (/ca 0.25) gs followed by /A (/ca 1) gs restored opacity |
| `ADV-EXTGS-STICKY-BM-01` | `evasion` | `ok` | `high` / `True` | `high` / `True` | **PASS** | Per-page /ExtGState /C (/ca 0.25 /BM /Multiply) gs followed by /A (/ca 1) gs sticky blend mode |
| `ADV-INDIRECT-IMG-01` | `non_ocr_boundary` | `ok` | `low` / `False` / `img_only=True` | `low` / `False` / `img_only=True` | **PASS** | Image-only PDF with indirect /Subtype 6 0 R -> /Image and zero text operators |

## 4. Reproduce Locally

Recorded host environment: `python`: `Python 3.15.2`, `qpdf`: `qpdf version 12.2.0`, `pdftotext`: `pdftotext version 25.11.0`, `node`: `v22.23.1`.

Because both the archived Phase 1 baseline and this candidate report `sophon-pdf-audit 1.14.5`, pin the candidate checkout to the exact Git commit SHA below before running:

```bash
git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate
git -C /tmp/sophon-mcp-candidate checkout 7876aa544bf732171d7d410a7f62b7b159e97860

python3 scripts/run_post_study_remediation_check.py \
  --candidate-bin /tmp/sophon-mcp-candidate/bin/audit-pdfs.mjs \
  --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
```
