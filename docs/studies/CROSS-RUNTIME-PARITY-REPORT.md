# Cross-Runtime Parity Verification (Node.js ESM vs. Python 3 Stdlib)

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/CROSS-RUNTIME-PARITY-REPORT.md)

> **Verified Dual-Runtime Provenance (same Git commit)**: Candidate label **`Sophon-LLC/sophon-mcp@7876aa5 (PR #6)`** · Node CLI `--version`: `sophon-pdf-audit 1.14.5` (full source digest `cd1ab9d7ae54`, Git HEAD `7876aa544bf732171d7d410a7f62b7b159e97860`) · Python CLI `--version`: `sophon-pdf-audit 1.14.5` (source digest `0d17db9113bb`, Git HEAD `7876aa544bf732171d7d410a7f62b7b159e97860`). Machine-readable data: [`cross-runtime-parity-report.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/cross-runtime-parity-report.json).

All **22/22** tested fixtures achieved **100% structured parity** between the zero-dependency Node.js CLI and the zero-dependency Python 3 stdlib CLI across `risk_level`, `findings_count`, explicit `--canary` confirmation, and all **10** typed signals, passing every invariant and corpus-completeness gate on both runtimes.

## 1. Parity Summary (22 Deterministic Synthetic PDF Fixtures)

| Dimension | Measured Result |
| --- | :---: |
| Total fixtures audited (`16` Phase 1 + `6` Phase 1.1 adversarial; expected `22`) | **`22`** (`PASS`) |
| Same verified clean Git revision (`node` == `python`, `dirty=false`) | `PASS` |
| Structured decision & 10-signal parity (Node vs. Python) | **`22/22`** |
| Divergent fixtures (structured or typed signal mismatch) | none |
| Verbatim finding prose string match (informational) | `13/22` (prose-only wording diffs: `PDF-02`, `PDF-04`, `PDF-06`, `STUDY-INCR-01`, `STUDY-CMAP-01`, `ADV-MULTI-TR-01`, `ADV-STROKE-2TR-01`, `ADV-SINGULAR-TM-01`, `ADV-EXTGS-STICKY-BM-01`) |
| Node CLI measured invariants (`7/7` leaks, `7/7` canary, `0/8` FPs, `STUDY-IMG-01` OK, `6/6` adv) | `PASS` |
| Python stdlib CLI measured invariants (`7/7` leaks, `7/7` canary, `0/8` FPs, `STUDY-IMG-01` OK, `6/6` adv) | `PASS` |
| Overall cross-runtime parity gate | **PASS** |

## 2. Case-by-Case Cross-Runtime Matrix (22 Fixtures)

| Case ID | Suite / Group | Node (`risk` / `findings` / `canary`) | Python (`risk` / `findings` / `canary`) | Structured & 10-Signal Parity | Prose Match |
| --- | --- | :---: | :---: | :---: | :---: |
| `PDF-01` | `phase1` / `leak` | `low` (1) / `hit` | `low` (1) / `hit` | **MATCH** | exact |
| `PDF-02` | `phase1` / `leak` | `high` (1) / `hit` | `high` (1) / `hit` | **MATCH** | wording diff |
| `PDF-04` | `phase1` / `leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | **MATCH** | wording diff |
| `PDF-06` | `phase1` / `leak` | `medium` (2) / `hit` | `medium` (2) / `hit` | **MATCH** | wording diff |
| `STUDY-INCR-01` | `phase1` / `leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | **MATCH** | wording diff |
| `STUDY-ANNOT-01` | `phase1` / `leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | **MATCH** | exact |
| `STUDY-CMAP-01` | `phase1` / `leak` | `high` (1) / `hit` | `high` (1) / `hit` | **MATCH** | wording diff |
| `PDF-03` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `PDF-05` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `PDF-07` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `STUDY-FP-DARK-HEADER` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `STUDY-FP-DARK-TABLE` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `STUDY-FP-BLACK-HEADER` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `STUDY-FP-BLACK-TABLE` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `STUDY-FP-STROKED-BORDER` | `phase1` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `STUDY-IMG-01` | `phase1` / `inconclusive_no_text` | `low` (1) / `n/a` | `low` (1) / `n/a` | **MATCH** | exact |
| `ADV-MULTI-TR-01` | `phase1_1_adversarial` / `evasion` | `high` (1) / `n/a` | `high` (1) / `n/a` | **MATCH** | wording diff |
| `ADV-STROKE-2TR-01` | `phase1_1_adversarial` / `evasion` | `high` (1) / `n/a` | `high` (1) / `n/a` | **MATCH** | wording diff |
| `ADV-SINGULAR-TM-01` | `phase1_1_adversarial` / `evasion` | `high` (1) / `n/a` | `high` (1) / `n/a` | **MATCH** | wording diff |
| `ADV-EXTGS-RESTORE-01` | `phase1_1_adversarial` / `benign_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `ADV-EXTGS-STICKY-BM-01` | `phase1_1_adversarial` / `evasion` | `high` (1) / `n/a` | `high` (1) / `n/a` | **MATCH** | wording diff |
| `ADV-INDIRECT-IMG-01` | `phase1_1_adversarial` / `non_ocr_boundary` | `low` (1) / `n/a` | `low` (1) / `n/a` | **MATCH** | exact |

## 3. Reproduce Locally

Recorded host environment: `python`: `Python 3.15.2`, `qpdf`: `qpdf version 12.2.0`, `pdftotext`: `pdftotext version 25.11.0`, `node`: `v22.23.1`.

```bash
git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate
git -C /tmp/sophon-mcp-candidate checkout 7876aa544bf732171d7d410a7f62b7b159e97860

python3 scripts/run_cross_runtime_parity_check.py \
  --node-bin /tmp/sophon-mcp-candidate/bin/audit-pdfs.mjs \
  --python-src-dir /tmp/sophon-mcp-candidate/python \
  --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
```
