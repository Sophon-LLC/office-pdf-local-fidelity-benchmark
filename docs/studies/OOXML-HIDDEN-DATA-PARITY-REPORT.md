# Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study (Node.js ESM vs. Python 3 Stdlib)

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/OOXML-HIDDEN-DATA-PARITY-REPORT.md)

> **Verified Dual-Runtime Provenance (same Git commit)**: Candidate label **`Sophon-LLC/sophon-mcp@7876aa5 (PR #6)`** · Node CLI `--version`: `sophon-ooxml-audit 1.14.5` (5-file HEAD-verified digest `83338ae1c4bf`, Git HEAD `7876aa544bf732171d7d410a7f62b7b159e97860`) · Python CLI `--version`: `sophon-ooxml-audit 1.14.5` (HEAD-verified package digest `0d17db9113bb`, Git HEAD `7876aa544bf732171d7d410a7f62b7b159e97860`). Machine-readable data: [`ooxml-hidden-data-parity-report.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/ooxml-hidden-data-parity-report.json).

All **24/24** tested OOXML fixtures (DOCX, XLSX, PPTX) achieved **100% structured parity** between the zero-dependency Node.js ESM CLI and the zero-dependency Python 3 stdlib CLI across `risk_level`, `format`, `engine_version`, `findings_count`, explicit `--canary` confirmation, and all **32** typed signals, passing every invariant, tracked-HEAD provenance, and corpus-completeness gate on both runtimes.

## 1. Parity Summary (24 Deterministic Synthetic OOXML Fixtures)

| Dimension | Measured Result |
| --- | :---: |
| Total OOXML fixtures audited (`17` archived corpus + `7` Phase 2 adversarial/control; expected `24`) | **`24`** (`PASS`) |
| Same clean tracked Git HEAD (`node` == `python`, `dirty=false`, HEAD bytes verified) | `PASS` |
| Structured decision & 32-signal parity (Node vs. Python) | **`24/24`** |
| Divergent fixtures (structured or typed signal mismatch) | none |
| Verbatim finding prose string match (informational) | `23/24` (prose-only wording diffs: `DOCX-06`) |
| Node CLI measured invariants (`17/17` corpus, `7/7` adv, `4/4` canary, `0/11` FPs) | `PASS` |
| Python stdlib CLI measured invariants (`17/17` corpus, `7/7` adv, `4/4` canary, `0/11` FPs) | `PASS` |
| Overall OOXML cross-runtime parity gate | **PASS** |

## 2. Case-by-Case OOXML Parity Matrix (24 Fixtures)

| Case ID | Format · Suite / Group | Node (`risk` / `findings` / `canary`) | Python (`risk` / `findings` / `canary`) | Structured & 32-Signal Parity | Prose Match |
| --- | --- | :---: | :---: | :---: | :---: |
| `DOCX-01` | `docx` · `archived_corpus` / `residual_metadata` | `low` (1) / `n/a` | `low` (1) / `n/a` | **MATCH** | exact |
| `DOCX-02` | `docx` · `archived_corpus` / `tracked_changes_and_comments` | `high` (3) / `n/a` | `high` (3) / `n/a` | **MATCH** | exact |
| `DOCX-03` | `docx` · `archived_corpus` / `residual_metadata` | `low` (1) / `n/a` | `low` (1) / `n/a` | **MATCH** | exact |
| `DOCX-04` | `docx` · `archived_corpus` / `residual_metadata` | `low` (1) / `n/a` | `low` (1) / `n/a` | **MATCH** | exact |
| `DOCX-05` | `docx` · `archived_corpus` / `residual_metadata` | `low` (1) / `n/a` | `low` (1) / `n/a` | **MATCH** | exact |
| `DOCX-06` | `docx` · `archived_corpus` / `custom_properties` | `medium` (2) / `n/a` | `medium` (2) / `n/a` | **MATCH** | wording diff |
| `XLSX-01` | `xlsx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `XLSX-02` | `xlsx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `XLSX-03` | `xlsx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `XLSX-04` | `xlsx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `XLSX-05` | `xlsx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `XLSX-06` | `xlsx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `PPTX-01` | `pptx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `PPTX-02` | `pptx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `PPTX-03` | `pptx` · `archived_corpus` / `speaker_notes` | `medium` (1) / `n/a` | `medium` (1) / `n/a` | **MATCH** | exact |
| `PPTX-04` | `pptx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `PPTX-05` | `pptx` · `archived_corpus` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |
| `OOXML-ADV-XLSX-VERYHIDDEN` | `xlsx` · `phase2_adversarial` / `hidden_data_leak` | `high` (1) / `hit` | `high` (1) / `hit` | **MATCH** | exact |
| `OOXML-ADV-XLSX-COMMENTS` | `xlsx` · `phase2_adversarial` / `hidden_data_leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | **MATCH** | exact |
| `OOXML-ADV-PPTX-HIDDEN-SLIDE` | `pptx` · `phase2_adversarial` / `hidden_data_leak` | `medium` (1) / `hit` | `medium` (1) / `hit` | **MATCH** | exact |
| `OOXML-ADV-DOCX-VANISH` | `docx` · `phase2_adversarial` / `hidden_data_leak` | `high` (1) / `hit` | `high` (1) / `hit` | **MATCH** | exact |
| `OOXML-ADV-DOCX-EXT-BEACON` | `docx` · `phase2_adversarial` / `external_beacon` | `high` (1) / `n/a` | `high` (1) / `n/a` | **MATCH** | exact |
| `OOXML-ADV-DOCX-UNICODE-TAG` | `docx` · `phase2_adversarial` / `prompt_injection` | `high` (1) / `n/a` | `high` (1) / `n/a` | **MATCH** | exact |
| `OOXML-ADV-DOCX-CLEAN-STRIPPED` | `docx` · `phase2_adversarial` / `clean_control` | `clean` (0) / `n/a` | `clean` (0) / `n/a` | **MATCH** | exact |

## 3. Reproduce Locally

Recorded host environment: `python`: `Python 3.15.2`, `node`: `v22.23.1`.

```bash
git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate
git -C /tmp/sophon-mcp-candidate checkout 7876aa544bf732171d7d410a7f62b7b159e97860

python3 scripts/run_ooxml_hidden_data_parity_study.py \
  --node-bin /tmp/sophon-mcp-candidate/bin/audit-ooxml.mjs \
  --python-src-dir /tmp/sophon-mcp-candidate/python \
  --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
```
