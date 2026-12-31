# Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study

> **Verified Dual-Runtime Provenance (same Git commit)**: Candidate label **`Sophon-LLC/sophon-mcp@7876aa5 (PR #6)`** · Node CLI `--version`: `sophon-ooxml-sanitize 1.14.5` (7-file HEAD-verified digest `d5d3b818cc68`, Git HEAD `7876aa544bf732171d7d410a7f62b7b159e97860`) · Python CLI `--version`: `sophon-ooxml-sanitize 1.14.5` (HEAD-verified package digest `0d17db9113bb`, Git HEAD `7876aa544bf732171d7d410a7f62b7b159e97860`). Machine-readable data: [`ooxml-remediation-study.json`](ooxml-remediation-study.json).

All **12/12** sanitized OOXML archives (DOCX, XLSX, PPTX) produced **byte-for-byte identical ZIP output** across the zero-dependency Node.js ESM and Python 3 stdlib sanitizers (`--preset strict_clean`), reducing all **10/10** leak-bearing fixtures to `clean (0 findings)` with `4/4` canaries purged, `12/12` OPC/XML-valid outputs, and `12/12` visible text/formula preservation.

## 1. Remediation Summary (12 Deterministic Synthetic OOXML Fixtures · `--preset strict_clean`)

| Dimension | Measured Result |
| --- | :---: |
| Total fixtures sanitized (`10` leak-bearing + `2` clean controls; expected `12`) | **`12`** (`PASS`) |
| Same clean tracked Git HEAD (`node` == `python`, `dirty=false`, HEAD bytes verified) | `PASS` |
| Bit-exact sanitized ZIP archive parity (Node SHA-256 == Python SHA-256) | **`12/12`** |
| Divergent sanitized outputs | none |
| Node CLI measured remediation (`12/12` clean after, `12/12` OPC ok, `4/4` canaries purged, `10/10` raw XML purged, `12/12` visible preserved, `2/2` clean controls untouched) | `PASS` |
| Python stdlib CLI measured remediation (`12/12` clean after, `12/12` OPC ok, `4/4` canaries purged, `10/10` raw XML purged, `12/12` visible preserved, `2/2` clean controls untouched) | `PASS` |
| Overall OOXML remediation verification gate | **PASS** |

## 2. Before-vs-After Sanitization Matrix (12 Fixtures)

| Case ID | Format · Group | Before (`risk` / `findings`) | After (`risk` / `findings`) | Canary (Before → After) | Bytes (Before → After) | Visible & OPC | Bit-Exact ZIP Parity |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `DOCX-01` | `docx` · `leak_metadata` | `low` (1) | `clean` (0) | `n/a` | `2249` → `2193` (-56) | **OK** | **BIT-EXACT** (`2cf9deb80f50`) |
| `DOCX-02` | `docx` · `leak_revisions_comments` | `high` (3) | `clean` (0) | `n/a` | `2638` → `2111` (-527) | **OK** | **BIT-EXACT** (`3e8a55e379c5`) |
| `DOCX-06` | `docx` · `leak_custom_properties` | `medium` (2) | `clean` (0) | `n/a` | `2556` → `2119` (-437) | **OK** | **BIT-EXACT** (`d896693f27c5`) |
| `PPTX-03` | `pptx` · `leak_speaker_notes` | `medium` (1) | `clean` (0) | `n/a` | `5423` → `4535` (-888) | **OK** | **BIT-EXACT** (`3d1cfd22eecd`) |
| `XLSX-01` | `xlsx` · `clean_control` | `clean` (0) | `clean` (0) | `n/a` | `2141` → `2141` (0) | **OK** | **BIT-EXACT** (`74ede5ff3790`) |
| `OOXML-ADV-XLSX-VERYHIDDEN` | `xlsx` · `leak_very_hidden_sheet` | `high` (1) | `clean` (0) | `hit` → `purged` | `2451` → `2086` (-365) | **OK** | **BIT-EXACT** (`33486dc7e98b`) |
| `OOXML-ADV-XLSX-COMMENTS` | `xlsx` · `leak_xlsx_comments` | `medium` (1) | `clean` (0) | `hit` → `purged` | `2790` → `2410` (-380) | **OK** | **BIT-EXACT** (`4af41ec9b2cf`) |
| `OOXML-ADV-PPTX-HIDDEN-SLIDE` | `pptx` · `leak_hidden_slide` | `medium` (1) | `clean` (0) | `hit` → `purged` | `6295` → `5403` (-892) | **OK** | **BIT-EXACT** (`557e1182b397`) |
| `OOXML-ADV-DOCX-VANISH` | `docx` · `leak_vanish_text` | `high` (1) | `clean` (0) | `hit` → `purged` | `1824` → `1782` (-42) | **OK** | **BIT-EXACT** (`b4e04da12c1a`) |
| `OOXML-ADV-DOCX-EXT-BEACON` | `docx` · `leak_external_beacon` | `high` (1) | `clean` (0) | `n/a` | `2441` → `2329` (-112) | **OK** | **BIT-EXACT** (`5db7f2f99e99`) |
| `OOXML-ADV-DOCX-UNICODE-TAG` | `docx` · `leak_unicode_tag` | `high` (1) | `clean` (0) | `n/a` | `1856` → `1796` (-60) | **OK** | **BIT-EXACT** (`36b4162992f6`) |
| `OOXML-ADV-DOCX-CLEAN-STRIPPED` | `docx` · `clean_control` | `clean` (0) | `clean` (0) | `n/a` | `1781` → `1781` (0) | **OK** | **BIT-EXACT** (`d563d669b5ce`) |

## 3. Reproduce Locally

Recorded host environment: `python`: `Python 3.15.2`, `node`: `v22.23.1`.

```bash
git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate
git -C /tmp/sophon-mcp-candidate checkout 7876aa544bf732171d7d410a7f62b7b159e97860

python3 scripts/run_ooxml_remediation_study.py \
  --node-sanitize-bin /tmp/sophon-mcp-candidate/bin/sophon-ooxml-sanitize.mjs \
  --node-audit-bin /tmp/sophon-mcp-candidate/bin/audit-ooxml.mjs \
  --python-src-dir /tmp/sophon-mcp-candidate/python \
  --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
```
