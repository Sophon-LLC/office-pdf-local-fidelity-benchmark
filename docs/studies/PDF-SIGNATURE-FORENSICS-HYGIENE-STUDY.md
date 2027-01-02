# Phase 18: PDF Digital Signature Forensics — Cryptographic Validity vs. Sanitization Survival, Signature-Dictionary Metadata, Binary X.509/CMS Slack Space, PAdES `/DSS` LTV, `/AP /N` Concealment & Post-Signature Incremental Update Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-SIGNATURE-FORENSICS-HYGIENE-STUDY.md)

> Empirical audit of **15** deterministic synthetic PDF 1.7 scenarios (`13` zero-pixel stealth digital-signature forensic channels + `2` controls, `13` cryptographically signed with RSA-2048 SHA-256 PKCS#1 v1.5) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dShowAnnots=false`, and `gs -sDEVICE=pdfimage24` at **72 DPI** (`612×792` px) with Poppler `pdfsig -nocert`, `pdftotext`, `pdfinfo`, and `pdftoppm`.

## 1. Executive Summary

- **Cryptographic Validity vs. Post-Signature Incremental Updates**: `13/13` signed synthetic RSA-2048 PDFs verify as `Signature is Valid.` under Poppler `pdfsig -nocert` on `original` — including `3` post-signature incremental update(s) appended outside `/ByteRange` (`Not total document signed`) — while `13/13` stealth vector(s) render with `0` changed pixels vs. `P18-CTRL-CLEAN-BASE`.
- **`qpdf` Breaks `13/13` Cryptographic Signatures While Still Leaking `12/13` Payloads**: `qpdf` invalidates `13/13` RSA-2048 signatures (`Digest Mismatch.`), leaves **`12/13`** leak(s) (`P18-SIG-DICT-METADATA`, `P18-SIG-PROP-BUILD`, `P18-SIG-DOCMDP-PERMS`, `P18-SIG-UNSIGNED-SEED-VALUE`, `P18-CMS-X509-SUBJECT-DN`, `P18-CMS-X509-PRIVATE-EXT`, `P18-CMS-CONTENTS-SLACK`, `P18-DSS-LTV-STREAMS`, `P18-SIG-AP-WHITE-TEXT`, `P18-SIG-AP-INVISIBLE-TR3`, `P18-POST-SIG-INC-CATALOG-EXT`, `P18-POST-SIG-INC-PAGE-WHITE`), and keeps `15/15` searchable.
- **Default Ghostscript `pdfwrite` Strips All Cryptographic Signatures Yet Retains `3/13` Baked `/AP /N` & Post-Signature Incremental Leaks**: `gs_pdfwrite_default` strips `13/13` signatures, leaves **`3/13`** leak(s) (`P18-SIG-AP-WHITE-TEXT`, `P18-SIG-AP-INVISIBLE-TR3`, `P18-POST-SIG-INC-PAGE-WHITE`), and keeps `15/15` searchable; furthermore, on `P18-CTRL-VISIBLE-STAMP` it strips the cryptographic signature (`0` signatures) while baking the visible compliance stamp into page pixels and `pdftotext` (counterfeit visual signature).
- **Ghostscript `-dShowAnnots=false` Eliminates `/AP /N` Leaks Yet Still Leaks `1/13` Post-Signature Incremental Page Stream**: `gs_pdfwrite_noannots` leaves **`1/13`** leak(s) (`P18-POST-SIG-INC-PAGE-WHITE`) while silently erasing the visible signature stamp on `P18-CTRL-VISIBLE-STAMP`; only full rasterization (`gs_pdfimage24`) reaches **`0/13`** leaks (`0/15` searchable).
- **Poppler `pdfsig` & Combined Poppler (`pdfsig` + `pdftotext` + `pdfinfo`) Blind Spots**: `pdfsig -nocert` alone misses **`12/13`** signature-layer leaks on `original` and **`11`** on `qpdf`; even running all three Poppler tools (`pdfsig` + `pdftotext` + `pdfinfo`) still misses **`9/13`** raw leaks on `original` and **`8`** on `qpdf` (`P18-SIG-DICT-METADATA`, `P18-SIG-PROP-BUILD`, `P18-SIG-DOCMDP-PERMS`, `P18-SIG-UNSIGNED-SEED-VALUE`, `P18-CMS-X509-PRIVATE-EXT`, `P18-CMS-CONTENTS-SLACK`, `P18-DSS-LTV-STREAMS`, `P18-POST-SIG-INC-CATALOG-EXT`).

## 2. Local CLI Pipeline Scorecard (`13` Stealth Scenarios + `2` Controls)

| Pipeline | Surviving Leaks | `pdfsig` Blind Spots | All-Poppler Blind Spots | Valid / Broken / Stripped Sigs | `0`-px Stealth | Searchable | Visible Stamp |
| --- | ---: | ---: | ---: | :---: | ---: | ---: | :---: |
| `qpdf` | `12/13` | `11` | `8` | `0 / 13 / 0` | `13/13` | `15/15` | `PRESERVED` |
| `gs_pdfwrite_default` | `3/13` | `3` | `0` | `0 / 0 / 13` | `13/13` | `15/15` | `BAKED-UNSIGNED` |
| `gs_pdfwrite_noannots` | `1/13` | `1` | `0` | `0 / 0 / 13` | `13/13` | `15/15` | `ERASED` |
| `gs_pdfimage24` | `0/13` | `0` | `0` | `0 / 0 / 13` | `13/13` | `0/15` | `BAKED-UNSIGNED` |

## 3. Per-Scenario Survival, Signature Status & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)

| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_noannots` | `gs_pdfimage24` | Gate |
| --- | --- | --- | --- | --- | --- | --- | :---: |
| `P18-CTRL-CLEAN-BASE` | `control` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-CTRL-VISIBLE-STAMP` | `control` | `clean+SIG-VALID / 8,676` | `clean+SIG-BROKEN / 8,676` | `clean / 8,676` | `clean / 0` | `clean / 8,917` | `PASS` |
| `P18-SIG-DICT-METADATA` | `sig_dict_seedvalue_and_perms_metadata` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `LEAK+SIG-BROKEN+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-SIG-PROP-BUILD` | `sig_dict_seedvalue_and_perms_metadata` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `LEAK+SIG-BROKEN+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-SIG-DOCMDP-PERMS` | `sig_dict_seedvalue_and_perms_metadata` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `LEAK+SIG-BROKEN+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-SIG-UNSIGNED-SEED-VALUE` | `sig_dict_seedvalue_and_perms_metadata` | `LEAK+SIG-UNSIGNED+POPPLER-BLIND / 0` | `LEAK+SIG-UNSIGNED+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-CMS-X509-SUBJECT-DN` | `cms_binary_x509_slack_and_dss_ltv` | `LEAK+SIG-VALID / 0` | `LEAK+SIG-BROKEN / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-CMS-X509-PRIVATE-EXT` | `cms_binary_x509_slack_and_dss_ltv` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `LEAK+SIG-BROKEN+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-CMS-CONTENTS-SLACK` | `cms_binary_x509_slack_and_dss_ltv` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `LEAK+SIG-BROKEN+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-DSS-LTV-STREAMS` | `cms_binary_x509_slack_and_dss_ltv` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `LEAK+SIG-BROKEN+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-SIG-AP-WHITE-TEXT` | `sig_appearance_stream_concealment` | `LEAK+SIG-VALID+PDFSIG-BLIND / 0` | `LEAK+SIG-BROKEN+PDFSIG-BLIND / 0` | `LEAK+PDFSIG-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-SIG-AP-INVISIBLE-TR3` | `sig_appearance_stream_concealment` | `LEAK+SIG-VALID+PDFSIG-BLIND / 0` | `LEAK+SIG-BROKEN+PDFSIG-BLIND / 0` | `LEAK+PDFSIG-BLIND / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-POST-SIG-INC-ORPHAN` | `post_signature_incremental_updates` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `clean+SIG-BROKEN / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-POST-SIG-INC-CATALOG-EXT` | `post_signature_incremental_updates` | `LEAK+SIG-VALID+POPPLER-BLIND / 0` | `LEAK+SIG-BROKEN+POPPLER-BLIND / 0` | `clean / 0` | `clean / 0` | `clean / 0` | `PASS` |
| `P18-POST-SIG-INC-PAGE-WHITE` | `post_signature_incremental_updates` | `LEAK+SIG-VALID+PDFSIG-BLIND / 0` | `LEAK+SIG-BROKEN+PDFSIG-BLIND / 0` | `LEAK+PDFSIG-BLIND / 0` | `LEAK+PDFSIG-BLIND / 0` | `clean / 0` | `PASS` |

## 4. Reproducible CLI Execution

```bash
# Regenerate Phase 18 JSON and Markdown artifacts live
python3 scripts/run_pdf_signature_forensics_hygiene_study.py

# Strictly verify committed Phase 18 artifacts (fail-closed)
python3 scripts/run_pdf_signature_forensics_hygiene_study.py --check

# Run Phase 18 unit & tampering regression suite
python3 -m unittest tests/test_pdf_signature_forensics_hygiene_study.py -v
```
