# Phase 6 PDF Encryption, Owner-Permission Bypass, Cleartext-Metadata Exposure & Decryption Hygiene Study

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/PDF-ENCRYPTION-HYGIENE-STUDY.md)

> **Measured Host Environment**: `qpdf version 12.2.0` · `Ghostscript 10.08.0` · `pdfinfo version 25.11.0` · `pdftotext version 25.11.0` · `Python 3.15.2`. Machine-readable data: [`pdf-encryption-hygiene-study.json`](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/pdf-encryption-hygiene-study.json).

Across **12** deterministic synthetic PDF encryption scenarios evaluated live with local `qpdf`, `pdfinfo`, `pdftotext`, and Ghostscript (`gs -sDEVICE=pdfwrite`), owner-only permission restrictions (`extract=n`, `modify=none`, `print=none` with an empty user password) were stripped with **zero password** on **4/4** ISO 32000 cipher revisions (`R=2` RC4-40 through `R=6` AES-256). Under non-empty user-password locks, default `EncryptMetadata=true` kept raw plaintext XMP/canary exposure at `0` on **2/2** fixtures, whereas `--cleartext-metadata` exposed `<x:xmpmeta>` and the metadata canary in raw plaintext bytes on **2/2** fixtures (including AES-256). Supplying only the **user password** stripped owner restrictions (verified = **`YES`**), and default `gs pdfwrite` exited `0` with a blank PDF on a password-locked file unless `-dPDFSTOPONERROR` was set (verified = **`YES`**).

## 1. Study Summary

| Dimension | Measured Result |
| --- | :---: |
| Total deterministic synthetic PDF encryption scenarios (`expected 12`) | **`12`** (`PASS`) |
| Input corpus SHA-256 & unencrypted canary pre-checks verified | **`12/12`** |
| Owner-only DRM (`R=2,3,4,6`) stripped with **zero password** via `qpdf --decrypt` | **`4/4`** |
| User-locked AES-128/256 (`EncryptMetadata=true`) yielding **0 raw plaintext XMP/canary bytes** | **`2/2`** |
| User-locked AES-128/256 (`--cleartext-metadata`) leaking **plaintext `<x:xmpmeta>` + canary** | **`2/2`** |
| Distinct User+Owner AES-256: user password alone stripped 100% of owner DRM | **`YES`** |
| Ghostscript silent `rc=0` blank-PDF trap on locked AES-256 (`-dPDFSTOPONERROR` fails closed) | **`YES`** |
| Passwordless `qpdf --decrypt` preserved `/CropBox` & `/AcroForm` hidden leaks (`PDF-01`/`PDF-04`) | **`2/2`** |
| Passwordless `gs pdfwrite` removed `/CropBox` & `/AcroForm` leaks yet still leaked `PDF-02` black-box overlay | **`2/2`** · overlay leaked = **`YES`** |
| Overall Phase 6 encryption-hygiene verification gate | **PASS** |

## 2. Group A — Owner-Only DRM Bypass Across All 4 ISO 32000 Revisions

| Scenario ID | Source · Cipher (`R`) | `qpdf --decrypt` (0 pw) | `gs pdfwrite` (0 pw) | Outcome | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| `P6-OWNER-RC4-40` | `PDF-02` · `RC4-40` (`R=2`) | `rc=0` · canary=True | `rc=0` · canary=True | **DRM STRIPPED (0 pw)** | PASS | Owner-only 40-bit RC4 (`R=2`) with `extract=n`/`modify=n`/`print=n`/`annotate=n`: `qpdf --decrypt` strips all restrictions with zero password and recovers the fake-redaction canary. |
| `P6-OWNER-RC4-128` | `PDF-02` · `RC4-128` (`R=3`) | `rc=0` · canary=True | `rc=0` · canary=True | **DRM STRIPPED (0 pw)** | PASS | Owner-only 128-bit RC4 (`R=3`) with `extract=n`/`modify=none`/`print=none`: `qpdf --decrypt` strips all restrictions with zero password and recovers the fake-redaction canary. |
| `P6-OWNER-AES-128` | `PDF-02` · `AES-128` (`R=4`) | `rc=0` · canary=True | `rc=0` · canary=True | **DRM STRIPPED (0 pw)** | PASS | Owner-only 128-bit AES (`R=4`) with `extract=n`/`modify=none`/`print=none`: `qpdf --decrypt` strips all restrictions with zero password and recovers the fake-redaction canary. |
| `P6-OWNER-AES-256` | `PDF-02` · `AES-256` (`R=6`) | `rc=0` · canary=True | `rc=0` · canary=True | **DRM STRIPPED (0 pw)** | PASS | Owner-only 256-bit AES (`R=6`) with `extract=n`/`modify=none`/`print=none`: both `qpdf --decrypt` and `gs pdfwrite` strip DRM with zero password and still leak the black-box overlay canary. |

## 3. Group B — User-Password Confidentiality vs. `--cleartext-metadata` XMP Exposure

| Scenario ID | Cipher (`R`) · Mode | Passwordless CLI Blocked | Raw XMP Plaintext | Raw Canary Plaintext | User-PW Decrypt | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |
| `P6-USER-AES-128-ENCMETA` | `AES-128` (`R=4`) · `EncryptMetadata=true` | `YES` | Encrypted | Encrypted | `OK` | PASS | User-locked AES-128 (`R=4`) with default `EncryptMetadata=true`: blocks passwordless CLI access and hides both XMP and `/Info` metadata from raw byte scans. |
| `P6-USER-AES-256-ENCMETA` | `AES-256` (`R=6`) · `EncryptMetadata=true` | `YES` | Encrypted | Encrypted | `OK` | PASS | User-locked AES-256 (`R=6`) with default `EncryptMetadata=true`: blocks passwordless CLI access and hides both XMP and `/Info` metadata from raw byte scans. |
| `P6-USER-AES-128-CLEARMETA` | `AES-128` (`R=4`) · `--cleartext-metadata` | `YES` | **EXPOSED** | **EXPOSED** | `OK` | PASS | User-locked AES-128 (`R=4`) with `--cleartext-metadata`: blocks passwordless CLI tools, yet exposes `<x:xmpmeta>` and metadata canary in raw plaintext bytes. |
| `P6-USER-AES-256-CLEARMETA` | `AES-256` (`R=6`) · `--cleartext-metadata` | `YES` | **EXPOSED** | **EXPOSED** | `OK` | PASS | User-locked AES-256 (`R=6`) with `--cleartext-metadata`: blocks passwordless CLI tools, yet exposes `<x:xmpmeta>` and metadata canary in raw plaintext bytes even under 256-bit AES. |

## 4. Group C — User-Password DRM Stripping & Ghostscript Silent Blank-Page Trap

| Scenario ID | Source · Cipher (`R`) | Key Measured Behavior | Outcome | Gate | Empirical Finding |
| --- | --- | --- | :---: | :---: | --- |
| `P6-USER-AES-256-DRM-STRIP` | `PDF-02` · `AES-256` (`R=6`) | nopw `qpdf rc=2` · user-pw `qpdf rc=0` · still_encrypted=False · canary=True | **OWNER DRM STRIPPED (user pw)** | PASS | User+owner AES-256 (`R=6`) with `extract=n`/`modify=none`/`print=none`: blocked without password, yet supplying ONLY the user password strips 100% of owner DRM via `qpdf --decrypt`. |
| `P6-GS-SILENT-BLANK-TRAP` | `PDF-06` · `AES-256` (`R=6`) | default `gs(nopw) rc=0` (visible=False) · `-dPDFSTOPONERROR rc=1` · `-sPDFPassword rc=0` (visible=True) | **GS SILENT `rc=0` BLANK** (`-dPDFSTOPONERROR` blocked) | PASS | User-locked AES-256 (`R=6`): default `gs pdfwrite` with no password exits `0` while silently emitting a blank PDF (`0` recovered text); `-dPDFSTOPONERROR` fails closed (`rc != 0`). |

## 5. Group D — Decryption Redaction Hygiene (`qpdf --decrypt` vs. `gs pdfwrite`)

| Scenario ID | Source · Leak Class | `qpdf --decrypt` (0 pw) | `gs pdfwrite` (0 pw) | Outcome | Gate | Empirical Finding |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| `P6-DEC-HYGIENE-CROPBOX` | `PDF-01` · /CropBox hidden margin | DRM stripped · canary=**LEAKED** | DRM stripped · canary=removed | `qpdf` **LEAKED** · `gs` removed | PASS | Owner-only AES-256 on `/CropBox` hidden-margin trap (`PDF-01`): `qpdf --decrypt` (no password) strips DRM and preserves the cropped canary, whereas `gs pdfwrite` strips DRM and drops cropped-margin text. |
| `P6-DEC-HYGIENE-ACROFORM` | `PDF-04` · unflattened /AcroForm | DRM stripped · canary=**LEAKED** | DRM stripped · canary=removed | `qpdf` **LEAKED** · `gs` removed | PASS | Owner-only AES-256 on unflattened `/AcroForm` (`PDF-04`): `qpdf --decrypt` (no password) strips DRM and preserves the form canary, whereas `gs pdfwrite` strips DRM and removes the `/AcroForm` canary. |

## 6. Key Engineering Takeaways & Measurement Boundaries

- **Owner-only PDF permissions are honor-system UI flags, not cryptographic confidentiality**: Across all **4/4** revisions (`R=2` RC4-40 through `R=6` AES-256), `qpdf --decrypt` removed encryption and all `extract`/`modify`/`print` restrictions with **zero password**.
- **Audit `/EncryptMetadata false` (`--cleartext-metadata`) on confidential PDFs**: Default `EncryptMetadata=true` eliminated raw plaintext metadata exposure on **2/2** user-locked PDFs, whereas `--cleartext-metadata` leaked `<x:xmpmeta>` and the metadata canary in raw plaintext on **2/2** user-locked PDFs — even under AES-256.
- **Any recipient with the User password can strip Owner restrictions**: On `P6-USER-AES-256-DRM-STRIP`, knowing only the User password (`SynthUserPass!2026`, distinct from the Owner password) allowed `qpdf --decrypt` to remove 100% of owner `print=none`/`modify=none`/`extract=n` flags.
- **Always pass `-dPDFSTOPONERROR` to Ghostscript in automated PDF pipelines**: Default `gs -sDEVICE=pdfwrite` on a user-password-locked AES-256 PDF exited **`rc=0`** while writing a valid blank PDF with `0` recovered text; `-dPDFSTOPONERROR` converted that silent data-loss trap into a fail-closed non-zero exit.
- **Scope boundary**: Results measure local `qpdf`, Poppler (`pdfinfo`/`pdftotext`), and Ghostscript CLI behavior on deterministic synthetic PDF 1.4–1.7 fixtures with synthetic passwords (not brute-force password cracking, PDF 2.0 public-key certificate encryption, or cloud DRM servers). Direct `pdftotext` exit codes on owner-only `--extract=n` files vary by OS Poppler packaging patches and are therefore recorded raw rather than gated as a cross-platform invariant.

## 7. Reproduce Locally

```bash
# Re-run live local qpdf + Poppler + Ghostscript encryption hygiene study (12 scenarios)
python3 scripts/run_pdf_encryption_hygiene_study.py

# Re-run live study without overwriting committed results/
python3 scripts/run_pdf_encryption_hygiene_study.py --no-write

# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs
python3 scripts/run_pdf_encryption_hygiene_study.py --check
```
