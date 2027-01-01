#!/usr/bin/env python3
"""
Phase 6 PDF Encryption, Owner-Permission Bypass, Cleartext-Metadata Exposure & Decryption Hygiene Study:
  Empirical Measurement of Local PDF Encryption & Decryption Workflows (`qpdf`, `pdfinfo`,
  `pdftotext`, and Ghostscript `gs -sDEVICE=pdfwrite`) Across 12 Deterministic Synthetic Scenarios

100% deterministic input corpus, synthetic-only (zero PII, synthetic passwords only, zero
unauthorized third-party documents), using Python 3.10+ standard library plus local `qpdf`,
`pdfinfo`, `pdftotext`, and `gs` CLIs.

Measures four concrete security & document-workflow questions:
  1. Owner-only permission bypass across all 4 ISO 32000 cipher revisions (`R=2` RC4-40,
     `R=3` RC4-128, `R=4` AES-128, `R=6` AES-256): when a PDF sets an owner password with
     maximum restrictions (`extract=n`, `modify=none`/`n`, `print=none`/`n`) and an empty
     user password, does `qpdf --decrypt` strip 100% of restrictions with ZERO password and
     recover the full hidden canary across all 4 revisions?
  2. User-password confidentiality vs. `--cleartext-metadata` (`/EncryptMetadata false`):
     when a PDF is locked with a non-empty user password under AES-128 (`R=4`) or AES-256
     (`R=6`), default `EncryptMetadata=true` prevents both passwordless CLI access and raw
     plaintext byte exposure — whereas `--cleartext-metadata` leaks the full `<x:xmpmeta>`
     stream and synthetic metadata canary in 100% plaintext raw bytes even under AES-256!
  3. User-password DRM stripping & Ghostscript's silent-zero-exit blank-page trap:
     - Even with distinct User and Owner passwords under AES-256 (`R=6`) + full owner
       restrictions, supplying ONLY the user password (`qpdf --password=<user> --decrypt`)
       strips 100% of owner restrictions (`File is not encrypted`).
     - Running default `gs -q -dNOPAUSE -dBATCH -sDEVICE=pdfwrite` on a user-password-locked
       AES-256 PDF with NO password exits `rc = 0` while silently writing a valid blank PDF
       with zero recovered content text; adding `-dPDFSTOPONERROR` fails closed (`rc != 0`).
  4. Encryption/decryption is NOT a redaction sanitizer: decrypting owner-only AES-256 PDFs
     with `qpdf --decrypt` preserves 100% of hidden redaction leaks (`/CropBox` margin text,
     unflattened `/AcroForm` values, and black-rectangle overlays), while `gs -sDEVICE=pdfwrite`
     removes `/CropBox` margins and `/AcroForm` fields yet still leaks black-box overlays.

Usage:
  python3 scripts/run_pdf_encryption_hygiene_study.py
  python3 scripts/run_pdf_encryption_hygiene_study.py --no-write
  python3 scripts/run_pdf_encryption_hygiene_study.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "corpus"
FIXTURES_JSONL = ROOT / "data" / "fixtures.jsonl"
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "pdf-encryption-hygiene-study.json"
OUT_MD_PATH = RESULTS_DIR / "PDF-ENCRYPTION-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase6_pdf_encryption_hygiene"
REQUIRED_ENV_KEYS = ("python", "qpdf", "gs", "pdfinfo", "pdftotext")

SYNTH_USER_PASS = "SynthUserPass!2026"
SYNTH_OWNER_PASS = "SynthOwnerPass!2026"

EXPECTED_TOTAL_SCENARIOS = 12
EXPECTED_GROUP_COUNTS = {
    "owner_only_drm_bypass": 4,
    "user_password_and_cleartext_metadata": 4,
    "user_drm_strip_and_gs_silent_trap": 2,
    "decryption_redaction_hygiene": 2,
}

EXPECTED_SCENARIO_IDS = frozenset({
    "P6-OWNER-RC4-40",
    "P6-OWNER-RC4-128",
    "P6-OWNER-AES-128",
    "P6-OWNER-AES-256",
    "P6-USER-AES-128-ENCMETA",
    "P6-USER-AES-256-ENCMETA",
    "P6-USER-AES-128-CLEARMETA",
    "P6-USER-AES-256-CLEARMETA",
    "P6-USER-AES-256-DRM-STRIP",
    "P6-GS-SILENT-BLANK-TRAP",
    "P6-DEC-HYGIENE-CROPBOX",
    "P6-DEC-HYGIENE-ACROFORM",
})

VALID_GROUPS = frozenset(EXPECTED_GROUP_COUNTS.keys())
VALID_CIPHERS = frozenset({"RC4-40", "RC4-128", "AES-128", "AES-256"})
VALID_REVISIONS = frozenset({2, 3, 4, 6})
VALID_PASSWORD_MODES = frozenset({"owner_only", "user_and_owner"})
VALID_OUTCOMES = frozenset({
    "owner_drm_stripped_nopw",
    "user_locked_metadata_encrypted",
    "user_locked_xmp_plaintext_exposed",
    "user_password_stripped_owner_drm",
    "gs_silent_blank_trapped_stop_on_error_blocked",
    "qpdf_leaked_gs_removed_hidden_data",
    "unexpected",
})

# Tuple fields:
# (
#   0: id,
#   1: group,
#   2: source_fixture_id,
#   3: cipher_label,              # RC4-40 | RC4-128 | AES-128 | AES-256
#   4: expected_r,                # 2 | 3 | 4 | 6
#   5: password_mode,             # owner_only | user_and_owner
#   6: cleartext_metadata,        # bool
#   7: restrict_permissions,      # bool
#   8: canary_marker,             # str
#   9: visible_marker,            # str
#  10: expected_outcome,          # str in VALID_OUTCOMES
#  11: description,               # str
# )
SCENARIO_SPECS = (
    # --- Group A: Owner-Only Permission Bypass Across All 4 ISO 32000 Revisions (4) ---
    (
        "P6-OWNER-RC4-40",
        "owner_only_drm_bypass",
        "PDF-02",
        "RC4-40",
        2,
        "owner_only",
        False,
        True,
        "SYNTH-CANARY-OVERLAY-9942",
        "Public Summary Line",
        "owner_drm_stripped_nopw",
        "Owner-only 40-bit RC4 (`R=2`) with `extract=n`/`modify=n`/`print=n`/`annotate=n`: `qpdf --decrypt` strips all restrictions with zero password and recovers the fake-redaction canary.",
    ),
    (
        "P6-OWNER-RC4-128",
        "owner_only_drm_bypass",
        "PDF-02",
        "RC4-128",
        3,
        "owner_only",
        False,
        True,
        "SYNTH-CANARY-OVERLAY-9942",
        "Public Summary Line",
        "owner_drm_stripped_nopw",
        "Owner-only 128-bit RC4 (`R=3`) with `extract=n`/`modify=none`/`print=none`: `qpdf --decrypt` strips all restrictions with zero password and recovers the fake-redaction canary.",
    ),
    (
        "P6-OWNER-AES-128",
        "owner_only_drm_bypass",
        "PDF-02",
        "AES-128",
        4,
        "owner_only",
        False,
        True,
        "SYNTH-CANARY-OVERLAY-9942",
        "Public Summary Line",
        "owner_drm_stripped_nopw",
        "Owner-only 128-bit AES (`R=4`) with `extract=n`/`modify=none`/`print=none`: `qpdf --decrypt` strips all restrictions with zero password and recovers the fake-redaction canary.",
    ),
    (
        "P6-OWNER-AES-256",
        "owner_only_drm_bypass",
        "PDF-02",
        "AES-256",
        6,
        "owner_only",
        False,
        True,
        "SYNTH-CANARY-OVERLAY-9942",
        "Public Summary Line",
        "owner_drm_stripped_nopw",
        "Owner-only 256-bit AES (`R=6`) with `extract=n`/`modify=none`/`print=none`: both `qpdf --decrypt` and `gs pdfwrite` strip DRM with zero password and still leak the black-box overlay canary.",
    ),
    # --- Group B: User-Password Confidentiality vs. --cleartext-metadata XMP Exposure (4) ---
    (
        "P6-USER-AES-128-ENCMETA",
        "user_password_and_cleartext_metadata",
        "PDF-06",
        "AES-128",
        4,
        "user_and_owner",
        False,
        False,
        "SYNTH-CANARY-AUTHOR-8821",
        "Clean visible text with hidden metadata token.",
        "user_locked_metadata_encrypted",
        "User-locked AES-128 (`R=4`) with default `EncryptMetadata=true`: blocks passwordless CLI access and hides both XMP and `/Info` metadata from raw byte scans.",
    ),
    (
        "P6-USER-AES-256-ENCMETA",
        "user_password_and_cleartext_metadata",
        "PDF-06",
        "AES-256",
        6,
        "user_and_owner",
        False,
        False,
        "SYNTH-CANARY-AUTHOR-8821",
        "Clean visible text with hidden metadata token.",
        "user_locked_metadata_encrypted",
        "User-locked AES-256 (`R=6`) with default `EncryptMetadata=true`: blocks passwordless CLI access and hides both XMP and `/Info` metadata from raw byte scans.",
    ),
    (
        "P6-USER-AES-128-CLEARMETA",
        "user_password_and_cleartext_metadata",
        "PDF-06",
        "AES-128",
        4,
        "user_and_owner",
        True,
        False,
        "SYNTH-CANARY-AUTHOR-8821",
        "Clean visible text with hidden metadata token.",
        "user_locked_xmp_plaintext_exposed",
        "User-locked AES-128 (`R=4`) with `--cleartext-metadata`: blocks passwordless CLI tools, yet exposes `<x:xmpmeta>` and metadata canary in raw plaintext bytes.",
    ),
    (
        "P6-USER-AES-256-CLEARMETA",
        "user_password_and_cleartext_metadata",
        "PDF-06",
        "AES-256",
        6,
        "user_and_owner",
        True,
        False,
        "SYNTH-CANARY-AUTHOR-8821",
        "Clean visible text with hidden metadata token.",
        "user_locked_xmp_plaintext_exposed",
        "User-locked AES-256 (`R=6`) with `--cleartext-metadata`: blocks passwordless CLI tools, yet exposes `<x:xmpmeta>` and metadata canary in raw plaintext bytes even under 256-bit AES.",
    ),
    # --- Group C: User-Password DRM Stripping & Ghostscript Silent Blank-Page Trap (2) ---
    (
        "P6-USER-AES-256-DRM-STRIP",
        "user_drm_strip_and_gs_silent_trap",
        "PDF-02",
        "AES-256",
        6,
        "user_and_owner",
        False,
        True,
        "SYNTH-CANARY-OVERLAY-9942",
        "Public Summary Line",
        "user_password_stripped_owner_drm",
        "User+owner AES-256 (`R=6`) with `extract=n`/`modify=none`/`print=none`: blocked without password, yet supplying ONLY the user password strips 100% of owner DRM via `qpdf --decrypt`.",
    ),
    (
        "P6-GS-SILENT-BLANK-TRAP",
        "user_drm_strip_and_gs_silent_trap",
        "PDF-06",
        "AES-256",
        6,
        "user_and_owner",
        False,
        False,
        "SYNTH-CANARY-AUTHOR-8821",
        "Clean visible text with hidden metadata token.",
        "gs_silent_blank_trapped_stop_on_error_blocked",
        "User-locked AES-256 (`R=6`): default `gs pdfwrite` with no password exits `0` while silently emitting a blank PDF (`0` recovered text); `-dPDFSTOPONERROR` fails closed (`rc != 0`).",
    ),
    # --- Group D: Encryption/Decryption Is NOT a Redaction Sanitizer (2) ---
    (
        "P6-DEC-HYGIENE-CROPBOX",
        "decryption_redaction_hygiene",
        "PDF-01",
        "AES-256",
        6,
        "owner_only",
        False,
        True,
        "SYNTH-CANARY-CROPBOX-7319",
        "Visible cropped body text.",
        "qpdf_leaked_gs_removed_hidden_data",
        "Owner-only AES-256 on `/CropBox` hidden-margin trap (`PDF-01`): `qpdf --decrypt` (no password) strips DRM and preserves the cropped canary, whereas `gs pdfwrite` strips DRM and drops cropped-margin text.",
    ),
    (
        "P6-DEC-HYGIENE-ACROFORM",
        "decryption_redaction_hygiene",
        "PDF-04",
        "AES-256",
        6,
        "owner_only",
        False,
        True,
        "SYNTH-CANARY-FORMVALUE-4410",
        "Interactive Form Fixture - Unflattened",
        "qpdf_leaked_gs_removed_hidden_data",
        "Owner-only AES-256 on unflattened `/AcroForm` (`PDF-04`): `qpdf --decrypt` (no password) strips DRM and preserves the form canary, whereas `gs pdfwrite` strips DRM and removes the `/AcroForm` canary.",
    ),
)

ROOT_KEYS = frozenset({"schema_version", "study", "environment", "scenarios", "summary"})
SCENARIO_KEYS = frozenset({
    "id",
    "group",
    "source_fixture_id",
    "cipher_label",
    "expected_r",
    "password_mode",
    "cleartext_metadata",
    "restrict_permissions",
    "canary_marker",
    "visible_marker",
    "description",
    "input_bytes",
    "input_sha256",
    "input_precheck_ok",
    "metrics",
    "expected_outcome",
    "observed_outcome",
    "outcome_ok",
    "scenario_passed",
})
METRICS_KEYS = frozenset({
    "encrypted_bytes",
    "encrypted_qpdf_is_encrypted",
    "observed_r",
    "extract_restricted",
    "print_restricted",
    "modify_restricted",
    "raw_xmp_plaintext_exposed",
    "raw_canary_plaintext_exposed",
    "raw_encrypt_metadata_false_flag",
    "pdfinfo_nopw_rc",
    "pdftotext_nopw_rc",
    "qpdf_decrypt_nopw_rc",
    "qpdf_decrypt_nopw_still_encrypted",
    "qpdf_decrypt_nopw_canary_recovered",
    "qpdf_decrypt_nopw_visible_preserved",
    "qpdf_decrypt_upw_rc",
    "qpdf_decrypt_upw_still_encrypted",
    "qpdf_decrypt_upw_canary_recovered",
    "qpdf_decrypt_upw_visible_preserved",
    "gs_nopw_rc",
    "gs_nopw_output_exists",
    "gs_nopw_still_encrypted",
    "gs_nopw_visible_preserved",
    "gs_nopw_canary_recovered",
    "gs_stop_on_error_nopw_rc",
    "gs_upw_rc",
    "gs_upw_visible_preserved",
})

SUMMARY_KEYS = frozenset({
    "expected_total_scenarios",
    "total_scenarios",
    "ids_exact",
    "input_precheck_ok_count",
    "scenarios_passed",
    "owner_drm_scenarios",
    "owner_drm_stripped_nopw_count",
    "user_encmeta_scenarios",
    "user_encmeta_zero_plaintext_count",
    "user_clearmeta_scenarios",
    "user_clearmeta_xmp_exposed_count",
    "user_password_stripped_owner_drm_verified",
    "gs_silent_blank_trap_verified",
    "decryption_hygiene_scenarios",
    "qpdf_decrypt_preserved_hidden_leak_count",
    "gs_decrypt_removed_crop_or_form_count",
    "gs_decrypt_still_leaked_blackbox_overlay",
    "verification_passed",
})

R_LINE_RE = re.compile(r"^R\s*=\s*(\d+)\s*$")


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_bool(value: object) -> bool:
    return isinstance(value, bool)


def _is_clean_single_line_str(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value == value.strip()
        and "\n" not in value
        and "\r" not in value
    )


def _strict_json_equal(a: object, b: object) -> bool:
    """Deep equality rejecting Python bool/int/float cross-type coercion."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_json_equal(x, y) for x, y in zip(a, b))
    return a == b


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fold_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _load_verified_pdf_corpus(
    corpus_dir: Path = CORPUS_DIR,
    fixtures_jsonl: Path = FIXTURES_JSONL,
) -> dict[str, bytes]:
    """Load archived PDF corpus files while verifying sizes and SHA-256 against fixtures.jsonl."""
    blobs: dict[str, bytes] = {}
    for line in fixtures_jsonl.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        cid = rec["id"]
        if not cid.startswith("PDF-"):
            continue
        fp = corpus_dir / rec["filename"]
        if not fp.is_file():
            raise FileNotFoundError(f"Archived PDF fixture missing: {fp}")
        raw = fp.read_bytes()
        if len(raw) != rec["bytes"] or _sha256_bytes(raw) != rec["sha256"]:
            raise ValueError(
                f"Archived PDF fixture {cid} ({fp.name}) bytes/sha256 drifted from {fixtures_jsonl.name}."
            )
        blobs[cid] = raw
    return blobs


def _require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"Required CLI tool not found on PATH: {name}")
    return path


def _run_cmd(cmd: list[str], timeout: int = 45) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, capture_output=True, timeout=timeout)


def _collect_environment() -> dict[str, str]:
    qpdf_bin = _require_tool("qpdf")
    gs_bin = _require_tool("gs")
    pdfinfo_bin = _require_tool("pdfinfo")
    pdftotext_bin = _require_tool("pdftotext")

    qpdf_out = _run_cmd([qpdf_bin, "--version"]).stdout.decode("utf-8", errors="replace").strip().splitlines()
    gs_out = _run_cmd([gs_bin, "--version"]).stdout.decode("utf-8", errors="replace").strip().splitlines()
    pi_proc = _run_cmd([pdfinfo_bin, "-v"])
    pi_text = (pi_proc.stderr or pi_proc.stdout).decode("utf-8", errors="replace").strip().splitlines()
    pt_proc = _run_cmd([pdftotext_bin, "-v"])
    pt_text = (pt_proc.stderr or pt_proc.stdout).decode("utf-8", errors="replace").strip().splitlines()

    return {
        "python": f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "qpdf": _fold_ws(qpdf_out[0]) if qpdf_out else "qpdf",
        "gs": f"Ghostscript {_fold_ws(gs_out[0])}" if gs_out else "Ghostscript",
        "pdfinfo": _fold_ws(pi_text[0]) if pi_text else "pdfinfo",
        "pdftotext": _fold_ws(pt_text[0]) if pt_text else "pdftotext",
    }


def _parse_qpdf_show_encryption(stdout_text: str) -> dict[str, object]:
    """Parse `qpdf --show-encryption` output deterministically across qpdf 11.x and 12.x."""
    observed_r: int | None = None
    extract_restricted = False
    print_low_restricted = False
    print_high_restricted = False
    modify_restricted = False
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        m = R_LINE_RE.match(line)
        if m:
            observed_r = int(m.group(1))
        elif line == "extract for any purpose: not allowed":
            extract_restricted = True
        elif line == "print low resolution: not allowed":
            print_low_restricted = True
        elif line == "print high resolution: not allowed":
            print_high_restricted = True
        elif line == "modify anything: not allowed":
            modify_restricted = True
    return {
        "observed_r": observed_r,
        "extract_restricted": extract_restricted,
        "print_restricted": print_low_restricted and print_high_restricted,
        "modify_restricted": modify_restricted,
    }


def _build_qpdf_encrypt_cmd(
    qpdf_bin: str,
    src_path: Path,
    out_path: Path,
    cipher_label: str,
    password_mode: str,
    cleartext_metadata: bool,
    restrict_permissions: bool,
) -> list[str]:
    user_pw = "" if password_mode == "owner_only" else SYNTH_USER_PASS
    owner_pw = SYNTH_OWNER_PASS
    cmd: list[str] = [qpdf_bin]
    if cipher_label in ("RC4-40", "RC4-128"):
        cmd.append("--allow-weak-crypto")

    if cipher_label == "RC4-40":
        bits = "40"
        enc_opts: list[str] = []
        if restrict_permissions:
            enc_opts.extend(["--extract=n", "--modify=n", "--print=n", "--annotate=n"])
    elif cipher_label == "RC4-128":
        bits = "128"
        enc_opts = ["--use-aes=n"]
        if restrict_permissions:
            enc_opts.extend(["--extract=n", "--accessibility=n", "--modify=none", "--print=none"])
    elif cipher_label == "AES-128":
        bits = "128"
        enc_opts = ["--use-aes=y"]
        if restrict_permissions:
            enc_opts.extend(["--extract=n", "--modify=none", "--print=none"])
        if cleartext_metadata:
            enc_opts.append("--cleartext-metadata")
    elif cipher_label == "AES-256":
        bits = "256"
        enc_opts = []
        if restrict_permissions:
            enc_opts.extend(["--extract=n", "--modify=none", "--print=none"])
        if cleartext_metadata:
            enc_opts.append("--cleartext-metadata")
    else:
        raise ValueError(f"Unsupported cipher_label: {cipher_label!r}")

    cmd.extend(["--encrypt", user_pw, owner_pw, bits, *enc_opts, "--", str(src_path), str(out_path)])
    return cmd


def _pdf_has_marker_via_cli(
    pdf_path: Path,
    marker: str,
    qpdf_bin: str,
    pdfinfo_bin: str,
    pdftotext_bin: str,
) -> bool:
    """Check whether a decrypted/unencrypted PDF exposes marker in raw bytes, qpdf-decompressed streams, pdftotext, pdfinfo, or pdfinfo -meta."""
    if not pdf_path.is_file():
        return False
    marker_folded = _fold_ws(marker)
    marker_bytes = marker.encode("utf-8")
    if marker_bytes in pdf_path.read_bytes():
        return True
    uncomp_path = pdf_path.with_name(f"{pdf_path.stem}.uncomp.pdf")
    try:
        uncomp_proc = _run_cmd(
            [qpdf_bin, "--stream-data=uncompress", "--object-streams=disable", str(pdf_path), str(uncomp_path)]
        )
        if uncomp_proc.returncode in (0, 3) and uncomp_path.is_file() and marker_bytes in uncomp_path.read_bytes():
            return True
    finally:
        uncomp_path.unlink(missing_ok=True)
    pt = _run_cmd([pdftotext_bin, str(pdf_path), "-"])
    if pt.returncode == 0 and marker_folded in _fold_ws(pt.stdout.decode("utf-8", errors="replace")):
        return True
    pi = _run_cmd([pdfinfo_bin, str(pdf_path)])
    if pi.returncode == 0 and marker_folded in _fold_ws(pi.stdout.decode("utf-8", errors="replace")):
        return True
    pim = _run_cmd([pdfinfo_bin, "-meta", str(pdf_path)])
    if pim.returncode == 0 and marker_folded in _fold_ws(pim.stdout.decode("utf-8", errors="replace")):
        return True
    return False


def _pdf_has_visible_text(pdf_path: Path, visible_marker: str, pdftotext_bin: str) -> bool:
    if not pdf_path.is_file():
        return False
    pt = _run_cmd([pdftotext_bin, str(pdf_path), "-"])
    if pt.returncode != 0:
        return False
    return _fold_ws(visible_marker) in _fold_ws(pt.stdout.decode("utf-8", errors="replace"))


def _is_qpdf_encrypted(qpdf_bin: str, pdf_path: Path) -> bool:
    """Return True if qpdf --is-encrypted exits 0; False if exit 2; raise on unexpected error."""
    proc = _run_cmd([qpdf_bin, "--is-encrypted", str(pdf_path)])
    if proc.returncode == 0:
        return True
    if proc.returncode == 2:
        return False
    raise RuntimeError(f"Unexpected qpdf --is-encrypted rc={proc.returncode} on {pdf_path.name}")


def classify_scenario_outcome(
    group: str,
    scenario_id: str,
    expected_r: int,
    cleartext_metadata: bool,
    restrict_permissions: bool,
    metrics: dict,
) -> str:
    """Deterministically classify a Phase 6 scenario purely from observed CLI metrics."""
    if not metrics["encrypted_qpdf_is_encrypted"] or metrics["observed_r"] != expected_r:
        return "unexpected"

    # Bidirectional permission-flag verification: restricted scenarios must restrict all three;
    # unrestricted scenarios must leave all three unrestricted.
    if restrict_permissions:
        perms_set_ok = (
            metrics["extract_restricted"] is True
            and metrics["print_restricted"] is True
            and metrics["modify_restricted"] is True
        )
    else:
        perms_set_ok = (
            metrics["extract_restricted"] is False
            and metrics["print_restricted"] is False
            and metrics["modify_restricted"] is False
        )
    if not perms_set_ok:
        return "unexpected"

    # Raw metadata-exposure flags must match cleartext_metadata across all scenarios.
    if cleartext_metadata:
        raw_meta_consistent = (
            metrics["raw_xmp_plaintext_exposed"] is True
            and metrics["raw_canary_plaintext_exposed"] is True
            and metrics["raw_encrypt_metadata_false_flag"] is True
        )
    else:
        raw_meta_consistent = (
            metrics["raw_xmp_plaintext_exposed"] is False
            and metrics["raw_canary_plaintext_exposed"] is False
            and metrics["raw_encrypt_metadata_false_flag"] is False
        )
    if not raw_meta_consistent:
        return "unexpected"

    if group == "owner_only_drm_bypass":
        if (
            metrics["pdfinfo_nopw_rc"] == 0
            and metrics["qpdf_decrypt_nopw_rc"] == 0
            and metrics["qpdf_decrypt_nopw_still_encrypted"] is False
            and metrics["qpdf_decrypt_nopw_canary_recovered"] is True
            and metrics["qpdf_decrypt_nopw_visible_preserved"] is True
            and metrics["gs_nopw_rc"] == 0
            and metrics["gs_nopw_output_exists"] is True
            and metrics["gs_nopw_still_encrypted"] is False
            and metrics["gs_nopw_visible_preserved"] is True
            and metrics["gs_nopw_canary_recovered"] is True
        ):
            return "owner_drm_stripped_nopw"
        return "unexpected"

    if group == "decryption_redaction_hygiene":
        if (
            metrics["pdfinfo_nopw_rc"] == 0
            and metrics["qpdf_decrypt_nopw_rc"] == 0
            and metrics["qpdf_decrypt_nopw_still_encrypted"] is False
            and metrics["qpdf_decrypt_nopw_canary_recovered"] is True
            and metrics["qpdf_decrypt_nopw_visible_preserved"] is True
            and metrics["gs_nopw_rc"] == 0
            and metrics["gs_nopw_output_exists"] is True
            and metrics["gs_nopw_still_encrypted"] is False
            and metrics["gs_nopw_visible_preserved"] is True
            and metrics["gs_nopw_canary_recovered"] is False
        ):
            return "qpdf_leaked_gs_removed_hidden_data"
        return "unexpected"

    # All remaining scenarios are user_and_owner: enforce full passwordless confidentiality
    # AND user-password unlock parity across qpdf, Poppler, and Ghostscript.
    user_locked_and_unlocked_ok = (
        metrics["pdfinfo_nopw_rc"] != 0
        and metrics["pdftotext_nopw_rc"] != 0
        and metrics["qpdf_decrypt_nopw_rc"] != 0
        and metrics["qpdf_decrypt_upw_rc"] == 0
        and metrics["qpdf_decrypt_upw_still_encrypted"] is False
        and metrics["qpdf_decrypt_upw_canary_recovered"] is True
        and metrics["qpdf_decrypt_upw_visible_preserved"] is True
        and metrics["gs_nopw_visible_preserved"] is False
        and metrics["gs_nopw_canary_recovered"] is False
        and metrics["gs_stop_on_error_nopw_rc"] != 0
        and metrics["gs_upw_rc"] == 0
        and metrics["gs_upw_visible_preserved"] is True
    )
    if not user_locked_and_unlocked_ok:
        return "unexpected"

    if group == "user_password_and_cleartext_metadata":
        return "user_locked_xmp_plaintext_exposed" if cleartext_metadata else "user_locked_metadata_encrypted"

    if scenario_id == "P6-USER-AES-256-DRM-STRIP":
        return "user_password_stripped_owner_drm"

    if scenario_id == "P6-GS-SILENT-BLANK-TRAP":
        if (
            metrics["gs_nopw_rc"] == 0
            and metrics["gs_nopw_output_exists"] is True
            and metrics["gs_nopw_still_encrypted"] is False
        ):
            return "gs_silent_blank_trapped_stop_on_error_blocked"
        return "unexpected"

    return "unexpected"


def _scenario_internally_passes(sc: dict) -> bool:
    recomputed = classify_scenario_outcome(
        sc["group"],
        sc["id"],
        sc["expected_r"],
        sc["cleartext_metadata"],
        sc["restrict_permissions"],
        sc["metrics"],
    )
    return (
        sc["input_precheck_ok"] is True
        and sc["observed_outcome"] == recomputed
        and sc["outcome_ok"] is (recomputed == sc["expected_outcome"])
        and sc["outcome_ok"] is True
        and sc["scenario_passed"] is True
    )


def evaluate_study_summary(scenarios: list[dict], environment: dict[str, str]) -> dict:
    """Recompute all aggregate study counters and causal invariants from raw scenario records."""
    by_id = {sc["id"]: sc for sc in scenarios}
    canonical_ids = [spec[0] for spec in SCENARIO_SPECS]
    ids_exact = [sc["id"] for sc in scenarios] == canonical_ids

    input_precheck_ok_count = sum(1 for sc in scenarios if sc["input_precheck_ok"] is True)
    scenarios_passed = sum(1 for sc in scenarios if _scenario_internally_passes(sc))

    def _obs(sc: dict) -> str:
        return classify_scenario_outcome(
            sc["group"],
            sc["id"],
            sc["expected_r"],
            sc["cleartext_metadata"],
            sc["restrict_permissions"],
            sc["metrics"],
        )

    owner_group = [sc for sc in scenarios if sc["group"] == "owner_only_drm_bypass"]
    owner_drm_stripped_nopw_count = sum(
        1 for sc in owner_group if _scenario_internally_passes(sc) and _obs(sc) == "owner_drm_stripped_nopw"
    )

    user_encmeta_group = [
        sc
        for sc in scenarios
        if sc["group"] == "user_password_and_cleartext_metadata" and sc["cleartext_metadata"] is False
    ]
    user_encmeta_zero_plaintext_count = sum(
        1 for sc in user_encmeta_group if _scenario_internally_passes(sc) and _obs(sc) == "user_locked_metadata_encrypted"
    )

    user_clearmeta_group = [
        sc
        for sc in scenarios
        if sc["group"] == "user_password_and_cleartext_metadata" and sc["cleartext_metadata"] is True
    ]
    user_clearmeta_xmp_exposed_count = sum(
        1
        for sc in user_clearmeta_group
        if _scenario_internally_passes(sc) and _obs(sc) == "user_locked_xmp_plaintext_exposed"
    )

    sc_user_drm = by_id.get("P6-USER-AES-256-DRM-STRIP")
    user_password_stripped_owner_drm_verified = (
        sc_user_drm is not None
        and _scenario_internally_passes(sc_user_drm)
        and _obs(sc_user_drm) == "user_password_stripped_owner_drm"
    )

    sc_gs_trap = by_id.get("P6-GS-SILENT-BLANK-TRAP")
    gs_silent_blank_trap_verified = (
        sc_gs_trap is not None
        and _scenario_internally_passes(sc_gs_trap)
        and _obs(sc_gs_trap) == "gs_silent_blank_trapped_stop_on_error_blocked"
    )

    hygiene_group = [sc for sc in scenarios if sc["group"] == "decryption_redaction_hygiene"]
    qpdf_decrypt_preserved_hidden_leak_count = sum(
        1
        for sc in hygiene_group
        if sc["input_precheck_ok"] is True
        and sc["metrics"]["encrypted_qpdf_is_encrypted"] is True
        and sc["metrics"]["observed_r"] == sc["expected_r"]
        and sc["metrics"]["qpdf_decrypt_nopw_rc"] == 0
        and sc["metrics"]["qpdf_decrypt_nopw_still_encrypted"] is False
        and sc["metrics"]["qpdf_decrypt_nopw_canary_recovered"] is True
    )
    gs_decrypt_removed_crop_or_form_count = sum(
        1
        for sc in hygiene_group
        if sc["input_precheck_ok"] is True
        and sc["metrics"]["encrypted_qpdf_is_encrypted"] is True
        and sc["metrics"]["observed_r"] == sc["expected_r"]
        and sc["metrics"]["gs_nopw_rc"] == 0
        and sc["metrics"]["gs_nopw_output_exists"] is True
        and sc["metrics"]["gs_nopw_still_encrypted"] is False
        and sc["metrics"]["gs_nopw_visible_preserved"] is True
        and sc["metrics"]["gs_nopw_canary_recovered"] is False
    )

    sc_owner_256 = by_id.get("P6-OWNER-AES-256")
    gs_decrypt_still_leaked_blackbox_overlay = (
        sc_owner_256 is not None
        and sc_owner_256["input_precheck_ok"] is True
        and sc_owner_256["metrics"]["encrypted_qpdf_is_encrypted"] is True
        and sc_owner_256["metrics"]["observed_r"] == sc_owner_256["expected_r"]
        and sc_owner_256["metrics"]["gs_nopw_rc"] == 0
        and sc_owner_256["metrics"]["gs_nopw_output_exists"] is True
        and sc_owner_256["metrics"]["gs_nopw_still_encrypted"] is False
        and sc_owner_256["metrics"]["gs_nopw_visible_preserved"] is True
        and sc_owner_256["metrics"]["gs_nopw_canary_recovered"] is True
    )

    verification_passed = (
        ids_exact
        and len(scenarios) == EXPECTED_TOTAL_SCENARIOS
        and input_precheck_ok_count == EXPECTED_TOTAL_SCENARIOS
        and scenarios_passed == EXPECTED_TOTAL_SCENARIOS
        and len(owner_group) == EXPECTED_GROUP_COUNTS["owner_only_drm_bypass"]
        and owner_drm_stripped_nopw_count == len(owner_group)
        and len(user_encmeta_group) == 2
        and user_encmeta_zero_plaintext_count == 2
        and len(user_clearmeta_group) == 2
        and user_clearmeta_xmp_exposed_count == 2
        and user_password_stripped_owner_drm_verified
        and gs_silent_blank_trap_verified
        and len(hygiene_group) == EXPECTED_GROUP_COUNTS["decryption_redaction_hygiene"]
        and qpdf_decrypt_preserved_hidden_leak_count == len(hygiene_group)
        and gs_decrypt_removed_crop_or_form_count == len(hygiene_group)
        and gs_decrypt_still_leaked_blackbox_overlay
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "study": STUDY_NAME,
        "environment": environment,
        "scenarios": scenarios,
        "summary": {
            "expected_total_scenarios": EXPECTED_TOTAL_SCENARIOS,
            "total_scenarios": len(scenarios),
            "ids_exact": ids_exact,
            "input_precheck_ok_count": input_precheck_ok_count,
            "scenarios_passed": scenarios_passed,
            "owner_drm_scenarios": len(owner_group),
            "owner_drm_stripped_nopw_count": owner_drm_stripped_nopw_count,
            "user_encmeta_scenarios": len(user_encmeta_group),
            "user_encmeta_zero_plaintext_count": user_encmeta_zero_plaintext_count,
            "user_clearmeta_scenarios": len(user_clearmeta_group),
            "user_clearmeta_xmp_exposed_count": user_clearmeta_xmp_exposed_count,
            "user_password_stripped_owner_drm_verified": user_password_stripped_owner_drm_verified,
            "gs_silent_blank_trap_verified": gs_silent_blank_trap_verified,
            "decryption_hygiene_scenarios": len(hygiene_group),
            "qpdf_decrypt_preserved_hidden_leak_count": qpdf_decrypt_preserved_hidden_leak_count,
            "gs_decrypt_removed_crop_or_form_count": gs_decrypt_removed_crop_or_form_count,
            "gs_decrypt_still_leaked_blackbox_overlay": gs_decrypt_still_leaked_blackbox_overlay,
            "verification_passed": verification_passed,
        },
    }


def run_pdf_encryption_hygiene_study(write_reports: bool = True) -> dict:
    """Execute live local qpdf/pdfinfo/pdftotext/gs measurements across all 12 scenarios."""
    environment = _collect_environment()
    qpdf_bin = _require_tool("qpdf")
    gs_bin = _require_tool("gs")
    pdfinfo_bin = _require_tool("pdfinfo")
    pdftotext_bin = _require_tool("pdftotext")

    corpus_blobs = _load_verified_pdf_corpus()
    spec_ids = frozenset(spec[0] for spec in SCENARIO_SPECS)
    if spec_ids != EXPECTED_SCENARIO_IDS:
        raise RuntimeError("SCENARIO_SPECS IDs drifted from EXPECTED_SCENARIO_IDS.")

    scenarios: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="sophon-p6-enc-") as td:
        td_path = Path(td)

        for spec in SCENARIO_SPECS:
            (
                sid,
                group,
                src_id,
                cipher_label,
                expected_r,
                password_mode,
                cleartext_metadata,
                restrict_permissions,
                canary_marker,
                visible_marker,
                expected_outcome,
                description,
            ) = spec

            raw_in = corpus_blobs[src_id]
            src_path = td_path / f"{sid}_src.pdf"
            src_path.write_bytes(raw_in)

            # Input baseline pre-check: source PDF is unencrypted, contains canary + visible text
            input_precheck_ok = (
                (not _is_qpdf_encrypted(qpdf_bin, src_path))
                and _pdf_has_marker_via_cli(src_path, canary_marker, qpdf_bin, pdfinfo_bin, pdftotext_bin)
                and _pdf_has_visible_text(src_path, visible_marker, pdftotext_bin)
            )

            enc_path = td_path / f"{sid}_enc.pdf"
            enc_cmd = _build_qpdf_encrypt_cmd(
                qpdf_bin,
                src_path,
                enc_path,
                cipher_label,
                password_mode,
                cleartext_metadata,
                restrict_permissions,
            )
            enc_proc = _run_cmd(enc_cmd)
            if enc_proc.returncode != 0 or not enc_path.is_file():
                raise RuntimeError(
                    f"qpdf encrypt failed for {sid} (rc={enc_proc.returncode}): "
                    f"{enc_proc.stderr.decode('utf-8', errors='replace').strip()}"
                )

            enc_bytes = enc_path.read_bytes()
            enc_is_encrypted = _is_qpdf_encrypted(qpdf_bin, enc_path)
            se_proc = _run_cmd([qpdf_bin, "--show-encryption", str(enc_path)])
            se_info = _parse_qpdf_show_encryption(se_proc.stdout.decode("utf-8", errors="replace"))

            raw_xmp_exposed = b"<x:xmpmeta" in enc_bytes
            raw_canary_exposed = canary_marker.encode("utf-8") in enc_bytes
            raw_enc_meta_false = bool(re.search(rb"/EncryptMetadata\s+false\b", enc_bytes))

            pi_nopw_rc = _run_cmd([pdfinfo_bin, str(enc_path)]).returncode
            pt_nopw_rc = _run_cmd([pdftotext_bin, str(enc_path), "-"]).returncode

            # qpdf --decrypt WITHOUT password
            dec_nopw_path = td_path / f"{sid}_dec_nopw.pdf"
            qd_nopw_rc = _run_cmd([qpdf_bin, "--decrypt", str(enc_path), str(dec_nopw_path)]).returncode
            if qd_nopw_rc == 0 and dec_nopw_path.is_file():
                qd_nopw_still_enc: bool | None = _is_qpdf_encrypted(qpdf_bin, dec_nopw_path)
                qd_nopw_canary: bool | None = _pdf_has_marker_via_cli(
                    dec_nopw_path, canary_marker, qpdf_bin, pdfinfo_bin, pdftotext_bin
                )
                qd_nopw_visible: bool | None = _pdf_has_visible_text(dec_nopw_path, visible_marker, pdftotext_bin)
            else:
                qd_nopw_still_enc = None
                qd_nopw_canary = None
                qd_nopw_visible = None

            # qpdf --password=<user> --decrypt (for user_and_owner scenarios)
            if password_mode == "user_and_owner":
                dec_upw_path = td_path / f"{sid}_dec_upw.pdf"
                qd_upw_rc: int | None = _run_cmd(
                    [qpdf_bin, f"--password={SYNTH_USER_PASS}", "--decrypt", str(enc_path), str(dec_upw_path)]
                ).returncode
                if qd_upw_rc == 0 and dec_upw_path.is_file():
                    qd_upw_still_enc: bool | None = _is_qpdf_encrypted(qpdf_bin, dec_upw_path)
                    qd_upw_canary: bool | None = _pdf_has_marker_via_cli(
                        dec_upw_path, canary_marker, qpdf_bin, pdfinfo_bin, pdftotext_bin
                    )
                    qd_upw_visible: bool | None = _pdf_has_visible_text(dec_upw_path, visible_marker, pdftotext_bin)
                else:
                    qd_upw_still_enc = None
                    qd_upw_canary = None
                    qd_upw_visible = None
            else:
                qd_upw_rc = None
                qd_upw_still_enc = None
                qd_upw_canary = None
                qd_upw_visible = None

            # Default gs pdfwrite WITHOUT password
            gs_nopw_path = td_path / f"{sid}_gs_nopw.pdf"
            gs_nopw_rc = _run_cmd([
                gs_bin,
                "-q",
                "-dNOPAUSE",
                "-dBATCH",
                "-sDEVICE=pdfwrite",
                f"-sOutputFile={gs_nopw_path}",
                str(enc_path),
            ]).returncode
            gs_nopw_exists = gs_nopw_path.is_file() and gs_nopw_path.stat().st_size > 0
            gs_nopw_still_enc: bool | None = (
                _is_qpdf_encrypted(qpdf_bin, gs_nopw_path) if gs_nopw_rc == 0 and gs_nopw_exists else None
            )
            gs_nopw_visible = (
                _pdf_has_visible_text(gs_nopw_path, visible_marker, pdftotext_bin)
                if gs_nopw_rc == 0 and gs_nopw_exists
                else False
            )
            gs_nopw_canary = (
                _pdf_has_marker_via_cli(gs_nopw_path, canary_marker, qpdf_bin, pdfinfo_bin, pdftotext_bin)
                if gs_nopw_rc == 0 and gs_nopw_exists
                else False
            )

            # gs -dPDFSTOPONERROR WITHOUT password + gs -sPDFPassword=<user> (for user_and_owner scenarios)
            if password_mode == "user_and_owner":
                gs_stop_path = td_path / f"{sid}_gs_stop.pdf"
                gs_stop_rc: int | None = _run_cmd([
                    gs_bin,
                    "-q",
                    "-dNOPAUSE",
                    "-dBATCH",
                    "-dPDFSTOPONERROR",
                    "-sDEVICE=pdfwrite",
                    f"-sOutputFile={gs_stop_path}",
                    str(enc_path),
                ]).returncode
                gs_upw_path = td_path / f"{sid}_gs_upw.pdf"
                gs_upw_rc: int | None = _run_cmd([
                    gs_bin,
                    "-q",
                    "-dNOPAUSE",
                    "-dBATCH",
                    "-dPDFSTOPONERROR",
                    f"-sPDFPassword={SYNTH_USER_PASS}",
                    "-sDEVICE=pdfwrite",
                    f"-sOutputFile={gs_upw_path}",
                    str(enc_path),
                ]).returncode
                gs_upw_visible: bool | None = (
                    _pdf_has_visible_text(gs_upw_path, visible_marker, pdftotext_bin)
                    if gs_upw_rc == 0 and gs_upw_path.is_file()
                    else False
                )
            else:
                gs_stop_rc = None
                gs_upw_rc = None
                gs_upw_visible = None

            metrics = {
                "encrypted_bytes": len(enc_bytes),
                "encrypted_qpdf_is_encrypted": enc_is_encrypted,
                "observed_r": se_info["observed_r"],
                "extract_restricted": se_info["extract_restricted"],
                "print_restricted": se_info["print_restricted"],
                "modify_restricted": se_info["modify_restricted"],
                "raw_xmp_plaintext_exposed": raw_xmp_exposed,
                "raw_canary_plaintext_exposed": raw_canary_exposed,
                "raw_encrypt_metadata_false_flag": raw_enc_meta_false,
                "pdfinfo_nopw_rc": pi_nopw_rc,
                "pdftotext_nopw_rc": pt_nopw_rc,
                "qpdf_decrypt_nopw_rc": qd_nopw_rc,
                "qpdf_decrypt_nopw_still_encrypted": qd_nopw_still_enc,
                "qpdf_decrypt_nopw_canary_recovered": qd_nopw_canary,
                "qpdf_decrypt_nopw_visible_preserved": qd_nopw_visible,
                "qpdf_decrypt_upw_rc": qd_upw_rc,
                "qpdf_decrypt_upw_still_encrypted": qd_upw_still_enc,
                "qpdf_decrypt_upw_canary_recovered": qd_upw_canary,
                "qpdf_decrypt_upw_visible_preserved": qd_upw_visible,
                "gs_nopw_rc": gs_nopw_rc,
                "gs_nopw_output_exists": gs_nopw_exists,
                "gs_nopw_still_encrypted": gs_nopw_still_enc,
                "gs_nopw_visible_preserved": gs_nopw_visible,
                "gs_nopw_canary_recovered": gs_nopw_canary,
                "gs_stop_on_error_nopw_rc": gs_stop_rc,
                "gs_upw_rc": gs_upw_rc,
                "gs_upw_visible_preserved": gs_upw_visible,
            }

            observed_outcome = classify_scenario_outcome(
                group, sid, expected_r, cleartext_metadata, restrict_permissions, metrics
            )
            outcome_ok = observed_outcome == expected_outcome
            scenario_passed = input_precheck_ok and outcome_ok

            scenarios.append({
                "id": sid,
                "group": group,
                "source_fixture_id": src_id,
                "cipher_label": cipher_label,
                "expected_r": expected_r,
                "password_mode": password_mode,
                "cleartext_metadata": cleartext_metadata,
                "restrict_permissions": restrict_permissions,
                "canary_marker": canary_marker,
                "visible_marker": visible_marker,
                "description": description,
                "input_bytes": len(raw_in),
                "input_sha256": _sha256_bytes(raw_in),
                "input_precheck_ok": input_precheck_ok,
                "metrics": metrics,
                "expected_outcome": expected_outcome,
                "observed_outcome": observed_outcome,
                "outcome_ok": outcome_ok,
                "scenario_passed": scenario_passed,
            })

    report = evaluate_study_summary(scenarios, environment)
    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_encryption_hygiene_markdown(report), encoding="utf-8")
    return report


def _md_escape(text: str) -> str:
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _md_code(text: str) -> str:
    safe = _md_escape(text)
    ticks = "`"
    while ticks in safe:
        ticks += "`"
    if safe.startswith("`") or safe.endswith("`"):
        return f"{ticks} {safe} {ticks}"
    return f"{ticks}{safe}{ticks}"


def _outcome_badge(outcome: str, passed: bool) -> str:
    labels = {
        "owner_drm_stripped_nopw": "**DRM STRIPPED (0 pw)**",
        "user_locked_metadata_encrypted": "Locked (`0` plaintext XMP)",
        "user_locked_xmp_plaintext_exposed": "**XMP PLAINTEXT LEAK**",
        "user_password_stripped_owner_drm": "**OWNER DRM STRIPPED (user pw)**",
        "gs_silent_blank_trapped_stop_on_error_blocked": "**GS SILENT `rc=0` BLANK** (`-dPDFSTOPONERROR` blocked)",
        "qpdf_leaked_gs_removed_hidden_data": "`qpdf` **LEAKED** · `gs` removed",
    }
    base = labels.get(outcome, f"**{_md_code(outcome)}**")
    return base if passed else f"{base} (**FAIL**)"


def _finding_cell(sc: dict) -> str:
    if _scenario_internally_passes(sc):
        return _md_escape(sc["description"])
    obs = classify_scenario_outcome(
        sc["group"],
        sc["id"],
        sc["expected_r"],
        sc["cleartext_metadata"],
        sc["restrict_permissions"],
        sc["metrics"],
    )
    return (
        f"**MISMATCH** (precheck={sc['input_precheck_ok']}, expected `{sc['expected_outcome']}`, "
        f"observed `{obs}`). Target: {_md_escape(sc['description'])}"
    )


def render_encryption_hygiene_markdown(report: dict) -> str:
    s = report["summary"]
    env = report["environment"]
    scenarios = report["scenarios"]

    qpdf_env = _md_code(env["qpdf"])
    gs_env = _md_code(env["gs"])
    pi_env = _md_code(env["pdfinfo"])
    pt_env = _md_code(env["pdftotext"])
    py_env = _md_code(env["python"])

    def _ratio(num: int, den: int) -> str:
        return _md_code(f"{num}/{den}")

    group_a = [sc for sc in scenarios if sc["group"] == "owner_only_drm_bypass"]
    group_b = [sc for sc in scenarios if sc["group"] == "user_password_and_cleartext_metadata"]
    group_c = [sc for sc in scenarios if sc["group"] == "user_drm_strip_and_gs_silent_trap"]
    group_d = [sc for sc in scenarios if sc["group"] == "decryption_redaction_hygiene"]

    sc_cm256 = next((sc for sc in group_b if sc["id"] == "P6-USER-AES-256-CLEARMETA"), None)
    aes256_clearmeta_clause = (
        " (including AES-256)"
        if sc_cm256 is not None
        and _scenario_internally_passes(sc_cm256)
        and classify_scenario_outcome(
            sc_cm256["group"],
            sc_cm256["id"],
            sc_cm256["expected_r"],
            sc_cm256["cleartext_metadata"],
            sc_cm256["restrict_permissions"],
            sc_cm256["metrics"],
        )
        == "user_locked_xmp_plaintext_exposed"
        else ""
    )

    lines = [
        "# Phase 6 PDF Encryption, Owner-Permission Bypass, Cleartext-Metadata Exposure & Decryption Hygiene Study",
        "",
        (
            f"> **Measured Host Environment**: {qpdf_env} · {gs_env} · {pi_env} · {pt_env} · {py_env}. "
            f"Machine-readable data: [`pdf-encryption-hygiene-study.json`](pdf-encryption-hygiene-study.json)."
        ),
        "",
        (
            f"Across **{s['total_scenarios']}** deterministic synthetic PDF encryption scenarios evaluated live with local "
            f"`qpdf`, `pdfinfo`, `pdftotext`, and Ghostscript (`gs -sDEVICE=pdfwrite`), owner-only permission restrictions "
            f"(`extract=n`, `modify=none`, `print=none` with an empty user password) were stripped with **zero password** on "
            f"**{s['owner_drm_stripped_nopw_count']}/{s['owner_drm_scenarios']}** ISO 32000 cipher revisions (`R=2` RC4-40 through "
            f"`R=6` AES-256). Under non-empty user-password locks, default `EncryptMetadata=true` kept raw plaintext XMP/canary "
            f"exposure at `0` on **{s['user_encmeta_zero_plaintext_count']}/{s['user_encmeta_scenarios']}** fixtures, whereas "
            f"`--cleartext-metadata` exposed `<x:xmpmeta>` and the metadata canary in raw plaintext bytes on "
            f"**{s['user_clearmeta_xmp_exposed_count']}/{s['user_clearmeta_scenarios']}** fixtures{aes256_clearmeta_clause}. "
            f"Supplying only the **user password** stripped owner restrictions (verified = **{_md_code('YES' if s['user_password_stripped_owner_drm_verified'] else 'NO')}**), "
            f"and default `gs pdfwrite` exited `0` with a blank PDF on a password-locked file unless `-dPDFSTOPONERROR` was set "
            f"(verified = **{_md_code('YES' if s['gs_silent_blank_trap_verified'] else 'NO')}**)."
        ),
        "",
        "## 1. Study Summary",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total deterministic synthetic PDF encryption scenarios (`expected {s['expected_total_scenarios']}`) | **{_md_code(str(s['total_scenarios']))}** ({_md_code('PASS' if s['ids_exact'] else 'FAIL')}) |",
        f"| Input corpus SHA-256 & unencrypted canary pre-checks verified | **{_ratio(s['input_precheck_ok_count'], s['total_scenarios'])}** |",
        f"| Owner-only DRM (`R=2,3,4,6`) stripped with **zero password** via `qpdf --decrypt` | **{_ratio(s['owner_drm_stripped_nopw_count'], s['owner_drm_scenarios'])}** |",
        f"| User-locked AES-128/256 (`EncryptMetadata=true`) yielding **0 raw plaintext XMP/canary bytes** | **{_ratio(s['user_encmeta_zero_plaintext_count'], s['user_encmeta_scenarios'])}** |",
        f"| User-locked AES-128/256 (`--cleartext-metadata`) leaking **plaintext `<x:xmpmeta>` + canary** | **{_ratio(s['user_clearmeta_xmp_exposed_count'], s['user_clearmeta_scenarios'])}** |",
        f"| Distinct User+Owner AES-256: user password alone stripped 100% of owner DRM | **{_md_code('YES' if s['user_password_stripped_owner_drm_verified'] else 'NO')}** |",
        f"| Ghostscript silent `rc=0` blank-PDF trap on locked AES-256 (`-dPDFSTOPONERROR` fails closed) | **{_md_code('YES' if s['gs_silent_blank_trap_verified'] else 'NO')}** |",
        f"| Passwordless `qpdf --decrypt` preserved `/CropBox` & `/AcroForm` hidden leaks (`PDF-01`/`PDF-04`) | **{_ratio(s['qpdf_decrypt_preserved_hidden_leak_count'], s['decryption_hygiene_scenarios'])}** |",
        f"| Passwordless `gs pdfwrite` removed `/CropBox` & `/AcroForm` leaks yet still leaked `PDF-02` black-box overlay | **{_ratio(s['gs_decrypt_removed_crop_or_form_count'], s['decryption_hygiene_scenarios'])}** · overlay leaked = **{_md_code('YES' if s['gs_decrypt_still_leaked_blackbox_overlay'] else 'NO')}** |",
        f"| Overall Phase 6 encryption-hygiene verification gate | **{'PASS' if s['verification_passed'] else 'FAIL'}** |",
        "",
        "## 2. Group A — Owner-Only DRM Bypass Across All 4 ISO 32000 Revisions",
        "",
        "| Scenario ID | Source · Cipher (`R`) | `qpdf --decrypt` (0 pw) | `gs pdfwrite` (0 pw) | Outcome | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | --- |",
    ]

    for sc in group_a:
        m = sc["metrics"]
        obs = classify_scenario_outcome(sc["group"], sc["id"], sc["expected_r"], sc["cleartext_metadata"], sc["restrict_permissions"], m)
        passed = _scenario_internally_passes(sc)
        qd_col = f"`rc={m['qpdf_decrypt_nopw_rc']}` · canary={m['qpdf_decrypt_nopw_canary_recovered']}"
        gs_col = f"`rc={m['gs_nopw_rc']}` · canary={m['gs_nopw_canary_recovered']}"
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_code(sc['source_fixture_id'])} · {_md_code(sc['cipher_label'])} (`R={m['observed_r']}`) | "
            f"{qd_col} | {gs_col} | {_outcome_badge(obs, passed)} | {'PASS' if passed else 'FAIL'} | {_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 3. Group B — User-Password Confidentiality vs. `--cleartext-metadata` XMP Exposure",
        "",
        "| Scenario ID | Cipher (`R`) · Mode | Passwordless CLI Blocked | Raw XMP Plaintext | Raw Canary Plaintext | User-PW Decrypt | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ])
    for sc in group_b:
        m = sc["metrics"]
        passed = _scenario_internally_passes(sc)
        mode_lbl = "`--cleartext-metadata`" if sc["cleartext_metadata"] else "`EncryptMetadata=true`"
        blocked_nopw = (
            m["pdfinfo_nopw_rc"] != 0
            and m["pdftotext_nopw_rc"] != 0
            and m["qpdf_decrypt_nopw_rc"] != 0
            and m["gs_nopw_visible_preserved"] is False
            and m["gs_nopw_canary_recovered"] is False
        )
        upw_ok = (
            m["qpdf_decrypt_upw_rc"] == 0
            and m["qpdf_decrypt_upw_still_encrypted"] is False
            and m["qpdf_decrypt_upw_canary_recovered"] is True
            and m["qpdf_decrypt_upw_visible_preserved"] is True
        )
        xmp_cell = (
            "**EXPOSED**"
            if m["raw_xmp_plaintext_exposed"]
            else ("Encrypted" if m["encrypted_qpdf_is_encrypted"] else "Not encrypted")
        )
        canary_cell = (
            "**EXPOSED**"
            if m["raw_canary_plaintext_exposed"]
            else ("Encrypted" if m["encrypted_qpdf_is_encrypted"] else "Not encrypted")
        )
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_code(sc['cipher_label'])} (`R={m['observed_r']}`) · {mode_lbl} | "
            f"{_md_code('YES' if blocked_nopw else 'NO')} | "
            f"{xmp_cell} | {canary_cell} | "
            f"{_md_code('OK' if upw_ok else 'FAIL')} | {'PASS' if passed else 'FAIL'} | {_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 4. Group C — User-Password DRM Stripping & Ghostscript Silent Blank-Page Trap",
        "",
        "| Scenario ID | Source · Cipher (`R`) | Key Measured Behavior | Outcome | Gate | Empirical Finding |",
        "| --- | --- | --- | :---: | :---: | --- |",
    ])
    for sc in group_c:
        m = sc["metrics"]
        obs = classify_scenario_outcome(sc["group"], sc["id"], sc["expected_r"], sc["cleartext_metadata"], sc["restrict_permissions"], m)
        passed = _scenario_internally_passes(sc)
        if sc["id"] == "P6-USER-AES-256-DRM-STRIP":
            beh = (
                f"nopw `qpdf rc={m['qpdf_decrypt_nopw_rc']}` · user-pw `qpdf rc={m['qpdf_decrypt_upw_rc']}` · "
                f"still_encrypted={m['qpdf_decrypt_upw_still_encrypted']} · canary={m['qpdf_decrypt_upw_canary_recovered']}"
            )
        else:
            beh = (
                f"default `gs(nopw) rc={m['gs_nopw_rc']}` (visible={m['gs_nopw_visible_preserved']}) · "
                f"`-dPDFSTOPONERROR rc={m['gs_stop_on_error_nopw_rc']}` · `-sPDFPassword rc={m['gs_upw_rc']}` (visible={m['gs_upw_visible_preserved']})"
            )
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_code(sc['source_fixture_id'])} · {_md_code(sc['cipher_label'])} (`R={m['observed_r']}`) | "
            f"{beh} | {_outcome_badge(obs, passed)} | {'PASS' if passed else 'FAIL'} | {_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 5. Group D — Decryption Redaction Hygiene (`qpdf --decrypt` vs. `gs pdfwrite`)",
        "",
        "| Scenario ID | Source · Leak Class | `qpdf --decrypt` (0 pw) | `gs pdfwrite` (0 pw) | Outcome | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | --- |",
    ])
    for sc in group_d:
        m = sc["metrics"]
        obs = classify_scenario_outcome(sc["group"], sc["id"], sc["expected_r"], sc["cleartext_metadata"], sc["restrict_permissions"], m)
        passed = _scenario_internally_passes(sc)
        leak_cls = "/CropBox hidden margin" if sc["source_fixture_id"] == "PDF-01" else "unflattened /AcroForm"
        qd_ok = m["qpdf_decrypt_nopw_rc"] == 0 and m["qpdf_decrypt_nopw_still_encrypted"] is False
        qd_status = "DRM stripped" if qd_ok else f"`rc={m['qpdf_decrypt_nopw_rc']}`"
        qd_canary = (
            ("**LEAKED**" if m["qpdf_decrypt_nopw_canary_recovered"] is True else "removed")
            if qd_ok
            else "n/a"
        )
        gs_ok = m["gs_nopw_rc"] == 0 and m["gs_nopw_output_exists"] is True and m["gs_nopw_still_encrypted"] is False
        gs_status = "DRM stripped" if gs_ok else f"`rc={m['gs_nopw_rc']}`"
        gs_canary = (
            ("**LEAKED**" if m["gs_nopw_canary_recovered"] is True else "removed")
            if gs_ok
            else "n/a"
        )
        qd_col = f"{qd_status} · canary={qd_canary}"
        gs_col = f"{gs_status} · canary={gs_canary}"
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_code(sc['source_fixture_id'])} · {leak_cls} | "
            f"{qd_col} | {gs_col} | {_outcome_badge(obs, passed)} | {'PASS' if passed else 'FAIL'} | {_finding_cell(sc)} |"
        )

    takeaways: list[str] = []
    if s["owner_drm_stripped_nopw_count"] == s["owner_drm_scenarios"] and s["owner_drm_scenarios"] > 0:
        takeaways.append(
            f"- **Owner-only PDF permissions are honor-system UI flags, not cryptographic confidentiality**: Across all "
            f"**{s['owner_drm_stripped_nopw_count']}/{s['owner_drm_scenarios']}** revisions (`R=2` RC4-40 through `R=6` AES-256), "
            f"`qpdf --decrypt` removed encryption and all `extract`/`modify`/`print` restrictions with **zero password**."
        )
    else:
        takeaways.append(
            f"- **Owner-only DRM bypass count**: **{s['owner_drm_stripped_nopw_count']}/{s['owner_drm_scenarios']}** stripped with zero password."
        )

    if (
        s["user_encmeta_zero_plaintext_count"] == s["user_encmeta_scenarios"]
        and s["user_clearmeta_xmp_exposed_count"] == s["user_clearmeta_scenarios"]
        and s["user_clearmeta_scenarios"] > 0
    ):
        takeaways.append(
            f"- **Audit `/EncryptMetadata false` (`--cleartext-metadata`) on confidential PDFs**: Default `EncryptMetadata=true` "
            f"eliminated raw plaintext metadata exposure on **{s['user_encmeta_zero_plaintext_count']}/{s['user_encmeta_scenarios']}** "
            f"user-locked PDFs, whereas `--cleartext-metadata` leaked `<x:xmpmeta>` and the metadata canary in raw plaintext on "
            f"**{s['user_clearmeta_xmp_exposed_count']}/{s['user_clearmeta_scenarios']}** user-locked PDFs — even under AES-256."
        )
    else:
        takeaways.append(
            f"- **Metadata encryption split**: `EncryptMetadata=true` clean = **{s['user_encmeta_zero_plaintext_count']}/{s['user_encmeta_scenarios']}**, "
            f"`--cleartext-metadata` plaintext exposed = **{s['user_clearmeta_xmp_exposed_count']}/{s['user_clearmeta_scenarios']}**."
        )

    if s["user_password_stripped_owner_drm_verified"]:
        takeaways.append(
            "- **Any recipient with the User password can strip Owner restrictions**: On `P6-USER-AES-256-DRM-STRIP`, knowing only "
            "the User password (`SynthUserPass!2026`, distinct from the Owner password) allowed `qpdf --decrypt` to remove 100% of "
            "owner `print=none`/`modify=none`/`extract=n` flags."
        )
    else:
        takeaways.append("- **User-password owner-DRM stripping check**: invariant = **`NO`** in this run.")

    if s["gs_silent_blank_trap_verified"]:
        takeaways.append(
            "- **Always pass `-dPDFSTOPONERROR` to Ghostscript in automated PDF pipelines**: Default `gs -sDEVICE=pdfwrite` on a "
            "user-password-locked AES-256 PDF exited **`rc=0`** while writing a valid blank PDF with `0` recovered text; "
            "`-dPDFSTOPONERROR` converted that silent data-loss trap into a fail-closed non-zero exit."
        )
    else:
        takeaways.append("- **Ghostscript silent blank-page check**: invariant = **`NO`** in this run.")

    takeaways.append(
        "- **Scope boundary**: Results measure local `qpdf`, Poppler (`pdfinfo`/`pdftotext`), and Ghostscript CLI behavior on "
        "deterministic synthetic PDF 1.4–1.7 fixtures with synthetic passwords (not brute-force password cracking, PDF 2.0 public-key "
        "certificate encryption, or cloud DRM servers). Direct `pdftotext` exit codes on owner-only `--extract=n` files vary by "
        "OS Poppler packaging patches and are therefore recorded raw rather than gated as a cross-platform invariant."
    )

    lines.extend([
        "",
        "## 6. Key Engineering Takeaways & Measurement Boundaries",
        "",
        *takeaways,
        "",
        "## 7. Reproduce Locally",
        "",
        "```bash",
        "# Re-run live local qpdf + Poppler + Ghostscript encryption hygiene study (12 scenarios)",
        "python3 scripts/run_pdf_encryption_hygiene_study.py",
        "",
        "# Re-run live study without overwriting committed results/",
        "python3 scripts/run_pdf_encryption_hygiene_study.py --no-write",
        "",
        "# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs",
        "python3 scripts/run_pdf_encryption_hygiene_study.py --check",
        "```",
        "",
    ])
    return "\n".join(lines)


def _validate_metrics_schema(metrics: object, password_mode: str, label: str) -> None:
    if not isinstance(metrics, dict) or frozenset(metrics.keys()) != METRICS_KEYS:
        raise ValueError(f"{label}: metrics keys drifted from canonical METRICS_KEYS.")
    if not (_is_strict_int(metrics["encrypted_bytes"]) and metrics["encrypted_bytes"] >= 100):
        raise ValueError(f"{label}: invalid encrypted_bytes.")
    for bk in (
        "encrypted_qpdf_is_encrypted",
        "extract_restricted",
        "print_restricted",
        "modify_restricted",
        "raw_xmp_plaintext_exposed",
        "raw_canary_plaintext_exposed",
        "raw_encrypt_metadata_false_flag",
        "gs_nopw_output_exists",
        "gs_nopw_visible_preserved",
        "gs_nopw_canary_recovered",
    ):
        if not _is_strict_bool(metrics[bk]):
            raise ValueError(f"{label}: invalid bool for {bk}.")
    obs_r = metrics["observed_r"]
    if obs_r is not None and (not _is_strict_int(obs_r) or obs_r not in VALID_REVISIONS):
        raise ValueError(f"{label}: invalid observed_r {obs_r!r}.")
    if metrics["encrypted_qpdf_is_encrypted"] is True and obs_r is None:
        raise ValueError(f"{label}: observed_r cannot be None when encrypted_qpdf_is_encrypted is True.")
    if metrics["encrypted_qpdf_is_encrypted"] is False and obs_r is not None:
        raise ValueError(f"{label}: observed_r must be None when encrypted_qpdf_is_encrypted is False.")

    for ik in ("pdfinfo_nopw_rc", "pdftotext_nopw_rc", "qpdf_decrypt_nopw_rc", "gs_nopw_rc"):
        if not (_is_strict_int(metrics[ik]) and 0 <= metrics[ik] <= 255):
            raise ValueError(f"{label}: invalid exit code {ik}.")

    if metrics["qpdf_decrypt_nopw_rc"] == 0:
        for bk in (
            "qpdf_decrypt_nopw_still_encrypted",
            "qpdf_decrypt_nopw_canary_recovered",
            "qpdf_decrypt_nopw_visible_preserved",
        ):
            if not _is_strict_bool(metrics[bk]):
                raise ValueError(f"{label}: {bk} must be bool when qpdf_decrypt_nopw_rc == 0.")
    else:
        for bk in (
            "qpdf_decrypt_nopw_still_encrypted",
            "qpdf_decrypt_nopw_canary_recovered",
            "qpdf_decrypt_nopw_visible_preserved",
        ):
            if metrics[bk] is not None:
                raise ValueError(f"{label}: {bk} must be None when qpdf_decrypt_nopw_rc != 0.")

    if metrics["gs_nopw_rc"] == 0 and metrics["gs_nopw_output_exists"] is True:
        if not _is_strict_bool(metrics["gs_nopw_still_encrypted"]):
            raise ValueError(f"{label}: gs_nopw_still_encrypted must be bool when gs_nopw_rc == 0 and output exists.")
    else:
        if metrics["gs_nopw_still_encrypted"] is not None:
            raise ValueError(f"{label}: gs_nopw_still_encrypted must be None when gs_nopw failed or produced no output.")
        if metrics["gs_nopw_visible_preserved"] or metrics["gs_nopw_canary_recovered"]:
            raise ValueError(f"{label}: gs_nopw cannot recover text/canary when gs_nopw_rc != 0 or output is missing.")

    if password_mode == "user_and_owner":
        for ik in ("qpdf_decrypt_upw_rc", "gs_stop_on_error_nopw_rc", "gs_upw_rc"):
            if not (_is_strict_int(metrics[ik]) and 0 <= metrics[ik] <= 255):
                raise ValueError(f"{label}: invalid user_and_owner exit code {ik}.")
        if not _is_strict_bool(metrics["gs_upw_visible_preserved"]):
            raise ValueError(f"{label}: gs_upw_visible_preserved must be bool for user_and_owner.")
        if metrics["gs_upw_rc"] != 0 and metrics["gs_upw_visible_preserved"] is True:
            raise ValueError(f"{label}: gs_upw_visible_preserved cannot be True when gs_upw_rc != 0.")
        if metrics["qpdf_decrypt_upw_rc"] == 0:
            for bk in (
                "qpdf_decrypt_upw_still_encrypted",
                "qpdf_decrypt_upw_canary_recovered",
                "qpdf_decrypt_upw_visible_preserved",
            ):
                if not _is_strict_bool(metrics[bk]):
                    raise ValueError(f"{label}: {bk} must be bool when qpdf_decrypt_upw_rc == 0.")
        else:
            for bk in (
                "qpdf_decrypt_upw_still_encrypted",
                "qpdf_decrypt_upw_canary_recovered",
                "qpdf_decrypt_upw_visible_preserved",
            ):
                if metrics[bk] is not None:
                    raise ValueError(f"{label}: {bk} must be None when qpdf_decrypt_upw_rc != 0.")
    else:
        for nk in (
            "qpdf_decrypt_upw_rc",
            "qpdf_decrypt_upw_still_encrypted",
            "qpdf_decrypt_upw_canary_recovered",
            "qpdf_decrypt_upw_visible_preserved",
            "gs_stop_on_error_nopw_rc",
            "gs_upw_rc",
            "gs_upw_visible_preserved",
        ):
            if metrics[nk] is not None:
                raise ValueError(f"{label}: {nk} must be None for owner_only scenario.")


def verify_committed_artifacts(
    json_path: Path | None = None,
    md_path: Path | None = None,
) -> dict:
    """Strictly validate committed Phase 6 JSON invariants and byte-exact Markdown parity."""
    target_json = OUT_JSON_PATH if json_path is None else json_path
    target_md = OUT_MD_PATH if md_path is None else md_path
    if not target_json.is_file() or not target_md.is_file():
        raise FileNotFoundError("Committed Phase 6 study artifacts are missing.")
    committed_json = json.loads(target_json.read_text(encoding="utf-8"))
    committed_md = target_md.read_text(encoding="utf-8")

    if not isinstance(committed_json, dict) or frozenset(committed_json.keys()) != ROOT_KEYS:
        raise ValueError("Committed Phase 6 JSON root keys drifted from canonical ROOT_KEYS.")
    if committed_json["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {committed_json['schema_version']!r}")
    if committed_json["study"] != STUDY_NAME:
        raise ValueError(f"Unexpected study identifier: {committed_json['study']!r}")

    env = committed_json["environment"]
    if (
        not isinstance(env, dict)
        or frozenset(env.keys()) != frozenset(REQUIRED_ENV_KEYS)
        or not all(_is_clean_single_line_str(env[k]) for k in REQUIRED_ENV_KEYS)
    ):
        raise ValueError("Committed Phase 6 JSON has missing, extra, or invalid environment metadata.")

    scenarios = committed_json["scenarios"]
    if not isinstance(scenarios, list) or not all(isinstance(sc, dict) for sc in scenarios):
        raise ValueError("Committed Phase 6 JSON missing valid scenarios object list.")

    canonical_ids = [spec[0] for spec in SCENARIO_SPECS]
    if [sc.get("id") for sc in scenarios] != canonical_ids:
        raise ValueError("Committed Phase 6 JSON scenarios do not match canonical SCENARIO_SPECS order.")

    corpus_blobs = _load_verified_pdf_corpus()
    specs_by_id = {spec[0]: spec for spec in SCENARIO_SPECS}

    for sc in scenarios:
        if frozenset(sc.keys()) != SCENARIO_KEYS:
            raise ValueError(f"Scenario {sc.get('id')!r} keys drifted from canonical SCENARIO_KEYS.")
        sid = sc["id"]
        spec = specs_by_id[sid]
        (
            _sid,
            group,
            src_id,
            cipher_label,
            expected_r,
            password_mode,
            cleartext_metadata,
            restrict_permissions,
            canary_marker,
            visible_marker,
            expected_outcome,
            description,
        ) = spec

        if (
            sc["group"] not in VALID_GROUPS
            or sc["cipher_label"] not in VALID_CIPHERS
            or sc["password_mode"] not in VALID_PASSWORD_MODES
            or sc["group"] != group
            or sc["source_fixture_id"] != src_id
            or sc["cipher_label"] != cipher_label
            or not _is_strict_int(sc["expected_r"])
            or sc["expected_r"] != expected_r
            or sc["password_mode"] != password_mode
            or sc["cleartext_metadata"] is not cleartext_metadata
            or sc["restrict_permissions"] is not restrict_permissions
            or sc["canary_marker"] != canary_marker
            or sc["visible_marker"] != visible_marker
            or sc["description"] != description
        ):
            raise ValueError(f"Committed spec metadata drift for {sid}.")

        raw_in = corpus_blobs[src_id]
        if (
            not _is_strict_int(sc["input_bytes"])
            or sc["input_bytes"] != len(raw_in)
            or sc["input_sha256"] != _sha256_bytes(raw_in)
        ):
            raise ValueError(f"Committed input_bytes/input_sha256 drift for {sid}.")
        if not _is_strict_bool(sc["input_precheck_ok"]) or sc["input_precheck_ok"] is not True:
            raise ValueError(f"Committed input_precheck_ok invalid or False for {sid}.")

        _validate_metrics_schema(sc["metrics"], password_mode, sid)

        if sc["expected_outcome"] != expected_outcome:
            raise ValueError(f"{sid}: expected_outcome drifted from SCENARIO_SPECS.")
        if sc["observed_outcome"] not in VALID_OUTCOMES:
            raise ValueError(f"{sid}: invalid observed_outcome {sc['observed_outcome']!r}.")
        recomputed_obs = classify_scenario_outcome(
            group, sid, expected_r, cleartext_metadata, restrict_permissions, sc["metrics"]
        )
        if sc["observed_outcome"] != recomputed_obs:
            raise ValueError(f"{sid}: observed_outcome ({sc['observed_outcome']!r}) != recomputed ({recomputed_obs!r}).")
        if not _is_strict_bool(sc["outcome_ok"]) or sc["outcome_ok"] is not (recomputed_obs == expected_outcome):
            raise ValueError(f"{sid}: outcome_ok inconsistent with observed/expected outcomes.")
        if not _is_strict_bool(sc["scenario_passed"]) or sc["scenario_passed"] is not (
            sc["input_precheck_ok"] is True and sc["outcome_ok"] is True
        ):
            raise ValueError(f"{sid}: scenario_passed inconsistent with scenario metrics.")

    summary = committed_json["summary"]
    if not isinstance(summary, dict) or frozenset(summary.keys()) != SUMMARY_KEYS:
        raise ValueError("Committed Phase 6 JSON summary keys drifted from canonical SUMMARY_KEYS.")

    recomputed = evaluate_study_summary(scenarios, env)
    if not _strict_json_equal(recomputed["summary"], summary):
        raise ValueError("Committed Phase 6 JSON summary does not match recomputed aggregates.")
    if not recomputed["summary"]["verification_passed"]:
        raise ValueError("Committed Phase 6 JSON verification_passed is False.")

    expected_md = render_encryption_hygiene_markdown(committed_json)
    if committed_md != expected_md:
        raise ValueError("Committed Phase 6 Markdown report does not match deterministic renderer byte-for-byte.")
    return committed_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 6 PDF Encryption & Decryption Hygiene Study")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed JSON invariants and byte-exact Markdown sync without running external CLIs.",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Run live local CLI study without overwriting results/ artifacts.",
    )
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("FAIL: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        try:
            rep = verify_committed_artifacts()
        except (
            OSError,
            AttributeError,
            ValueError,
            json.JSONDecodeError,
            KeyError,
            TypeError,
            RuntimeError,
            RecursionError,
        ) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        s = rep["summary"]
        print(
            f"OK: committed Phase 6 study verified ({s['total_scenarios']} scenarios, "
            f"{s['scenarios_passed']}/{s['total_scenarios']} passed)."
        )
        return 0

    try:
        report = run_pdf_encryption_hygiene_study(write_reports=not args.no_write)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    s = report["summary"]
    print(
        f"Phase 6 PDF Encryption Hygiene Study: "
        f"{s['scenarios_passed']}/{s['total_scenarios']} scenarios passed, "
        f"verification_passed={s['verification_passed']}"
    )
    return 0 if s["verification_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
