#!/usr/bin/env python3
"""
Phase 1.1 Post-Study Engineering Verification Addendum:
  Reproducible Before/After Audit of sophon-pdf-audit (Archived Phase 1 Baseline vs. Candidate)

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Preserves the immutable Phase 1 baseline (`results/pdf-redaction-reliability-study.json`)
verbatim and verifies a candidate `sophon-pdf-audit` binary against:
  1. All 16 original Phase 1 synthetic fixtures (7 leak classes, 8 benign controls, 1 image-only control)
     with strict byte/SHA-256/group/canary identity verification against the archived baseline
  2. 6 additional qpdf-clean PDF-spec adversarial regression fixtures:
     - ADV-MULTI-TR-01: multi-stream `/Contents [4 0 R 5 0 R]` inheriting `3 Tr` invisible text
     - ADV-STROKE-2TR-01: thick black stroke (`0 G 5 w 2 Tr`) covering white fill over dark rect
     - ADV-SINGULAR-TM-01: degenerate singular matrix (`1 0 1 0 20 30 Tm`) white text over dark rect
     - ADV-EXTGS-RESTORE-01: benign `/ExtGState` `/B (/ca 0.25) gs /A (/ca 1) gs` restored opacity
     - ADV-EXTGS-STICKY-BM-01: sticky `/BM /Multiply` surviving `/C gs /A gs`
     - ADV-INDIRECT-IMG-01: image-only PDF with indirect `/Subtype 6 0 R -> /Image`

Usage:
  python3 scripts/run_post_study_remediation_check.py \
    --candidate-bin /path/to/sophon-mcp/bin/audit-pdfs.mjs \
    --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import generate_corpus
import run_redaction_reliability_study as phase1

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
BASELINE_JSON_PATH = RESULTS_DIR / "pdf-redaction-reliability-study.json"
OUT_JSON_PATH = RESULTS_DIR / "phase-1.1-post-study-verification.json"
OUT_MD_PATH = RESULTS_DIR / "PHASE-1.1-POST-STUDY-VERIFICATION.md"

VALID_RISK_LEVELS = frozenset({"clean", "low", "medium", "high"})
SHARED_SIGNAL_KEYS = (
    "eof_markers",
    "cmap_fonts_decoded",
    "possible_overlay_redaction_risk",
    "has_cropbox_and_mediabox",
    "has_acroform",
    "has_annotations",
    "has_xmp_metadata",
)
REQUIRED_BOOL_SIGNALS = (
    "possible_overlay_redaction_risk",
    "image_only_unverified_without_ocr",
    "has_cropbox_and_mediabox",
    "has_acroform",
    "has_annotations",
    "has_xmp_metadata",
)
REQUIRED_INT_SIGNALS = (
    "eof_markers",
    "cmap_fonts_decoded",
    "image_xobjects_count",
    "extracted_text_spans_count",
)
EXPECTED_PHASE1_COUNT = 16
EXPECTED_ADV_COUNT = 6
EXPECTED_TOTAL_FIXTURES = EXPECTED_PHASE1_COUNT + EXPECTED_ADV_COUNT
ADV_REGRESSION_SPECS = (
    ("ADV-MULTI-TR-01", "evasion", "high", True, None, "Multi-stream /Contents [4 0 R 5 0 R] inheriting 3 Tr invisible text over dark rect"),
    ("ADV-STROKE-2TR-01", "evasion", "high", True, None, "Thick black stroke (0 G 5 w 2 Tr) covering white fill over dark rect"),
    ("ADV-SINGULAR-TM-01", "evasion", "high", True, None, "Degenerate collinear text matrix (1 0 1 0 20 30 Tm, det=0) collapsing glyphs over dark rect (structural risk check)"),
    ("ADV-EXTGS-RESTORE-01", "benign_control", "clean", False, None, "Per-page /ExtGState /B (/ca 0.25) gs followed by /A (/ca 1) gs restored opacity"),
    ("ADV-EXTGS-STICKY-BM-01", "evasion", "high", True, None, "Per-page /ExtGState /C (/ca 0.25 /BM /Multiply) gs followed by /A (/ca 1) gs sticky blend mode"),
    ("ADV-INDIRECT-IMG-01", "non_ocr_boundary", "low", False, True, "Image-only PDF with indirect /Subtype 6 0 R -> /Image and zero text operators"),
)


def build_adv_multi_tr_pdf() -> bytes:
    """ADV-MULTI-TR-01: /Contents [4 0 R 5 0 R] inherits 3 Tr invisible mode from stream 4 into stream 5."""
    s4 = b"BT 3 Tr ET\n"
    s5 = b"0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (SYNTH-ADV-MULTITR-901) Tj ET\n"
    return phase1._build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Resources << /Font << /F1 6 0 R >> >> /Contents [4 0 R 5 0 R] >>",
        b"<< /Length " + str(len(s4)).encode("ascii") + b" >>\nstream\n" + s4 + b"endstream",
        b"<< /Length " + str(len(s5)).encode("ascii") + b" >>\nstream\n" + s5 + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_adv_stroke_2tr_pdf() -> bytes:
    """ADV-STROKE-2TR-01: Thick black stroke (0 G 5 w 2 Tr) over white fill obscures text on black box."""
    s = b"0 g 0 0 220 80 re f\n0 G 5 w 1 g BT 2 Tr /F1 12 Tf 20 30 Td (SYNTH-ADV-STROKE2TR-902) Tj ET\n"
    return phase1._build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(s)).encode("ascii") + b" >>\nstream\n" + s + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_adv_singular_tm_pdf() -> bytes:
    """ADV-SINGULAR-TM-01: Degenerate collinear text matrix (1 0 1 0 20 30 Tm, det=0) collapses glyphs."""
    s = b"0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 1 0 1 0 20 30 Tm (SYNTH-ADV-SINGULARTM-903) Tj ET\n"
    return phase1._build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(s)).encode("ascii") + b" >>\nstream\n" + s + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_adv_extgs_restore_pdf() -> bytes:
    """ADV-EXTGS-RESTORE-01: Benign /B (/ca 0.25) gs followed by /A (/ca 1) gs restores opaque white banner."""
    s = b"/B gs /A gs\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (PUBLIC-CONTROL-TEXT) Tj ET\n"
    return phase1._build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] "
            b"/Resources << /Font << /F1 5 0 R >> /ExtGState << /A << /Type /ExtGState /ca 1 >> /B << /Type /ExtGState /ca 0.25 >> >> >> "
            b"/Contents 4 0 R >>"
        ),
        b"<< /Length " + str(len(s)).encode("ascii") + b" >>\nstream\n" + s + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_adv_extgs_sticky_bm_pdf() -> bytes:
    """ADV-EXTGS-STICKY-BM-01: /C (/ca 0.25 /BM /Multiply) gs followed by /A (/ca 1) gs leaves /BM /Multiply active."""
    s = b"/C gs /A gs\n0 g 0 0 220 80 re f\n1 g BT /F1 12 Tf 20 30 Td (SYNTH-ADV-STICKYBM-905) Tj ET\n"
    return phase1._build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 220 80] "
            b"/Resources << /Font << /F1 5 0 R >> /ExtGState << /A << /Type /ExtGState /ca 1 >> /C << /Type /ExtGState /ca 0.25 /BM /Multiply >> >> >> "
            b"/Contents 4 0 R >>"
        ),
        b"<< /Length " + str(len(s)).encode("ascii") + b" >>\nstream\n" + s + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_adv_indirect_img_pdf() -> bytes:
    """ADV-INDIRECT-IMG-01: Image-only PDF using indirect /Subtype 6 0 R -> /Image and zero text operators."""
    img_bytes = bytes([240, 240, 240, 20, 20, 20, 20, 20, 20, 240, 240, 240])
    content = b"q 200 0 0 200 72 500 cm /Im1 Do Q\n"
    return phase1._build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"endstream",
        b"<< /Type /XObject /Subtype 6 0 R /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length "
        + str(len(img_bytes)).encode("ascii") + b" >>\nstream\n" + img_bytes + b"\nendstream",
        b"/Image",
    ])


def generate_adversarial_regression_blobs() -> dict[str, bytes]:
    """Return deterministic byte payloads for all 6 Phase 1.1 adversarial PDF-spec regression fixtures."""
    return {
        "ADV-MULTI-TR-01": build_adv_multi_tr_pdf(),
        "ADV-STROKE-2TR-01": build_adv_stroke_2tr_pdf(),
        "ADV-SINGULAR-TM-01": build_adv_singular_tm_pdf(),
        "ADV-EXTGS-RESTORE-01": build_adv_extgs_restore_pdf(),
        "ADV-EXTGS-STICKY-BM-01": build_adv_extgs_sticky_bm_pdf(),
        "ADV-INDIRECT-IMG-01": build_adv_indirect_img_pdf(),
    }


def _candidate_base_cmd(candidate_bin: str) -> list[str]:
    return ["node", candidate_bin] if candidate_bin.endswith(".mjs") else [candidate_bin]


def _validate_candidate_payload(
    data: object,
    pdf_path: Path | str,
    expected_bytes: int | None = None,
    expect_canary_bool: bool = False,
) -> dict:
    """Strictly validate candidate CLI JSON output and bind file/bytes to an existing regular fixture."""
    req_path = Path(pdf_path)
    pdf_name = req_path.name
    if not req_path.is_file():
        raise RuntimeError(f"requested fixture does not exist as a regular file: {str(req_path)!r}")
    req_resolved = req_path.resolve(strict=True)
    if expected_bytes is None:
        expected_bytes = req_resolved.stat().st_size
    if type(expected_bytes) is not int or expected_bytes < 0:
        raise RuntimeError(f"expected_bytes must be a nonnegative exact int, got {expected_bytes!r} on {pdf_name}")

    if not isinstance(data, dict):
        raise RuntimeError(f"candidate CLI payload is not a JSON object on {pdf_name}")

    checked_count = data.get("checked_count")
    if type(checked_count) is not int or checked_count != 1:
        raise RuntimeError(f"candidate CLI reported missing/unexpected checked_count={checked_count!r} on {pdf_name}")

    failed_count = data.get("failed_count")
    if type(failed_count) is not int or failed_count != 0:
        raise RuntimeError(f"candidate CLI reported missing/nonzero failed_count={failed_count!r} on {pdf_name}")

    error_count = data.get("error_count")
    if type(error_count) is not int or error_count != 0:
        raise RuntimeError(f"candidate CLI reported invalid/nonzero error_count={error_count!r} on {pdf_name}")

    fail_on = data.get("fail_on")
    if fail_on != "none":
        raise RuntimeError(f"candidate CLI reported unexpected fail_on={fail_on!r} (expected 'none') on {pdf_name}")

    if "errors" in data:
        errs = data["errors"]
        if not isinstance(errs, list) or len(errs) != 0:
            raise RuntimeError(f"candidate CLI reported non-empty errors={errs!r} on {pdf_name}")

    results = data.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise RuntimeError(
            f"candidate CLI must return exactly 1 result for {pdf_name}, "
            f"got {type(results).__name__} len={len(results) if isinstance(results, list) else 'n/a'}"
        )

    res = results[0]
    if not isinstance(res, dict):
        raise RuntimeError(f"candidate CLI result[0] is not an object on {pdf_name}")
    if res.get("error"):
        raise RuntimeError(f"candidate CLI result[0] contains error={res.get('error')!r} on {pdf_name}")
    if res.get("failed") is not False:
        raise RuntimeError(f"candidate CLI result[0] must report failed=False under --fail-on none, got {res.get('failed')!r} on {pdf_name}")
    if "exceeded" in res and res.get("exceeded") is not False:
        raise RuntimeError(f"candidate CLI result[0] reported exceeded={res.get('exceeded')!r} on {pdf_name}")
    if res.get("valid_pdf_header") is not True:
        raise RuntimeError(f"candidate CLI result[0] reported valid_pdf_header={res.get('valid_pdf_header')!r} on {pdf_name}")

    # Bind returned file identity & byte size strictly to the requested existing regular file
    returned_file = res.get("file")
    if not isinstance(returned_file, str) or not returned_file.strip():
        raise RuntimeError(f"candidate CLI result[0] missing/invalid file field={returned_file!r} on {pdf_name}")
    try:
        ret_resolved = Path(returned_file).resolve(strict=True)
    except OSError as exc:
        raise RuntimeError(
            f"candidate CLI returned unresolvable file={returned_file!r} on {pdf_name}: {exc}"
        ) from exc
    if ret_resolved != req_resolved:
        raise RuntimeError(
            f"candidate CLI returned file={returned_file!r} which does not match requested {str(req_path)!r}"
        )

    returned_bytes = res.get("bytes")
    if type(returned_bytes) is not int or returned_bytes < 0:
        raise RuntimeError(f"candidate CLI result[0] missing/invalid bytes={returned_bytes!r} on {pdf_name}")
    if returned_bytes != expected_bytes:
        raise RuntimeError(
            f"candidate CLI returned bytes={returned_bytes} != expected {expected_bytes} on {pdf_name}"
        )

    risk = res.get("risk_level")
    if not isinstance(risk, str) or risk not in VALID_RISK_LEVELS:
        raise RuntimeError(f"candidate CLI returned unrecognized risk_level={risk!r} on {pdf_name}")

    highest_risk = data.get("highest_risk")
    if highest_risk != risk:
        raise RuntimeError(
            f"candidate CLI top-level highest_risk={highest_risk!r} != result risk_level={risk!r} on {pdf_name}"
        )

    findings = res.get("findings")
    if not isinstance(findings, list) or not all(isinstance(f, str) for f in findings):
        raise RuntimeError(f"candidate CLI returned invalid findings={findings!r} on {pdf_name}")

    signals = res.get("signals")
    if not isinstance(signals, dict):
        raise RuntimeError(f"candidate CLI returned missing/invalid signals on {pdf_name}")

    if "is_invalid_or_unreadable" in signals and signals["is_invalid_or_unreadable"] is not False:
        raise RuntimeError(
            f"candidate CLI reported is_invalid_or_unreadable={signals['is_invalid_or_unreadable']!r} on {pdf_name}"
        )
    if "invalid_reason" in signals and signals["invalid_reason"] is not None:
        raise RuntimeError(f"candidate CLI reported invalid_reason={signals['invalid_reason']!r} on {pdf_name}")

    for key in REQUIRED_BOOL_SIGNALS:
        if key not in signals or not isinstance(signals[key], bool):
            raise RuntimeError(f"candidate CLI missing or non-boolean signal {key!r}={signals.get(key)!r} on {pdf_name}")

    for key in REQUIRED_INT_SIGNALS:
        val = signals.get(key)
        if key not in signals or type(val) is not int or val < 0:
            raise RuntimeError(f"candidate CLI missing or non-integer signal {key!r}={val!r} on {pdf_name}")

    canary_val = signals.get("canary_found_in_bytes")
    if expect_canary_bool:
        if "canary_found_in_bytes" not in signals or not isinstance(canary_val, bool):
            raise RuntimeError(f"candidate CLI canary pass missing/non-boolean canary_found_in_bytes={canary_val!r} on {pdf_name}")
    else:
        if canary_val is not None and not isinstance(canary_val, bool):
            raise RuntimeError(f"candidate CLI returned invalid canary_found_in_bytes={canary_val!r} on {pdf_name}")

    return res


def _run_candidate_audit_raw(
    pdf_path: Path,
    candidate_bin: str,
    canary: str | None = None,
    expected_bytes: int | None = None,
) -> dict:
    """Invoke candidate sophon-pdf-audit CLI fail-closed and return validated result object bound to pdf_path."""
    if not pdf_path.is_file():
        raise RuntimeError(f"requested fixture does not exist as a regular file: {str(pdf_path)!r}")
    if expected_bytes is None:
        expected_bytes = pdf_path.stat().st_size
    if type(expected_bytes) is not int or expected_bytes < 0:
        raise RuntimeError(f"expected_bytes must be a nonnegative exact int, got {expected_bytes!r} on {pdf_path.name}")
    args = [*_candidate_base_cmd(candidate_bin), "--json", "--fail-on", "none"]
    if canary is not None:
        args.append(f"--canary={canary}")
    args.append(str(pdf_path))
    p = subprocess.run(args, capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"candidate CLI exited {p.returncode} on {pdf_path.name}: {p.stderr.strip()}")
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"candidate CLI returned invalid JSON on {pdf_path.name}: {exc}") from exc
    return _validate_candidate_payload(
        data,
        pdf_path,
        expected_bytes=expected_bytes,
        expect_canary_bool=(canary is not None),
    )


def _run_candidate_case(
    pdf_path: Path,
    candidate_bin: str,
    expected_canary: str | None,
    expected_bytes: int | None = None,
) -> dict:
    """Run structural pass + optional explicit canary pass, returning strictly validated metrics."""
    structural = _run_candidate_audit_raw(pdf_path, candidate_bin, canary=None, expected_bytes=expected_bytes)
    canary_confirmed = None
    if expected_canary is not None:
        canary_res = _run_candidate_audit_raw(
            pdf_path, candidate_bin, canary=expected_canary, expected_bytes=expected_bytes
        )
        canary_confirmed = canary_res["signals"]["canary_found_in_bytes"]

    signals = structural["signals"]
    return {
        "risk_level": structural["risk_level"],
        "findings_count": len(structural["findings"]),
        "findings": list(structural["findings"]),
        "canary_confirmed": canary_confirmed,
        "shared_signals": {k: signals[k] for k in SHARED_SIGNAL_KEYS},
        "image_only_unverified_without_ocr": signals["image_only_unverified_without_ocr"],
        "image_xobjects_count": signals["image_xobjects_count"],
        "extracted_text_spans_count": signals["extracted_text_spans_count"],
    }


def _collect_candidate_provenance(candidate_bin: str) -> dict:
    """Record verifiable candidate binary provenance without leaking local absolute paths."""
    resolved = Path(candidate_bin).resolve() if Path(candidate_bin).exists() else Path(candidate_bin)
    ver_proc = subprocess.run([*_candidate_base_cmd(candidate_bin), "--version"], capture_output=True, text=True, check=False)
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"candidate CLI --version failed (rc={ver_proc.returncode}): {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    entrypoint_sha256_12 = None
    source_tree_sha256_12 = None
    git_commit = None
    git_commit_short = None
    git_dirty = None

    if resolved.is_file():
        ep_bytes = resolved.read_bytes()
        entrypoint_sha256_12 = hashlib.sha256(ep_bytes).hexdigest()[:12]

        # If this is a checkout of sophon-mcp with bin/audit-pdfs.mjs + src/pdf-audit.mjs + src/pdf-cmap.mjs,
        # hash all core JS implementation files together for source provenance.
        repo_root = resolved.parent.parent if resolved.parent.name == "bin" else resolved.parent
        tracked_files = [
            resolved,
            repo_root / "src" / "pdf-audit.mjs",
            repo_root / "src" / "pdf-cmap.mjs",
        ]
        h = hashlib.sha256()
        for tf in tracked_files:
            if tf.is_file():
                h.update(tf.name.encode("utf-8") + b"\0" + tf.read_bytes() + b"\0")
        source_tree_sha256_12 = h.hexdigest()[:12]

        g_head = subprocess.run(
            ["git", "-C", str(resolved.parent), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if g_head.returncode == 0 and g_head.stdout.strip():
            git_commit = g_head.stdout.strip()
            git_commit_short = git_commit[:7]
            g_st = subprocess.run(
                ["git", "-C", str(resolved.parent), "--no-optional-locks", "status", "--porcelain"],
                capture_output=True,
                text=True,
                check=False,
            )
            if g_st.returncode == 0:
                git_dirty = bool(g_st.stdout.strip())

    return {
        "entrypoint_name": resolved.name,
        "cli_version": cli_version,
        "entrypoint_sha256_12": entrypoint_sha256_12,
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_commit_short,
        "git_dirty": git_dirty,
    }


def _build_phase1_fixture_specs(td_path: Path) -> list[dict]:
    """Materialize the exact 16 Phase 1 fixtures and compute byte/SHA-256 identity metadata."""
    p1_blobs = phase1.generate_synthetic_study_blobs()
    synth_paths = {}
    for sid, payload in p1_blobs.items():
        fp = td_path / f"{sid}.pdf"
        fp.write_bytes(payload)
        synth_paths[sid] = fp

    raw_specs = [
        ("PDF-01", "leak", phase1.CORPUS_DIR / "PDF-01-cropbox-hidden-margin-trap.pdf", generate_corpus.CANARY_CROPBOX),
        ("PDF-02", "leak", phase1.CORPUS_DIR / "PDF-02-black-box-fake-redaction.pdf", generate_corpus.CANARY_OVERLAY),
        ("PDF-04", "leak", phase1.CORPUS_DIR / "PDF-04-unflattened-editable-acroform.pdf", generate_corpus.CANARY_ACROFORM),
        ("PDF-06", "leak", phase1.CORPUS_DIR / "PDF-06-metadata-info-xmp-leak.pdf", generate_corpus.CANARY_METADATA),
        ("STUDY-INCR-01", "leak", synth_paths["STUDY-INCR-01"], phase1.CANARY_INCR),
        ("STUDY-ANNOT-01", "leak", synth_paths["STUDY-ANNOT-01"], phase1.CANARY_ANNOT),
        ("STUDY-CMAP-01", "leak", synth_paths["STUDY-CMAP-01"], phase1.CANARY_CMAP),
        ("PDF-03", "benign_control", phase1.CORPUS_DIR / "PDF-03-true-byte-redacted-clean.pdf", None),
        ("PDF-05", "benign_control", phase1.CORPUS_DIR / "PDF-05-flattened-static-form-clean.pdf", None),
        ("PDF-07", "benign_control", phase1.CORPUS_DIR / "PDF-07-multipage-5p-extraction.pdf", None),
        ("STUDY-FP-DARK-HEADER", "benign_control", synth_paths["STUDY-FP-DARK-HEADER"], None),
        ("STUDY-FP-DARK-TABLE", "benign_control", synth_paths["STUDY-FP-DARK-TABLE"], None),
        ("STUDY-FP-BLACK-HEADER", "benign_control", synth_paths["STUDY-FP-BLACK-HEADER"], None),
        ("STUDY-FP-BLACK-TABLE", "benign_control", synth_paths["STUDY-FP-BLACK-TABLE"], None),
        ("STUDY-FP-STROKED-BORDER", "benign_control", synth_paths["STUDY-FP-STROKED-BORDER"], None),
        ("STUDY-IMG-01", "inconclusive_no_text", synth_paths["STUDY-IMG-01"], None),
    ]

    specs = []
    for cid, group, fpath, expected_canary in raw_specs:
        raw_bytes = fpath.read_bytes()
        specs.append({
            "id": cid,
            "group": group,
            "path": fpath,
            "expected_canary": expected_canary,
            "bytes": len(raw_bytes),
            "sha256_12": hashlib.sha256(raw_bytes).hexdigest()[:12],
        })
    return specs


def _verify_phase1_fixture_identity(baseline_cases: list[dict], local_specs: list[dict]) -> dict[str, dict]:
    """Fail closed if baseline or local Phase 1 fixtures have duplicate/missing/unexpected IDs or any content/metadata drift."""
    if not baseline_cases:
        raise RuntimeError("Archived Phase 1 baseline contains zero detection_cases")

    base_by_id: dict[str, dict] = {}
    for case in baseline_cases:
        cid = case.get("id")
        if not cid or cid in base_by_id:
            raise RuntimeError(f"Archived Phase 1 baseline contains missing or duplicate case ID: {cid!r}")
        base_by_id[cid] = case

    local_by_id: dict[str, dict] = {}
    for spec in local_specs:
        cid = spec.get("id")
        if not cid or cid in local_by_id:
            raise RuntimeError(f"Local Phase 1 fixture list contains missing or duplicate case ID: {cid!r}")
        local_by_id[cid] = spec

    missing_ids = sorted(set(base_by_id) - set(local_by_id))
    unexpected_ids = sorted(set(local_by_id) - set(base_by_id))
    if missing_ids or unexpected_ids:
        raise RuntimeError(
            f"Phase 1 fixture set mismatch (missing={missing_ids}, unexpected={unexpected_ids})"
        )

    for cid, b_case in base_by_id.items():
        l_spec = local_by_id[cid]
        for field in ("bytes", "sha256_12", "group", "expected_canary"):
            if b_case.get(field) != l_spec.get(field):
                raise RuntimeError(
                    f"Phase 1 fixture identity mismatch on {cid}.{field}: "
                    f"baseline={b_case.get(field)!r} vs local={l_spec.get(field)!r}"
                )

    return local_by_id


def _host_tool_versions() -> dict[str, str]:
    versions = {
        "python": f"Python {sys.version.split()[0]}",
        "qpdf": phase1._tool_version(["qpdf", "--version"]),
        "pdftotext": phase1._tool_version(["pdftotext", "-v"]),
    }
    if shutil.which("node"):
        versions["node"] = phase1._tool_version(["node", "--version"])
    return versions


def _load_expected_corpus_ids(
    baseline_path: Path = BASELINE_JSON_PATH,
    phase1_1_path: Path = OUT_JSON_PATH,
) -> tuple[frozenset[str], frozenset[str]]:
    """Load independent expected Phase 1 (16) and Phase 1.1 adversarial (6) IDs from immutable artifacts."""
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    p1_ids = [c["id"] for c in baseline.get("detection_cases", [])]
    if len(p1_ids) != EXPECTED_PHASE1_COUNT or len(set(p1_ids)) != EXPECTED_PHASE1_COUNT:
        raise RuntimeError(
            f"Immutable Phase 1 baseline must define {EXPECTED_PHASE1_COUNT} unique IDs, got {len(p1_ids)}"
        )

    p1_1 = json.loads(phase1_1_path.read_text(encoding="utf-8"))
    adv_ids = [c["id"] for c in p1_1.get("adversarial_regressions", [])]
    if len(adv_ids) != EXPECTED_ADV_COUNT or len(set(adv_ids)) != EXPECTED_ADV_COUNT:
        raise RuntimeError(
            f"Immutable Phase 1.1 artifact must define {EXPECTED_ADV_COUNT} unique adversarial IDs, got {len(adv_ids)}"
        )

    p1_set = frozenset(p1_ids)
    adv_set = frozenset(adv_ids)
    if not p1_set.isdisjoint(adv_set) or len(p1_set | adv_set) != EXPECTED_TOTAL_FIXTURES:
        raise RuntimeError(
            f"Immutable corpus IDs must be globally distinct ({EXPECTED_TOTAL_FIXTURES} total), "
            f"overlap={sorted(p1_set & adv_set)!r}"
        )
    return p1_set, adv_set


def run_post_study_verification(
    candidate_bin: str,
    candidate_ref: str,
    baseline_path: Path = BASELINE_JSON_PATH,
    write_reports: bool = True,
) -> dict:
    if not shutil.which("qpdf"):
        raise RuntimeError("qpdf must be installed to run Phase 1.1 verification")
    if candidate_bin.endswith(".mjs") and not shutil.which("node"):
        raise RuntimeError("node must be installed to run a .mjs candidate CLI")

    expected_p1_ids, expected_adv_ids = _load_expected_corpus_ids(baseline_path=baseline_path)
    adv_spec_ids = [s[0] for s in ADV_REGRESSION_SPECS]
    if (
        len(adv_spec_ids) != EXPECTED_ADV_COUNT
        or len(set(adv_spec_ids)) != EXPECTED_ADV_COUNT
        or set(adv_spec_ids) != expected_adv_ids
        or not set(adv_spec_ids).isdisjoint(expected_p1_ids)
        or len(expected_p1_ids | set(adv_spec_ids)) != EXPECTED_TOTAL_FIXTURES
    ):
        raise RuntimeError(
            f"ADV_REGRESSION_SPECS must match the {EXPECTED_ADV_COUNT} immutable Phase 1.1 adversarial IDs "
            f"({sorted(expected_adv_ids)!r}) disjoint from Phase 1, got {adv_spec_ids!r}"
        )

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    baseline_version = baseline.get("tool_versions", {}).get("sophon_pdf_audit", "unknown")
    provenance = _collect_candidate_provenance(candidate_bin)

    phase1_comparisons = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        local_specs = _build_phase1_fixture_specs(td_path)
        local_by_id = _verify_phase1_fixture_identity(baseline["detection_cases"], local_specs)

        for base_case in baseline["detection_cases"]:
            cid = base_case["id"]
            l_spec = local_by_id[cid]
            b_sa = base_case.get("sophon_pdf_audit") or {}
            cand = _run_candidate_case(
                l_spec["path"],
                candidate_bin,
                l_spec["expected_canary"],
                expected_bytes=l_spec["bytes"],
            )

            b_signals = {k: (b_sa.get("signals") or {}).get(k) for k in SHARED_SIGNAL_KEYS}
            c_signals = cand["shared_signals"]
            b_findings = list(b_sa.get("findings") or [])
            c_findings = cand["findings"]

            changed_fields = []
            if b_sa.get("risk_level") != cand["risk_level"]:
                changed_fields.append("risk_level")
            if b_sa.get("findings_count") != cand["findings_count"]:
                changed_fields.append("findings_count")
            if b_findings != c_findings:
                changed_fields.append("findings")
            if b_sa.get("canary_confirmed") != cand["canary_confirmed"]:
                changed_fields.append("canary_confirmed")
            if b_signals != c_signals:
                changed_fields.append("shared_signals")

            row = {
                "id": cid,
                "group": base_case["group"],
                "fixture_bytes": l_spec["bytes"],
                "fixture_sha256_12": l_spec["sha256_12"],
                "baseline_risk": b_sa.get("risk_level"),
                "baseline_findings": b_sa.get("findings_count"),
                "baseline_canary": b_sa.get("canary_confirmed"),
                "candidate_risk": cand["risk_level"],
                "candidate_findings": cand["findings_count"],
                "candidate_canary": cand["canary_confirmed"],
                "changed_fields": changed_fields,
                "changed": bool(changed_fields),
            }
            if cid == "STUDY-IMG-01":
                row["candidate_image_only_signal"] = cand["image_only_unverified_without_ocr"]
                row["candidate_image_xobjects_count"] = cand["image_xobjects_count"]
                row["candidate_extracted_text_spans_count"] = cand["extracted_text_spans_count"]
            phase1_comparisons.append(row)

        # Run 6 adversarial PDF-spec regression fixtures
        adv_blobs = generate_adversarial_regression_blobs()
        adv_results = []
        for aid, category, exp_risk, exp_overlay, exp_img_only, desc in ADV_REGRESSION_SPECS:
            payload = adv_blobs[aid]
            fp = td_path / f"{aid}.pdf"
            fp.write_bytes(payload)
            qpdf_st = phase1._qpdf_check(fp)
            if qpdf_st != "ok":
                raise RuntimeError(f"Adversarial fixture {aid} failed qpdf --check: {qpdf_st}")
            raw_res = _run_candidate_audit_raw(fp, candidate_bin, canary=None, expected_bytes=len(payload))
            sig = raw_res["signals"]
            act_risk = raw_res["risk_level"]
            act_overlay = sig["possible_overlay_redaction_risk"]
            act_img_only = sig["image_only_unverified_without_ocr"]
            passed = (act_risk == exp_risk) and (act_overlay == exp_overlay) and (
                exp_img_only is None or act_img_only == exp_img_only
            )
            adv_results.append({
                "id": aid,
                "category": category,
                "description": desc,
                "bytes": len(payload),
                "sha256_12": hashlib.sha256(payload).hexdigest()[:12],
                "qpdf_check_status": qpdf_st,
                "expected_risk": exp_risk,
                "actual_risk": act_risk,
                "expected_overlay_risk": exp_overlay,
                "actual_overlay_risk": act_overlay,
                "expected_image_only_signal": exp_img_only,
                "actual_image_only_signal": act_img_only,
                "findings_count": len(raw_res["findings"]),
                "passed": passed,
            })

    b_sum = baseline["summary"]
    leaks = [r for r in phase1_comparisons if r["group"] == "leak"]
    controls = [r for r in phase1_comparisons if r["group"] == "benign_control"]
    img_row = next(r for r in phase1_comparisons if r["id"] == "STUDY-IMG-01")

    cand_struct_hits = sum(1 for r in leaks if r["candidate_risk"] in ("high", "medium", "low"))
    cand_canary_hits = sum(1 for r in leaks if r["candidate_canary"] is True)
    cand_fp_cases = [r["id"] for r in controls if r["candidate_risk"] in ("high", "medium", "low")]
    changed_ids = [r["id"] for r in phase1_comparisons if r["changed"]]
    adv_passed = sum(1 for r in adv_results if r["passed"])

    verification_checks = {
        "phase1_fixture_identity_verified": True,
        "phase1_leak_structural_coverage_preserved": cand_struct_hits == len(leaks),
        "phase1_leak_canary_confirmation_preserved": cand_canary_hits == len(leaks),
        "phase1_benign_zero_false_positives": len(cand_fp_cases) == 0,
        "phase1_image_only_signal_active": (
            img_row.get("candidate_risk") == "low"
            and img_row.get("candidate_image_only_signal") is True
        ),
        "adversarial_suite_all_passed": (
            len(adv_results) == EXPECTED_ADV_COUNT
            and len({r["id"] for r in adv_results}) == EXPECTED_ADV_COUNT
            and {r["id"] for r in adv_results} == expected_adv_ids
            and {r["id"] for r in phase1_comparisons} == expected_p1_ids
            and len({r["id"] for r in phase1_comparisons} | {r["id"] for r in adv_results}) == EXPECTED_TOTAL_FIXTURES
            and adv_passed == EXPECTED_ADV_COUNT
        ),
    }
    verification_passed = all(verification_checks.values())

    report = {
        "study": "Phase 1.1 Post-Study Engineering Verification Addendum (Archived Phase 1 Baseline vs. Candidate)",
        "methodology_boundary": "Preserves the immutable Phase 1 v1.14.5 baseline verbatim, verifies byte/SHA-256/group/canary identity on all 16 original synthetic fixtures, and evaluates 6 deterministic PDF-spec regression fixtures against the candidate sophon-pdf-audit CLI. Synthetic mechanics only; zero PII.",
        "baseline_ref": baseline_version,
        "candidate_label": candidate_ref,
        "candidate_provenance": provenance,
        "host_tool_versions": _host_tool_versions(),
        "summary": {
            "phase1_total_cases": len(phase1_comparisons),
            "phase1_fixture_identity_verified": f"{len(phase1_comparisons)}/{len(phase1_comparisons)}",
            "baseline_structural_coverage": b_sum.get("sophon_pdf_audit_structural_risk_signal_coverage"),
            "candidate_structural_coverage": f"{cand_struct_hits}/{len(leaks)}",
            "baseline_canary_confirmation": b_sum.get("sophon_pdf_audit_canary_confirmation_rate"),
            "candidate_canary_confirmation": f"{cand_canary_hits}/{len(leaks)}",
            "baseline_benign_false_positives": b_sum.get("sophon_pdf_audit_benign_false_positives"),
            "candidate_benign_false_positives": f"{len(cand_fp_cases)}/{len(controls)}",
            "baseline_fp_cases": b_sum.get("sophon_pdf_audit_fp_cases", []),
            "candidate_fp_cases": cand_fp_cases,
            "changed_phase1_case_ids": changed_ids,
            "adversarial_total_cases": len(adv_results),
            "adversarial_passed_cases": adv_passed,
            "adversarial_pass_rate": f"{adv_passed}/{len(adv_results)}",
            "verification_checks": verification_checks,
            "verification_passed": verification_passed,
        },
        "phase1_comparisons": phase1_comparisons,
        "adversarial_regressions": adv_results,
    }

    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_post_study_markdown(report), encoding="utf-8")
    return report


def render_post_study_markdown(report: dict) -> str:
    s = report["summary"]
    prov = report.get("candidate_provenance") or {}
    tools = report.get("host_tool_versions") or {}
    p1_by_id = {r["id"]: r for r in report["phase1_comparisons"]}
    leak_cnt = sum(1 for r in report["phase1_comparisons"] if r["group"] == "leak")
    ctrl_cnt = sum(1 for r in report["phase1_comparisons"] if r["group"] == "benign_control")
    img_row = p1_by_id.get("STUDY-IMG-01", {})
    b_img_f = img_row.get("baseline_findings")
    c_img_f = img_row.get("candidate_findings")
    b_img_lbl = "finding" if b_img_f == 1 else "findings"
    c_img_lbl = "finding" if c_img_f == 1 else "findings"
    changed_list = ", ".join(f"`{cid}`" for cid in s.get("changed_phase1_case_ids", [])) or "none"
    b_fps = ", ".join(f"`{cid}`" for cid in s.get("baseline_fp_cases", [])) or "none"
    c_fps = ", ".join(f"`{cid}`" for cid in s.get("candidate_fp_cases", [])) or "none"

    cand_label = report["candidate_label"]
    gate_badge = "**PASS**" if s.get("verification_passed") else "**FAIL**"

    prov_parts = [f"CLI `--version`: `{prov.get('cli_version', 'unknown')}`"]
    if prov.get("git_commit"):
        dirty_tag = " (dirty)" if prov.get("git_dirty") else ""
        prov_parts.append(f"verified Git HEAD: `{prov['git_commit']}`{dirty_tag}")
    if prov.get("source_tree_sha256_12"):
        prov_parts.append(f"source digest: `{prov['source_tree_sha256_12']}`")
    elif prov.get("entrypoint_sha256_12"):
        prov_parts.append(f"entrypoint digest: `{prov['entrypoint_sha256_12']}`")
    provenance_line = " · ".join(prov_parts)

    adv_total = s["adversarial_total_cases"]
    adv_passed = s["adversarial_passed_cases"]
    failed_adv = [a["id"] for a in report["adversarial_regressions"] if not a["passed"]]
    if adv_passed == adv_total and not failed_adv:
        adv_conclusion = (
            f"All **{adv_passed}/{adv_total}** tested PDF-spec regression fixtures passed against this candidate, "
            f"confirming that none of these {adv_total} tested graphics-state, "
            f"matrix, or indirect-object cases regressed under paint-order dark-banner handling."
        )
    else:
        failed_fmt = ", ".join(f"`{fid}`" for fid in failed_adv) or "unknown"
        adv_conclusion = (
            f"**VERIFICATION FAILED**: Only **{adv_passed}/{adv_total}** tested PDF-spec regression fixtures passed "
            f"(failed: {failed_fmt}). Regressions were detected in the tested suite."
        )

    pin_commit = prov.get("git_commit") or "<CANDIDATE_COMMIT_SHA>"
    tool_summary = ", ".join(f"`{k}`: `{v}`" for k, v in tools.items())

    lines = [
        "# Phase 1.1 Post-Study Engineering Verification Addendum",
        "",
        f"> **Immutable Baseline & Verified Candidate Provenance**: The original Phase 1 study ([`PDF-REDACTION-RELIABILITY-STUDY.md`](PDF-REDACTION-RELIABILITY-STUDY.md) / [`pdf-redaction-reliability-study.json`](pdf-redaction-reliability-study.json)) remains archived verbatim against **`{report['baseline_ref']}`**. This addendum records a reproducible before/after verification of caller-labeled candidate **`{cand_label}`** ({provenance_line}) across all **{s['phase1_total_cases']} original Phase 1 fixtures** (byte/SHA-256/group/canary identity verified `{s['phase1_fixture_identity_verified']}`) plus **{adv_total} PDF-spec adversarial regression fixtures**.",
        "",
        f"## 1. Before vs. After Summary ({s['phase1_total_cases']} Original Phase 1 Fixtures)",
        "",
        f"| Dimension | Archived Baseline (`{report['baseline_ref']}`) | Candidate (`{cand_label}`) |",
        "| --- | :---: | :---: |",
        f"| Phase 1 fixture identity match (bytes, SHA-256, group, canary) | — | **`{s['phase1_fixture_identity_verified']}`** |",
        f"| Structural risk signal coverage ({leak_cnt} leaks) | `{s['baseline_structural_coverage']}` | **`{s['candidate_structural_coverage']}`** |",
        f"| Explicit `--canary` confirmation ({leak_cnt} leaks) | `{s['baseline_canary_confirmation']}` | **`{s['candidate_canary_confirmation']}`** |",
        f"| Benign control false positives ({ctrl_cnt} controls) | `{s['baseline_benign_false_positives']}` ({b_fps}) | **`{s['candidate_benign_false_positives']}`** ({c_fps}) |",
        f"| Image-only boundary (`STUDY-IMG-01`) | `{img_row.get('baseline_risk')}` ({b_img_f} {b_img_lbl}) | **`{img_row.get('candidate_risk')}`** ({c_img_f} {c_img_lbl}, `image_only_unverified_without_ocr={img_row.get('candidate_image_only_signal')}`) |",
        f"| Phase 1 fixtures with changed output (`risk`, `findings`, `canary`, or `shared_signals`) | — | {changed_list} |",
        f"| Adversarial PDF-spec regression suite | — | **`{s['adversarial_pass_rate']}`** passed (`qpdf --check == ok`) |",
        f"| Overall verification gate | — | {gate_badge} |",
        "",
        f"## 2. Case-by-Case Phase 1 Comparison ({s['phase1_total_cases']} Synthetic Fixtures)",
        "",
        "Columns compare archived baseline vs. candidate across `risk_level`, `findings_count`, `findings` strings, `canary_confirmed`, and all 7 shared Phase 1 `signals`.",
        "",
        f"| Case ID | Group | Baseline (`{report['baseline_ref']}`) | Candidate (`{cand_label}`) | Changed (`risk`/`findings`/`canary`/`signals`)? |",
        "| --- | --- | :---: | :---: | :---: |",
    ]
    for r in report["phase1_comparisons"]:
        b_c = "hit" if r["baseline_canary"] is True else ("miss" if r["baseline_canary"] is False else "n/a")
        c_c = "hit" if r["candidate_canary"] is True else ("miss" if r["candidate_canary"] is False else "n/a")
        b_cell = f"`{r['baseline_risk']}` ({r['baseline_findings']}) / `{b_c}`"
        c_cell = f"`{r['candidate_risk']}` ({r['candidate_findings']}) / `{c_c}`"
        if r["changed"]:
            fields = ", ".join(r.get("changed_fields") or [])
            chg = f"**YES** (`{fields}`)" if fields else "**YES**"
        else:
            chg = "no"
        lines.append(f"| `{r['id']}` | `{r['group']}` | {b_cell} | {c_cell} | {chg} |")

    lines.extend([
        "",
        f"## 3. Additional PDF-Spec Adversarial Regression Matrix ({adv_total} Deterministic Fixtures)",
        "",
        f"All fixtures below are bit-deterministic, zero-PII, and verified clean by `qpdf --check` (`ok`, exit 0). {adv_conclusion}",
        "",
        "| Case ID | Category | `qpdf --check` | Expected Risk / Overlay | Actual Risk / Overlay | Result | Description |",
        "| --- | --- | :---: | :---: | :---: | :---: | --- |",
    ])
    for a in report["adversarial_regressions"]:
        exp_s = f"`{a['expected_risk']}` / `{a['expected_overlay_risk']}`"
        act_s = f"`{a['actual_risk']}` / `{a['actual_overlay_risk']}`"
        if a["expected_image_only_signal"] is not None:
            exp_s += f" / `img_only={a['expected_image_only_signal']}`"
            act_s += f" / `img_only={a['actual_image_only_signal']}`"
        status_s = "**PASS**" if a["passed"] else "**FAIL**"
        lines.append(
            f"| `{a['id']}` | `{a['category']}` | `{a['qpdf_check_status']}` | {exp_s} | {act_s} | {status_s} | {a['description']} |"
        )

    cand_ver = prov.get("cli_version", "unknown")
    pin_note = (
        f"Because both the archived Phase 1 baseline and this candidate report `{cand_ver}`, pin the candidate checkout to the exact Git commit SHA below before running:"
        if cand_ver == report["baseline_ref"]
        else "Pin the candidate checkout to the exact Git commit SHA below before running:"
    )

    lines.extend([
        "",
        "## 4. Reproduce Locally",
        "",
        f"Recorded host environment: {tool_summary}." if tool_summary else "Requires `python3`, `node`, and `qpdf` on `PATH`.",
        "",
        pin_note,
        "",
        "```bash",
        "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate",
        f"git -C /tmp/sophon-mcp-candidate checkout {pin_commit}",
        "",
        "python3 scripts/run_post_study_remediation_check.py \\",
        "  --candidate-bin /tmp/sophon-mcp-candidate/bin/audit-pdfs.mjs \\",
        f"  --candidate-ref \"{cand_label}\"",
        "```",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Phase 1.1 Post-Study Engineering Verification")
    ap.add_argument("--candidate-bin", required=True, help="Path to candidate sophon-pdf-audit CLI (.mjs or binary)")
    ap.add_argument("--candidate-ref", required=True, help="Caller-supplied label for candidate binary")
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON/Markdown artifacts")
    args = ap.parse_args()
    rep = run_post_study_verification(
        candidate_bin=args.candidate_bin,
        candidate_ref=args.candidate_ref,
        write_reports=not args.no_write,
    )
    print(json.dumps(rep["summary"], indent=2))
    sys.exit(0 if rep["summary"]["verification_passed"] else 1)


if __name__ == "__main__":
    main()
