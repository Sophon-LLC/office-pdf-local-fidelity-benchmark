#!/usr/bin/env python3
"""
Cross-Runtime Parity Verification (Node.js ESM vs. Python 3 Stdlib CLI):
  Reproducible 22-Fixture Audit of Sophon-LLC/sophon-mcp Across Both Zero-Dependency Runtimes

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Preserves the immutable Phase 1 baseline (`results/pdf-redaction-reliability-study.json`) verbatim,
verifies 16/16 Phase 1 fixture byte/SHA-256/group/canary identity, validates fresh `qpdf --check`
across all 22 fixtures (16 Phase 1 + 6 Phase 1.1 adversarial PDF-spec regressions), and executes
BOTH runtimes fail-closed with strict runtime-identity binding:
  1. Node.js zero-dep ESM CLI (`bin/audit-pdfs.mjs` verified as an existing .mjs entrypoint)
  2. Python 3 zero-dep stdlib CLI executed in isolated mode (`python3 -I`) with runtime assertion
     that `cli.py`, `core.py`, and `pdf_cmap.py` load exclusively from the hashed `sophon_pdf_audit/`

Compares all 22 fixtures on structured risk decisions (`risk_level`, `findings_count`, `canary_confirmed`)
and all 10 typed diagnostic signals, verifies both runtimes share the same verified Git revision,
checks every per-runtime correctness invariant dynamically from the case rows, and reports verbatim
finding prose wording differences transparently.

Usage:
  python3 scripts/run_cross_runtime_parity_check.py \
    --node-bin /path/to/sophon-mcp/bin/audit-pdfs.mjs \
    --python-src-dir /path/to/sophon-mcp/python \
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

import run_post_study_remediation_check as addendum
import run_redaction_reliability_study as phase1

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "cross-runtime-parity-report.json"
OUT_MD_PATH = RESULTS_DIR / "CROSS-RUNTIME-PARITY-REPORT.md"

PARITY_SIGNAL_KEYS = (
    "eof_markers",
    "cmap_fonts_decoded",
    "image_xobjects_count",
    "extracted_text_spans_count",
    "image_only_unverified_without_ocr",
    "possible_overlay_redaction_risk",
    "has_cropbox_and_mediabox",
    "has_acroform",
    "has_annotations",
    "has_xmp_metadata",
)

EXPECTED_PHASE1_COUNT = 16
EXPECTED_PHASE1_LEAKS = 7
EXPECTED_PHASE1_CONTROLS = 8
EXPECTED_ADV_COUNT = 6
EXPECTED_TOTAL_FIXTURES = EXPECTED_PHASE1_COUNT + EXPECTED_ADV_COUNT
PHASE1_1_JSON_PATH = addendum.OUT_JSON_PATH


def _load_expected_corpus_ids(
    baseline_path: Path = addendum.BASELINE_JSON_PATH,
    phase1_1_path: Path = PHASE1_1_JSON_PATH,
) -> tuple[frozenset[str], frozenset[str]]:
    """Load independent expected Phase 1 (16) and Phase 1.1 adversarial (6) fixture IDs from immutable artifacts."""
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
    return frozenset(p1_ids), frozenset(adv_ids)

_ISOLATED_PYTHON_LAUNCHER = """
import pathlib, sys
src_dir = pathlib.Path(sys.argv[1]).resolve(strict=True)
pkg_root = (src_dir / "sophon_pdf_audit").resolve(strict=True)
sys.path.insert(0, str(src_dir))
import sophon_pdf_audit.cli as _cli
import sophon_pdf_audit.core as _core
import sophon_pdf_audit.pdf_cmap as _cmap
for _mod in (_cli, _core, _cmap):
    _mf = getattr(_mod, "__file__", None)
    if not _mf:
        raise RuntimeError(f"module {_mod.__name__} has no __file__")
    _mp = pathlib.Path(_mf).resolve(strict=True)
    if pkg_root not in _mp.parents:
        raise RuntimeError(f"module {_mod.__name__} loaded outside {pkg_root}: {_mp}")
sys.exit(_cli.main(sys.argv[2:]))
""".strip()


def _validate_node_esm_entrypoint(node_bin: str | Path) -> Path:
    """Require the canonical existing regular Node.js ESM entrypoint (audit-pdfs.mjs) with sibling src/pdf-audit.mjs."""
    p = Path(node_bin)
    if not p.is_file():
        raise RuntimeError(f"Node ESM entrypoint does not exist as a regular file: {str(node_bin)!r}")
    resolved = p.resolve(strict=True)
    if resolved.name != "audit-pdfs.mjs":
        raise RuntimeError(
            f"Cross-runtime parity harness requires canonical Node.js ESM entrypoint 'audit-pdfs.mjs', got {resolved.name!r}"
        )
    repo_root = resolved.parent.parent if resolved.parent.name == "bin" else resolved.parent
    core_js = repo_root / "src" / "pdf-audit.mjs"
    if not core_js.is_file():
        raise RuntimeError(
            f"Node ESM entrypoint {resolved.name!r} missing required sibling implementation {core_js.name!r}"
        )
    return resolved


def _run_python_cli(python_src_dir: Path, cli_args: list[str], cwd: str | Path | None = None) -> subprocess.CompletedProcess:
    """Run sophon_pdf_audit.cli in isolated mode (-I) bound strictly to python_src_dir/sophon_pdf_audit."""
    resolved = Path(python_src_dir).resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    cmd = [sys.executable, "-I", "-c", _ISOLATED_PYTHON_LAUNCHER, str(resolved), *cli_args]
    return subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=str(cwd) if cwd is not None else None)


def _run_python_audit_raw(
    pdf_path: Path,
    python_src_dir: Path,
    canary: str | None = None,
    expected_bytes: int | None = None,
) -> dict:
    """Invoke Python stdlib sophon_pdf_audit.cli fail-closed in isolated mode and bind result to pdf_path + bytes."""
    if not pdf_path.is_file():
        raise RuntimeError(f"requested fixture does not exist as a regular file: {str(pdf_path)!r}")
    if expected_bytes is None:
        expected_bytes = pdf_path.stat().st_size
    if type(expected_bytes) is not int or expected_bytes < 0:
        raise RuntimeError(f"expected_bytes must be a nonnegative exact int, got {expected_bytes!r} on {pdf_path.name}")
    cli_args = ["--json", "--fail-on", "none"]
    if canary is not None:
        cli_args.append(f"--canary={canary}")
    cli_args.append(str(pdf_path))
    p = _run_python_cli(python_src_dir, cli_args)
    if p.returncode != 0:
        raise RuntimeError(f"Python CLI exited {p.returncode} on {pdf_path.name}: {p.stderr.strip()}")
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Python CLI returned invalid JSON on {pdf_path.name}: {exc}") from exc
    return addendum._validate_candidate_payload(
        data,
        pdf_path,
        expected_bytes=expected_bytes,
        expect_canary_bool=(canary is not None),
    )


def _run_runtime_case(
    pdf_path: Path,
    runtime: str,
    target: str | Path,
    expected_canary: str | None,
    expected_bytes: int,
) -> dict:
    """Execute structural + optional canary passes for either 'node' or 'python' runtime."""
    if runtime == "node":
        structural = addendum._run_candidate_audit_raw(
            pdf_path, str(target), canary=None, expected_bytes=expected_bytes
        )
        canary_confirmed = None
        if expected_canary is not None:
            canary_res = addendum._run_candidate_audit_raw(
                pdf_path, str(target), canary=expected_canary, expected_bytes=expected_bytes
            )
            canary_confirmed = canary_res["signals"]["canary_found_in_bytes"]
    elif runtime == "python":
        py_dir = Path(target)
        structural = _run_python_audit_raw(pdf_path, py_dir, canary=None, expected_bytes=expected_bytes)
        canary_confirmed = None
        if expected_canary is not None:
            canary_res = _run_python_audit_raw(pdf_path, py_dir, canary=expected_canary, expected_bytes=expected_bytes)
            canary_confirmed = canary_res["signals"]["canary_found_in_bytes"]
    else:
        raise ValueError(f"Unsupported runtime: {runtime!r}")

    sig = structural["signals"]
    return {
        "risk_level": structural["risk_level"],
        "findings_count": len(structural["findings"]),
        "findings": list(structural["findings"]),
        "canary_confirmed": canary_confirmed,
        "signals": {k: sig[k] for k in PARITY_SIGNAL_KEYS},
    }


def _collect_node_parity_provenance(node_bin: str | Path) -> dict:
    """Collect Node ESM provenance including full dependency digest (entrypoint, audit, cmap, cli-meta, package.json)."""
    resolved = _validate_node_esm_entrypoint(node_bin)
    base_prov = addendum._collect_candidate_provenance(str(resolved))
    repo_root = resolved.parent.parent if resolved.parent.name == "bin" else resolved.parent
    required_files = [
        ("bin/audit-pdfs.mjs", resolved),
        ("src/pdf-audit.mjs", repo_root / "src" / "pdf-audit.mjs"),
        ("src/pdf-cmap.mjs", repo_root / "src" / "pdf-cmap.mjs"),
        ("src/cli-meta.mjs", repo_root / "src" / "cli-meta.mjs"),
        ("package.json", repo_root / "package.json"),
    ]
    h = hashlib.sha256()
    for rel_label, fpath in required_files:
        if not fpath.is_file():
            raise RuntimeError(f"Expected Node runtime implementation file missing: {rel_label}")
        h.update(rel_label.encode("utf-8") + b"\0" + fpath.read_bytes() + b"\0")
    base_prov["full_source_tree_sha256_12"] = h.hexdigest()[:12]
    return base_prov


def _collect_python_provenance(python_src_dir: Path) -> dict:
    resolved = python_src_dir.resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    ver_proc = _run_python_cli(resolved, ["--version"])
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"Python CLI --version failed (rc={ver_proc.returncode}): {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    required_names = {"cli.py", "core.py", "pdf_cmap.py"}
    py_files = sorted(
        (p for p in pkg_dir.rglob("*.py") if "__pycache__" not in p.parts),
        key=lambda p: p.relative_to(pkg_dir).as_posix(),
    )
    present_names = {p.name for p in py_files}
    missing = sorted(required_names - present_names)
    if missing:
        raise RuntimeError(f"Expected Python implementation file(s) missing: {', '.join(missing)}")
    h = hashlib.sha256()
    for tf in py_files:
        rel = tf.relative_to(pkg_dir).as_posix()
        h.update(rel.encode("utf-8") + b"\0" + tf.read_bytes() + b"\0")
    source_tree_sha256_12 = h.hexdigest()[:12]

    git_commit = None
    git_commit_short = None
    git_dirty = None
    g_head = subprocess.run(
        ["git", "-C", str(resolved), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if g_head.returncode == 0 and g_head.stdout.strip():
        git_commit = g_head.stdout.strip()
        git_commit_short = git_commit[:7]
        g_st = subprocess.run(
            ["git", "-C", str(resolved), "--no-optional-locks", "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
        )
        if g_st.returncode == 0:
            git_dirty = bool(g_st.stdout.strip())

    return {
        "module_name": "sophon_pdf_audit.cli",
        "cli_version": cli_version,
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_commit_short,
        "git_dirty": git_dirty,
    }


def compare_runtime_outputs(node_out: dict, python_out: dict) -> dict:
    """Compare Node vs. Python structured decisions, all 10 typed signals, and human-readable finding prose."""
    mismatched_fields: list[str] = []
    for key in ("risk_level", "findings_count", "canary_confirmed"):
        if node_out[key] != python_out[key]:
            mismatched_fields.append(key)

    mismatched_signals: list[str] = []
    for sk in PARITY_SIGNAL_KEYS:
        if node_out["signals"][sk] != python_out["signals"][sk]:
            mismatched_signals.append(sk)

    structured_parity = (len(mismatched_fields) == 0) and (len(mismatched_signals) == 0)
    finding_text_exact_match = node_out["findings"] == python_out["findings"]
    return {
        "structured_parity": structured_parity,
        "mismatched_fields": mismatched_fields,
        "mismatched_signals": mismatched_signals,
        "finding_text_exact_match": finding_text_exact_match,
    }


def _case_invariant_failure_reason(case: dict, runtime_key: str) -> str | None:
    """Return a concise failure tag if a single case fails its expected invariant on runtime_key, else None."""
    rt = case[runtime_key]
    if case["suite"] == "phase1":
        if case["group"] == "leak":
            reasons = []
            if rt["risk_level"] not in ("high", "medium", "low"):
                reasons.append(f"risk={rt['risk_level']}")
            if rt["canary_confirmed"] is not True:
                reasons.append("canary=miss")
            return ", ".join(reasons) or None
        if case["group"] == "benign_control":
            if rt["risk_level"] != "clean":
                return f"fp:{rt['risk_level']}"
            return None
        if case["id"] == "STUDY-IMG-01":
            if rt["risk_level"] != "low" or rt["signals"]["image_only_unverified_without_ocr"] is not True:
                return "image_only_signal_failed"
            return None
    elif case["suite"] == "phase1_1_adversarial":
        reasons = []
        if rt["risk_level"] != case["expected_risk"]:
            reasons.append(f"risk={rt['risk_level']}!={case['expected_risk']}")
        if rt["signals"]["possible_overlay_redaction_risk"] != case["expected_overlay_risk"]:
            reasons.append(
                f"overlay={rt['signals']['possible_overlay_redaction_risk']}!={case['expected_overlay_risk']}"
            )
        if (
            case["expected_image_only_signal"] is not None
            and rt["signals"]["image_only_unverified_without_ocr"] != case["expected_image_only_signal"]
        ):
            reasons.append(
                f"img_only={rt['signals']['image_only_unverified_without_ocr']}!={case['expected_image_only_signal']}"
            )
        return ", ".join(reasons) or None
    return None


def _evaluate_runtime_invariants(
    cases: list[dict],
    runtime_key: str,
    expected_adv_ids: frozenset[str] | None = None,
) -> dict:
    if expected_adv_ids is None:
        _, expected_adv_ids = _load_expected_corpus_ids()
    p1_cases = [c for c in cases if c["suite"] == "phase1"]
    p1_leaks = [c for c in p1_cases if c["group"] == "leak"]
    p1_controls = [c for c in p1_cases if c["group"] == "benign_control"]
    p1_imgs = [c for c in p1_cases if c["id"] == "STUDY-IMG-01"]
    adv_cases = [c for c in cases if c["suite"] == "phase1_1_adversarial"]

    leak_failed = [c["id"] for c in p1_leaks if c[runtime_key]["risk_level"] not in ("high", "medium", "low")]
    canary_failed = [c["id"] for c in p1_leaks if c[runtime_key]["canary_confirmed"] is not True]
    fp_ids = [c["id"] for c in p1_controls if c[runtime_key]["risk_level"] != "clean"]
    img_ok = (
        len(p1_imgs) == 1
        and p1_imgs[0][runtime_key]["risk_level"] == "low"
        and p1_imgs[0][runtime_key]["signals"]["image_only_unverified_without_ocr"] is True
    )
    adv_failed = [c["id"] for c in adv_cases if _case_invariant_failure_reason(c, runtime_key) is not None]

    leaks_detected = len(p1_leaks) - len(leak_failed)
    canary_hits = len(p1_leaks) - len(canary_failed)
    adv_passed = len(adv_cases) - len(adv_failed)

    adv_ids_seen = [c["id"] for c in adv_cases]
    adv_set_exact = (
        len(adv_ids_seen) == EXPECTED_ADV_COUNT
        and len(set(adv_ids_seen)) == EXPECTED_ADV_COUNT
        and set(adv_ids_seen) == expected_adv_ids
    )

    struct_ok = (
        len(p1_leaks) == EXPECTED_PHASE1_LEAKS
        and len({c["id"] for c in p1_leaks}) == EXPECTED_PHASE1_LEAKS
        and len(leak_failed) == 0
    )
    canary_ok = (
        len(p1_leaks) == EXPECTED_PHASE1_LEAKS
        and len({c["id"] for c in p1_leaks}) == EXPECTED_PHASE1_LEAKS
        and len(canary_failed) == 0
    )
    zero_fp = (
        len(p1_controls) == EXPECTED_PHASE1_CONTROLS
        and len({c["id"] for c in p1_controls}) == EXPECTED_PHASE1_CONTROLS
        and len(fp_ids) == 0
    )
    adv_ok = adv_set_exact and len(adv_failed) == 0

    return {
        "phase1_leaks_detected": leaks_detected,
        "phase1_leaks_total": len(p1_leaks),
        "phase1_leaks_failed_ids": leak_failed,
        "phase1_leaks_7_of_7": struct_ok,
        "phase1_canary_hits": canary_hits,
        "phase1_canary_total": len(p1_leaks),
        "phase1_canary_failed_ids": canary_failed,
        "phase1_canary_7_of_7": canary_ok,
        "phase1_benign_fp": len(fp_ids),
        "phase1_benign_total": len(p1_controls),
        "phase1_benign_fp_ids": fp_ids,
        "phase1_benign_0_of_8_fp": zero_fp,
        "phase1_image_only_signal_active": img_ok,
        "adversarial_passed": adv_passed,
        "adversarial_total": len(adv_cases),
        "adversarial_failed_ids": adv_failed,
        "adversarial_6_of_6": adv_ok,
    }


def build_cross_runtime_summary(
    case_rows: list[dict],
    node_prov: dict,
    py_prov: dict,
    phase1_identity_verified: bool = True,
    expected_phase1_ids: frozenset[str] | None = None,
    expected_adv_ids: frozenset[str] | None = None,
) -> tuple[dict, bool]:
    """Aggregate summary, independent 16/6/22 corpus gates, clean-checkout gates, and per-runtime invariants."""
    if expected_phase1_ids is None or expected_adv_ids is None:
        loaded_p1, loaded_adv = _load_expected_corpus_ids()
        if expected_phase1_ids is None:
            expected_phase1_ids = loaded_p1
        if expected_adv_ids is None:
            expected_adv_ids = loaded_adv

    total = len(case_rows)
    p1_rows = [r for r in case_rows if r["suite"] == "phase1"]
    adv_rows = [r for r in case_rows if r["suite"] == "phase1_1_adversarial"]

    p1_ids = [r["id"] for r in p1_rows]
    adv_ids = [r["id"] for r in adv_rows]
    all_ids = [r["id"] for r in case_rows]
    corpus_complete = (
        len(p1_rows) == EXPECTED_PHASE1_COUNT
        and len(set(p1_ids)) == EXPECTED_PHASE1_COUNT
        and set(p1_ids) == expected_phase1_ids
        and len(adv_rows) == EXPECTED_ADV_COUNT
        and len(set(adv_ids)) == EXPECTED_ADV_COUNT
        and set(adv_ids) == expected_adv_ids
        and total == EXPECTED_TOTAL_FIXTURES
        and len(set(all_ids)) == EXPECTED_TOTAL_FIXTURES
    )

    structured_matches = sum(1 for r in case_rows if r["structured_parity"])
    finding_text_matches = sum(1 for r in case_rows if r["finding_text_exact_match"])
    divergent_ids = [r["id"] for r in case_rows if not r["structured_parity"]]
    prose_diff_ids = [r["id"] for r in case_rows if r["structured_parity"] and not r["finding_text_exact_match"]]

    node_inv = _evaluate_runtime_invariants(case_rows, "node", expected_adv_ids=expected_adv_ids)
    py_inv = _evaluate_runtime_invariants(case_rows, "python", expected_adv_ids=expected_adv_ids)
    same_git_commit = bool(
        node_prov.get("git_commit")
        and py_prov.get("git_commit")
        and node_prov.get("git_commit") == py_prov.get("git_commit")
    )
    clean_git_checkouts = node_prov.get("git_dirty") is False and py_prov.get("git_dirty") is False

    node_gate_ok = all(
        node_inv[k]
        for k in (
            "phase1_leaks_7_of_7",
            "phase1_canary_7_of_7",
            "phase1_benign_0_of_8_fp",
            "phase1_image_only_signal_active",
            "adversarial_6_of_6",
        )
    )
    py_gate_ok = all(
        py_inv[k]
        for k in (
            "phase1_leaks_7_of_7",
            "phase1_canary_7_of_7",
            "phase1_benign_0_of_8_fp",
            "phase1_image_only_signal_active",
            "adversarial_6_of_6",
        )
    )

    verification_checks = {
        "phase1_fixture_identity_16_of_16": bool(phase1_identity_verified),
        "expected_22_fixture_corpus_complete": corpus_complete,
        "same_git_commit": same_git_commit,
        "clean_git_checkouts": clean_git_checkouts,
        "all_22_structured_parity": corpus_complete and structured_matches == EXPECTED_TOTAL_FIXTURES,
        "node_all_invariants_passed": node_gate_ok,
        "python_all_invariants_passed": py_gate_ok,
    }
    verification_passed = all(verification_checks.values())

    summary = {
        "total_fixtures": total,
        "phase1_fixtures": len(p1_rows),
        "adversarial_fixtures": len(adv_rows),
        "structured_parity_matches": structured_matches,
        "structured_parity_rate": f"{structured_matches}/{total}",
        "divergent_case_ids": divergent_ids,
        "finding_text_exact_matches": finding_text_matches,
        "finding_text_exact_rate": f"{finding_text_matches}/{total}",
        "prose_only_diff_case_ids": prose_diff_ids,
        "node_invariants": node_inv,
        "python_invariants": py_inv,
        "verification_checks": verification_checks,
        "verification_passed": verification_passed,
    }
    return summary, same_git_commit


def run_cross_runtime_parity_check(
    node_bin: str,
    python_src_dir: str | Path,
    candidate_ref: str,
    baseline_path: Path = addendum.BASELINE_JSON_PATH,
    write_reports: bool = True,
) -> dict:
    if not shutil.which("qpdf"):
        raise RuntimeError("qpdf must be installed to run cross-runtime parity verification")
    if not shutil.which("node"):
        raise RuntimeError("node must be installed to run cross-runtime parity verification")

    node_resolved = _validate_node_esm_entrypoint(node_bin)
    py_dir = Path(python_src_dir).resolve(strict=True)
    expected_p1_ids, expected_adv_ids = _load_expected_corpus_ids(baseline_path=baseline_path)
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    node_prov = _collect_node_parity_provenance(node_resolved)
    py_prov = _collect_python_provenance(py_dir)

    case_rows: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        local_specs = addendum._build_phase1_fixture_specs(td_path)
        local_by_id = addendum._verify_phase1_fixture_identity(baseline["detection_cases"], local_specs)

        # 1. All 16 original Phase 1 fixtures (with fresh qpdf --check on every fixture)
        for base_case in baseline["detection_cases"]:
            cid = base_case["id"]
            l_spec = local_by_id[cid]
            qpdf_st = phase1._qpdf_check(l_spec["path"])
            if qpdf_st != "ok":
                raise RuntimeError(f"Phase 1 fixture {cid} failed fresh qpdf --check: {qpdf_st}")
            node_out = _run_runtime_case(l_spec["path"], "node", node_resolved, l_spec["expected_canary"], l_spec["bytes"])
            py_out = _run_runtime_case(l_spec["path"], "python", py_dir, l_spec["expected_canary"], l_spec["bytes"])
            cmp_res = compare_runtime_outputs(node_out, py_out)
            case_rows.append({
                "id": cid,
                "suite": "phase1",
                "group": l_spec["group"],
                "bytes": l_spec["bytes"],
                "sha256_12": l_spec["sha256_12"],
                "qpdf_check_status": qpdf_st,
                "node": node_out,
                "python": py_out,
                **cmp_res,
            })

        # 2. All 6 Phase 1.1 adversarial PDF-spec regression fixtures (imported from single source of truth)
        adv_blobs = addendum.generate_adversarial_regression_blobs()
        for aid, category, exp_risk, exp_overlay, exp_img_only, desc in addendum.ADV_REGRESSION_SPECS:
            payload = adv_blobs[aid]
            fp = td_path / f"{aid}.pdf"
            fp.write_bytes(payload)
            qpdf_st = phase1._qpdf_check(fp)
            if qpdf_st != "ok":
                raise RuntimeError(f"Adversarial fixture {aid} failed qpdf --check: {qpdf_st}")
            node_out = _run_runtime_case(fp, "node", node_resolved, None, len(payload))
            py_out = _run_runtime_case(fp, "python", py_dir, None, len(payload))
            cmp_res = compare_runtime_outputs(node_out, py_out)
            case_rows.append({
                "id": aid,
                "suite": "phase1_1_adversarial",
                "group": category,
                "description": desc,
                "bytes": len(payload),
                "sha256_12": hashlib.sha256(payload).hexdigest()[:12],
                "qpdf_check_status": qpdf_st,
                "expected_risk": exp_risk,
                "expected_overlay_risk": exp_overlay,
                "expected_image_only_signal": exp_img_only,
                "node": node_out,
                "python": py_out,
                **cmp_res,
            })

    summary, same_git_commit = build_cross_runtime_summary(
        case_rows,
        node_prov,
        py_prov,
        phase1_identity_verified=True,
        expected_phase1_ids=expected_p1_ids,
        expected_adv_ids=expected_adv_ids,
    )

    report = {
        "study": "Cross-Runtime Parity Verification (Zero-Dependency Node.js ESM vs. Python 3 Stdlib CLI)",
        "methodology_boundary": (
            "100% deterministic, zero-PII synthetic PDF corpus (16 original Phase 1 fixtures verified against the immutable "
            "v1.14.5 baseline + 6 qpdf-clean Phase 1.1 adversarial PDF-spec regression fixtures; fresh qpdf --check executed on all 22). "
            "Measures exact parity on structured risk decisions, canary confirmation, and all 10 typed signals across both runtimes; "
            "finding prose wording differences are reported separately."
        ),
        "candidate_label": candidate_ref,
        "node_provenance": node_prov,
        "python_provenance": py_prov,
        "same_git_commit": same_git_commit,
        "host_tool_versions": addendum._host_tool_versions(),
        "compared_signals": list(PARITY_SIGNAL_KEYS),
        "summary": summary,
        "cases": case_rows,
    }

    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_cross_runtime_markdown(report), encoding="utf-8")
    return report


def _format_invariant_metrics(inv: dict) -> str:
    """Format measured per-runtime invariant counts dynamically from summary data (never hardcoded)."""
    leak_str = f"`{inv['phase1_leaks_detected']}/{inv['phase1_leaks_total']}` leaks"
    if inv.get("phase1_leaks_failed_ids"):
        leak_str += f" (missed: {', '.join(inv['phase1_leaks_failed_ids'])})"
    canary_str = f"`{inv['phase1_canary_hits']}/{inv['phase1_canary_total']}` canary"
    if inv.get("phase1_canary_failed_ids"):
        canary_str += f" (missed: {', '.join(inv['phase1_canary_failed_ids'])})"
    fp_str = f"`{inv['phase1_benign_fp']}/{inv['phase1_benign_total']}` FPs"
    if inv.get("phase1_benign_fp_ids"):
        fp_str += f" (FP: {', '.join(inv['phase1_benign_fp_ids'])})"
    img_str = "`STUDY-IMG-01` OK" if inv.get("phase1_image_only_signal_active") else "`STUDY-IMG-01` FAIL"
    adv_str = f"`{inv['adversarial_passed']}/{inv['adversarial_total']}` adv"
    if inv.get("adversarial_failed_ids"):
        adv_str += f" (failed: {', '.join(inv['adversarial_failed_ids'])})"
    return f"{leak_str}, {canary_str}, {fp_str}, {img_str}, {adv_str}"


def render_cross_runtime_markdown(report: dict) -> str:
    s = report["summary"]
    checks = s.get("verification_checks") or {}
    np = report.get("node_provenance") or {}
    pp = report.get("python_provenance") or {}
    tools = report.get("host_tool_versions") or {}
    sig_count = len(report["compared_signals"])
    gate_badge = "**PASS**" if s.get("verification_passed") else "**FAIL**"
    div_list = ", ".join(f"`{cid}`" for cid in s.get("divergent_case_ids", [])) or "none"
    prose_list = ", ".join(f"`{cid}`" for cid in s.get("prose_only_diff_case_ids", [])) or "none"

    node_commit = np.get("git_commit")
    py_commit = pp.get("git_commit")
    same_commit = bool(report.get("same_git_commit"))
    tool_summary = ", ".join(f"`{k}`: `{v}`" for k, v in tools.items())

    node_dirty_note = ", dirty=true" if np.get("git_dirty") else ""
    py_dirty_note = ", dirty=true" if pp.get("git_dirty") else ""
    commit_alignment = "same Git commit" if same_commit else "different/unverified Git commits"

    if s["structured_parity_matches"] == s["total_fixtures"] and s.get("verification_passed"):
        parity_note = (
            f"All **{s['structured_parity_rate']}** tested fixtures achieved **100% structured parity** between "
            f"the zero-dependency Node.js CLI and the zero-dependency Python 3 stdlib CLI across `risk_level`, "
            f"`findings_count`, explicit `--canary` confirmation, and all **{sig_count}** typed signals, "
            f"passing every invariant and corpus-completeness gate on both runtimes."
        )
    elif s["structured_parity_matches"] == s["total_fixtures"]:
        failed_gates = [k for k, v in checks.items() if not v]
        parity_note = (
            f"**VERIFICATION FAILED**: Both runtimes matched on **{s['structured_parity_rate']}** fixtures, "
            f"but verification gate(s) failed: `{'`, `'.join(failed_gates) or 'unknown'}`."
        )
    else:
        parity_note = (
            f"**PARITY MISMATCH DETECTED**: Only **{s['structured_parity_rate']}** tested fixtures matched between "
            f"Node.js and Python (`{div_list}` diverged)."
        )

    node_metrics = _format_invariant_metrics(s["node_invariants"])
    py_metrics = _format_invariant_metrics(s["python_invariants"])
    node_digest = np.get("full_source_tree_sha256_12") or np.get("source_tree_sha256_12", "n/a")

    lines = [
        "# Cross-Runtime Parity Verification (Node.js ESM vs. Python 3 Stdlib)",
        "",
        f"> **Verified Dual-Runtime Provenance ({commit_alignment})**: Candidate label **`{report['candidate_label']}`** · "
        f"Node CLI `--version`: `{np.get('cli_version', 'unknown')}` (full source digest `{node_digest}`, "
        f"Git HEAD `{node_commit or 'n/a'}`{node_dirty_note}) · Python CLI `--version`: `{pp.get('cli_version', 'unknown')}` "
        f"(source digest `{pp.get('source_tree_sha256_12', 'n/a')}`, Git HEAD `{py_commit or 'n/a'}`{py_dirty_note}). "
        f"Machine-readable data: [`cross-runtime-parity-report.json`](cross-runtime-parity-report.json).",
        "",
        parity_note,
        "",
        f"## 1. Parity Summary ({s['total_fixtures']} Deterministic Synthetic PDF Fixtures)",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total fixtures audited (`{s['phase1_fixtures']}` Phase 1 + `{s['adversarial_fixtures']}` Phase 1.1 adversarial; expected `{EXPECTED_TOTAL_FIXTURES}`) | **`{s['total_fixtures']}`** (`{'PASS' if checks.get('expected_22_fixture_corpus_complete') else 'FAIL'}`) |",
        f"| Same verified clean Git revision (`node` == `python`, `dirty=false`) | `{'PASS' if (checks.get('same_git_commit') and checks.get('clean_git_checkouts')) else 'FAIL'}` |",
        f"| Structured decision & {sig_count}-signal parity (Node vs. Python) | **`{s['structured_parity_rate']}`** |",
        f"| Divergent fixtures (structured or typed signal mismatch) | {div_list} |",
        f"| Verbatim finding prose string match (informational) | `{s['finding_text_exact_rate']}` (prose-only wording diffs: {prose_list}) |",
        f"| Node CLI measured invariants ({node_metrics}) | `{'PASS' if checks.get('node_all_invariants_passed') else 'FAIL'}` |",
        f"| Python stdlib CLI measured invariants ({py_metrics}) | `{'PASS' if checks.get('python_all_invariants_passed') else 'FAIL'}` |",
        f"| Overall cross-runtime parity gate | {gate_badge} |",
        "",
        f"## 2. Case-by-Case Cross-Runtime Matrix ({s['total_fixtures']} Fixtures)",
        "",
        f"| Case ID | Suite / Group | Node (`risk` / `findings` / `canary`) | Python (`risk` / `findings` / `canary`) | Structured & {sig_count}-Signal Parity | Prose Match |",
        "| --- | --- | :---: | :---: | :---: | :---: |",
    ]

    for r in report["cases"]:
        n_c = "hit" if r["node"]["canary_confirmed"] is True else ("miss" if r["node"]["canary_confirmed"] is False else "n/a")
        p_c = "hit" if r["python"]["canary_confirmed"] is True else ("miss" if r["python"]["canary_confirmed"] is False else "n/a")
        n_cell = f"`{r['node']['risk_level']}` ({r['node']['findings_count']}) / `{n_c}`"
        p_cell = f"`{r['python']['risk_level']}` ({r['python']['findings_count']}) / `{p_c}`"
        n_inv_fail = _case_invariant_failure_reason(r, "node")
        p_inv_fail = _case_invariant_failure_reason(r, "python")
        inv_notes = []
        if n_inv_fail:
            inv_notes.append(f"node:{n_inv_fail}")
        if p_inv_fail:
            inv_notes.append(f"python:{p_inv_fail}")

        if r["structured_parity"]:
            par_cell = f"**MATCH** (invariant fail: `{'; '.join(inv_notes)}`)" if inv_notes else "**MATCH**"
        else:
            diffs = ", ".join(r["mismatched_fields"] + r["mismatched_signals"])
            par_cell = f"**DIFF** (`{diffs}`)"
            if inv_notes:
                par_cell += f" (invariant fail: `{'; '.join(inv_notes)}`)"
        prose_cell = "exact" if r["finding_text_exact_match"] else "wording diff"
        lines.append(
            f"| `{r['id']}` | `{r['suite']}` / `{r['group']}` | {n_cell} | {p_cell} | {par_cell} | {prose_cell} |"
        )

    lines.extend([
        "",
        "## 3. Reproduce Locally",
        "",
        f"Recorded host environment: {tool_summary}." if tool_summary else "Requires `python3`, `node`, and `qpdf` on `PATH`.",
        "",
        "```bash",
    ])
    if same_commit and node_commit:
        lines.extend([
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate",
            f"git -C /tmp/sophon-mcp-candidate checkout {node_commit}",
            "",
            "python3 scripts/run_cross_runtime_parity_check.py \\",
            "  --node-bin /tmp/sophon-mcp-candidate/bin/audit-pdfs.mjs \\",
            "  --python-src-dir /tmp/sophon-mcp-candidate/python \\",
            f"  --candidate-ref \"{report['candidate_label']}\"",
        ])
    else:
        lines.extend([
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-node",
            f"git -C /tmp/sophon-mcp-node checkout {node_commit or '<NODE_COMMIT_SHA>'}",
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-python",
            f"git -C /tmp/sophon-mcp-python checkout {py_commit or '<PYTHON_COMMIT_SHA>'}",
            "",
            "python3 scripts/run_cross_runtime_parity_check.py \\",
            "  --node-bin /tmp/sophon-mcp-node/bin/audit-pdfs.mjs \\",
            "  --python-src-dir /tmp/sophon-mcp-python/python \\",
            f"  --candidate-ref \"{report['candidate_label']}\"",
        ])
    lines.extend(["```", ""])
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run 22-fixture Node.js vs. Python stdlib cross-runtime parity check")
    ap.add_argument("--node-bin", required=True, help="Path to Node.js sophon-pdf-audit entrypoint (.mjs)")
    ap.add_argument("--python-src-dir", required=True, help="Path to Python package root containing sophon_pdf_audit/")
    ap.add_argument("--candidate-ref", required=True, help="Caller-supplied label for candidate checkout")
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON/Markdown artifacts")
    args = ap.parse_args()
    rep = run_cross_runtime_parity_check(
        node_bin=args.node_bin,
        python_src_dir=args.python_src_dir,
        candidate_ref=args.candidate_ref,
        write_reports=not args.no_write,
    )
    print(json.dumps(rep["summary"], indent=2))
    sys.exit(0 if rep["summary"]["verification_passed"] else 1)


if __name__ == "__main__":
    main()
