#!/usr/bin/env python3
"""
Cross-Runtime Parity Verification (Node.js ESM vs. Python 3 Stdlib CLI):
  Reproducible 22-Fixture Audit of Sophon-LLC/sophon-mcp Across Both Zero-Dependency Runtimes

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Preserves the immutable Phase 1 baseline (`results/pdf-redaction-reliability-study.json`) verbatim,
verifies 16/16 Phase 1 fixture byte/SHA-256/group/canary identity, validates 6/6 qpdf-clean
adversarial PDF-spec regression fixtures, and executes BOTH runtimes fail-closed:
  1. Node.js zero-dep CLI (`bin/audit-pdfs.mjs`)
  2. Python 3 zero-dep stdlib CLI (`python3 -m sophon_pdf_audit.cli` via `PYTHONPATH=<python_src_dir>`)

Compares all 22 fixtures on structured risk decisions (`risk_level`, `findings_count`, `canary_confirmed`)
and all 10 typed diagnostic signals (`eof_markers`, `cmap_fonts_decoded`, `image_xobjects_count`,
`extracted_text_spans_count`, `image_only_unverified_without_ocr`, `possible_overlay_redaction_risk`,
`has_cropbox_and_mediabox`, `has_acroform`, `has_annotations`, `has_xmp_metadata`), while also reporting
human-readable finding prose string differences transparently.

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
import os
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

ADV_REGRESSION_SPECS = (
    ("ADV-MULTI-TR-01", "evasion", "high", True, None, "Multi-stream /Contents [4 0 R 5 0 R] inheriting 3 Tr invisible text over dark rect"),
    ("ADV-STROKE-2TR-01", "evasion", "high", True, None, "Thick black stroke (0 G 5 w 2 Tr) covering white fill over dark rect"),
    ("ADV-SINGULAR-TM-01", "evasion", "high", True, None, "Degenerate collinear text matrix (1 0 1 0 20 30 Tm, det=0) collapsing glyphs over dark rect (structural risk check)"),
    ("ADV-EXTGS-RESTORE-01", "benign_control", "clean", False, None, "Per-page /ExtGState /B (/ca 0.25) gs followed by /A (/ca 1) gs restored opacity"),
    ("ADV-EXTGS-STICKY-BM-01", "evasion", "high", True, None, "Per-page /ExtGState /C (/ca 0.25 /BM /Multiply) gs followed by /A (/ca 1) gs sticky blend mode"),
    ("ADV-INDIRECT-IMG-01", "non_ocr_boundary", "low", False, True, "Image-only PDF with indirect /Subtype 6 0 R -> /Image and zero text operators"),
)


def _python_env(python_src_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    resolved = str(python_src_dir.resolve())
    env["PYTHONPATH"] = f"{resolved}{os.pathsep}{existing}" if existing else resolved
    return env


def _run_python_audit_raw(
    pdf_path: Path,
    python_src_dir: Path,
    canary: str | None = None,
    expected_bytes: int | None = None,
) -> dict:
    """Invoke Python stdlib sophon_pdf_audit.cli fail-closed and bind result to pdf_path + expected_bytes."""
    if expected_bytes is None and pdf_path.is_file():
        expected_bytes = pdf_path.stat().st_size
    cmd = [sys.executable, "-m", "sophon_pdf_audit.cli", "--json", "--fail-on", "none"]
    if canary is not None:
        cmd.append(f"--canary={canary}")
    cmd.append(str(pdf_path))
    p = subprocess.run(cmd, capture_output=True, text=True, check=False, env=_python_env(python_src_dir))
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


def _collect_python_provenance(python_src_dir: Path) -> dict:
    resolved = python_src_dir.resolve()
    pkg_dir = resolved / "sophon_pdf_audit"
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    ver_proc = subprocess.run(
        [sys.executable, "-m", "sophon_pdf_audit.cli", "--version"],
        capture_output=True,
        text=True,
        check=False,
        env=_python_env(resolved),
    )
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


def _evaluate_runtime_invariants(cases: list[dict], runtime_key: str) -> dict[str, bool]:
    p1_leaks = [c for c in cases if c["suite"] == "phase1" and c["group"] == "leak"]
    p1_controls = [c for c in cases if c["suite"] == "phase1" and c["group"] == "benign_control"]
    p1_img = next(c for c in cases if c["id"] == "STUDY-IMG-01")
    adv_cases = [c for c in cases if c["suite"] == "phase1_1_adversarial"]

    struct_ok = all(c[runtime_key]["risk_level"] in ("high", "medium", "low") for c in p1_leaks)
    canary_ok = all(c[runtime_key]["canary_confirmed"] is True for c in p1_leaks)
    zero_fp = all(c[runtime_key]["risk_level"] == "clean" for c in p1_controls)
    img_ok = (
        p1_img[runtime_key]["risk_level"] == "low"
        and p1_img[runtime_key]["signals"]["image_only_unverified_without_ocr"] is True
    )
    adv_ok = all(
        c[runtime_key]["risk_level"] == c["expected_risk"]
        and c[runtime_key]["signals"]["possible_overlay_redaction_risk"] == c["expected_overlay_risk"]
        and (
            c["expected_image_only_signal"] is None
            or c[runtime_key]["signals"]["image_only_unverified_without_ocr"] == c["expected_image_only_signal"]
        )
        for c in adv_cases
    )
    return {
        "phase1_leaks_7_of_7": struct_ok,
        "phase1_canary_7_of_7": canary_ok,
        "phase1_benign_0_of_8_fp": zero_fp,
        "phase1_image_only_signal_active": img_ok,
        "adversarial_6_of_6": adv_ok,
    }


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

    py_dir = Path(python_src_dir)
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    node_prov = addendum._collect_candidate_provenance(node_bin)
    py_prov = _collect_python_provenance(py_dir)

    case_rows: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        local_specs = addendum._build_phase1_fixture_specs(td_path)
        local_by_id = addendum._verify_phase1_fixture_identity(baseline["detection_cases"], local_specs)

        # 1. All 16 original Phase 1 fixtures
        for base_case in baseline["detection_cases"]:
            cid = base_case["id"]
            l_spec = local_by_id[cid]
            node_out = _run_runtime_case(l_spec["path"], "node", node_bin, l_spec["expected_canary"], l_spec["bytes"])
            py_out = _run_runtime_case(l_spec["path"], "python", py_dir, l_spec["expected_canary"], l_spec["bytes"])
            cmp_res = compare_runtime_outputs(node_out, py_out)
            case_rows.append({
                "id": cid,
                "suite": "phase1",
                "group": l_spec["group"],
                "bytes": l_spec["bytes"],
                "sha256_12": l_spec["sha256_12"],
                "qpdf_check_status": base_case.get("qpdf_check_status", "ok"),
                "node": node_out,
                "python": py_out,
                **cmp_res,
            })

        # 2. All 6 Phase 1.1 adversarial PDF-spec regression fixtures
        adv_blobs = addendum.generate_adversarial_regression_blobs()
        for aid, category, exp_risk, exp_overlay, exp_img_only, desc in ADV_REGRESSION_SPECS:
            payload = adv_blobs[aid]
            fp = td_path / f"{aid}.pdf"
            fp.write_bytes(payload)
            qpdf_st = phase1._qpdf_check(fp)
            if qpdf_st != "ok":
                raise RuntimeError(f"Adversarial fixture {aid} failed qpdf --check: {qpdf_st}")
            node_out = _run_runtime_case(fp, "node", node_bin, None, len(payload))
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

    total = len(case_rows)
    structured_matches = sum(1 for r in case_rows if r["structured_parity"])
    finding_text_matches = sum(1 for r in case_rows if r["finding_text_exact_match"])
    divergent_ids = [r["id"] for r in case_rows if not r["structured_parity"]]
    prose_diff_ids = [r["id"] for r in case_rows if r["structured_parity"] and not r["finding_text_exact_match"]]

    node_inv = _evaluate_runtime_invariants(case_rows, "node")
    py_inv = _evaluate_runtime_invariants(case_rows, "python")
    same_git_commit = (
        node_prov.get("git_commit") is not None
        and node_prov.get("git_commit") == py_prov.get("git_commit")
    )

    verification_checks = {
        "phase1_fixture_identity_16_of_16": True,
        "all_22_structured_parity": structured_matches == total,
        "node_all_invariants_passed": all(node_inv.values()),
        "python_all_invariants_passed": all(py_inv.values()),
    }
    verification_passed = all(verification_checks.values())

    report = {
        "study": "Cross-Runtime Parity Verification (Zero-Dependency Node.js ESM vs. Python 3 Stdlib CLI)",
        "methodology_boundary": (
            "100% deterministic, zero-PII synthetic PDF corpus (16 original Phase 1 fixtures verified against the immutable "
            "v1.14.5 baseline + 6 qpdf-clean Phase 1.1 adversarial PDF-spec regression fixtures). Measures exact parity on "
            "structured risk decisions, canary confirmation, and all 10 typed signals across both runtimes; finding prose "
            "wording differences are reported separately."
        ),
        "candidate_label": candidate_ref,
        "node_provenance": node_prov,
        "python_provenance": py_prov,
        "same_git_commit": same_git_commit,
        "host_tool_versions": addendum._host_tool_versions(),
        "compared_signals": list(PARITY_SIGNAL_KEYS),
        "summary": {
            "total_fixtures": total,
            "phase1_fixtures": sum(1 for r in case_rows if r["suite"] == "phase1"),
            "adversarial_fixtures": sum(1 for r in case_rows if r["suite"] == "phase1_1_adversarial"),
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
        },
        "cases": case_rows,
    }

    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_cross_runtime_markdown(report), encoding="utf-8")
    return report


def render_cross_runtime_markdown(report: dict) -> str:
    s = report["summary"]
    np = report.get("node_provenance") or {}
    pp = report.get("python_provenance") or {}
    tools = report.get("host_tool_versions") or {}
    gate_badge = "**PASS**" if s.get("verification_passed") else "**FAIL**"
    div_list = ", ".join(f"`{cid}`" for cid in s.get("divergent_case_ids", [])) or "none"
    prose_list = ", ".join(f"`{cid}`" for cid in s.get("prose_only_diff_case_ids", [])) or "none"

    pin_commit = np.get("git_commit") or pp.get("git_commit") or "<CANDIDATE_COMMIT_SHA>"
    tool_summary = ", ".join(f"`{k}`: `{v}`" for k, v in tools.items())

    node_dirty_note = ", dirty=true" if np.get("git_dirty") else ""
    py_dirty_note = ", dirty=true" if pp.get("git_dirty") else ""
    commit_alignment = "same Git commit" if report.get("same_git_commit") else "different/unverified Git commits"

    if s["structured_parity_matches"] == s["total_fixtures"] and s.get("verification_passed"):
        parity_note = (
            f"All **{s['structured_parity_rate']}** tested fixtures achieved **100% structured parity** between "
            f"the zero-dependency Node.js CLI and the zero-dependency Python 3 stdlib CLI across `risk_level`, "
            f"`findings_count`, explicit `--canary` confirmation, and all **{len(report['compared_signals'])}** typed signals, "
            f"passing every invariant gate on both runtimes."
        )
    elif s["structured_parity_matches"] == s["total_fixtures"]:
        parity_note = (
            f"**VERIFICATION FAILED**: Both runtimes matched on **{s['structured_parity_rate']}** fixtures, "
            f"but one or more correctness invariants failed "
            f"(Node invariants: `{'PASS' if s['verification_checks'].get('node_all_invariants_passed') else 'FAIL'}`, "
            f"Python invariants: `{'PASS' if s['verification_checks'].get('python_all_invariants_passed') else 'FAIL'}`)."
        )
    else:
        parity_note = (
            f"**PARITY MISMATCH DETECTED**: Only **{s['structured_parity_rate']}** tested fixtures matched between "
            f"Node.js and Python (`{div_list}` diverged)."
        )

    lines = [
        "# Cross-Runtime Parity Verification (Node.js ESM vs. Python 3 Stdlib)",
        "",
        f"> **Verified Dual-Runtime Provenance ({commit_alignment})**: Candidate label **`{report['candidate_label']}`** · "
        f"Node CLI `--version`: `{np.get('cli_version', 'unknown')}` (source digest `{np.get('source_tree_sha256_12', 'n/a')}`, "
        f"Git HEAD `{np.get('git_commit', 'n/a')}`{node_dirty_note}) · Python CLI `--version`: `{pp.get('cli_version', 'unknown')}` "
        f"(source digest `{pp.get('source_tree_sha256_12', 'n/a')}`, Git HEAD `{pp.get('git_commit', 'n/a')}`{py_dirty_note}). "
        f"Machine-readable data: [`cross-runtime-parity-report.json`](cross-runtime-parity-report.json).",
        "",
        parity_note,
        "",
        f"## 1. Parity Summary ({s['total_fixtures']} Deterministic Synthetic PDF Fixtures)",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total fixtures audited (`{s['phase1_fixtures']}` Phase 1 + `{s['adversarial_fixtures']}` Phase 1.1 adversarial) | **`{s['total_fixtures']}`** |",
        f"| Structured decision & {len(report['compared_signals'])}-signal parity (Node vs. Python) | **`{s['structured_parity_rate']}`** |",
        f"| Divergent fixtures (structured or typed signal mismatch) | {div_list} |",
        f"| Verbatim finding prose string match (informational) | `{s['finding_text_exact_rate']}` (prose-only wording diffs: {prose_list}) |",
        f"| Node CLI invariant suite (`7/7` leaks, `7/7` canary, `0/8` FPs, `STUDY-IMG-01`, `6/6` adv) | `{'PASS' if s['verification_checks'].get('node_all_invariants_passed') else 'FAIL'}` |",
        f"| Python stdlib CLI invariant suite (`7/7` leaks, `7/7` canary, `0/8` FPs, `STUDY-IMG-01`, `6/6` adv) | `{'PASS' if s['verification_checks'].get('python_all_invariants_passed') else 'FAIL'}` |",
        f"| Overall cross-runtime parity gate | {gate_badge} |",
        "",
        f"## 2. Case-by-Case Cross-Runtime Matrix ({s['total_fixtures']} Fixtures)",
        "",
        "| Case ID | Suite / Group | Node (`risk` / `findings` / `canary`) | Python (`risk` / `findings` / `canary`) | Structured & 10-Signal Parity | Prose Match |",
        "| --- | --- | :---: | :---: | :---: | :---: |",
    ]

    for r in report["cases"]:
        n_c = "hit" if r["node"]["canary_confirmed"] is True else ("miss" if r["node"]["canary_confirmed"] is False else "n/a")
        p_c = "hit" if r["python"]["canary_confirmed"] is True else ("miss" if r["python"]["canary_confirmed"] is False else "n/a")
        n_cell = f"`{r['node']['risk_level']}` ({r['node']['findings_count']}) / `{n_c}`"
        p_cell = f"`{r['python']['risk_level']}` ({r['python']['findings_count']}) / `{p_c}`"
        if r["structured_parity"]:
            par_cell = "**MATCH**"
        else:
            diffs = ", ".join(r["mismatched_fields"] + r["mismatched_signals"])
            par_cell = f"**DIFF** (`{diffs}`)"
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
        "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate",
        f"git -C /tmp/sophon-mcp-candidate checkout {pin_commit}",
        "",
        "python3 scripts/run_cross_runtime_parity_check.py \\",
        "  --node-bin /tmp/sophon-mcp-candidate/bin/audit-pdfs.mjs \\",
        "  --python-src-dir /tmp/sophon-mcp-candidate/python \\",
        f"  --candidate-ref \"{report['candidate_label']}\"",
        "```",
        "",
    ])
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
