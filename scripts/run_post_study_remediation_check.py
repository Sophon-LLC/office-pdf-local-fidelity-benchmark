#!/usr/bin/env python3
"""
Phase 1.1 Post-Study Engineering Verification Addendum:
  Reproducible Before/After Audit of sophon-pdf-audit (Phase 1 v1.14.5 Baseline vs. Post-PR #6 Fix)

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Preserves the immutable Phase 1 baseline (`results/pdf-redaction-reliability-study.json`)
verbatim and verifies a candidate `sophon-pdf-audit` binary against:
  1. All 16 original Phase 1 synthetic fixtures (7 leak classes, 8 benign controls, 1 image-only control)
  2. 6 additional qpdf-clean PDF-spec adversarial regression fixtures surfaced during PR #6 review:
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
import tempfile
from pathlib import Path

import run_redaction_reliability_study as phase1

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
BASELINE_JSON_PATH = RESULTS_DIR / "pdf-redaction-reliability-study.json"
OUT_JSON_PATH = RESULTS_DIR / "phase-1.1-post-study-verification.json"
OUT_MD_PATH = RESULTS_DIR / "PHASE-1.1-POST-STUDY-VERIFICATION.md"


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


def _run_candidate_audit_raw(pdf_path: Path, candidate_bin: str) -> dict:
    """Invoke candidate sophon-pdf-audit CLI fail-closed and return full parsed result object."""
    cmd = ["node", candidate_bin] if candidate_bin.endswith(".mjs") else [candidate_bin]
    p = subprocess.run(cmd + ["--json", "--fail-on", "none", str(pdf_path)], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"candidate CLI exited {p.returncode} on {pdf_path.name}: {p.stderr.strip()}")
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"candidate CLI returned invalid JSON on {pdf_path.name}: {exc}") from exc
    results = data.get("results") or []
    if not results:
        raise RuntimeError(f"candidate CLI returned empty results on {pdf_path.name}")
    return results[0]


def run_post_study_verification(
    candidate_bin: str,
    candidate_ref: str,
    baseline_path: Path = BASELINE_JSON_PATH,
    write_reports: bool = True,
) -> dict:
    if not shutil.which("qpdf") or not shutil.which("pdftotext") or not shutil.which("gs"):
        raise RuntimeError("qpdf, pdftotext, and gs must be installed to run Phase 1.1 verification")

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    baseline_version = baseline.get("tool_versions", {}).get("sophon_pdf_audit", "unknown")

    # Run all 16 original Phase 1 fixtures against the candidate binary (does NOT overwrite Phase 1 files)
    cand_study = phase1.run_study(sophon_audit_bin=candidate_bin, write_reports=False)
    cand_by_id = {c["id"]: c for c in cand_study["detection_cases"]}

    phase1_comparisons = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        p1_blobs = phase1.generate_synthetic_study_blobs()
        p1_synth_paths = {}
        for sid, payload in p1_blobs.items():
            fp = td_path / f"{sid}.pdf"
            fp.write_bytes(payload)
            p1_synth_paths[sid] = fp

        # Collect image_only signal on STUDY-IMG-01 directly from candidate JSON
        img_raw = _run_candidate_audit_raw(p1_synth_paths["STUDY-IMG-01"], candidate_bin)
        img_signals = img_raw.get("signals") or {}

        for base_case in baseline["detection_cases"]:
            cid = base_case["id"]
            cand_case = cand_by_id[cid]
            b_sa = base_case.get("sophon_pdf_audit") or {}
            c_sa = cand_case.get("sophon_pdf_audit") or {}
            row = {
                "id": cid,
                "group": base_case["group"],
                "baseline_risk": b_sa.get("risk_level"),
                "baseline_findings": b_sa.get("findings_count"),
                "baseline_canary": b_sa.get("canary_confirmed"),
                "candidate_risk": c_sa.get("risk_level"),
                "candidate_findings": c_sa.get("findings_count"),
                "candidate_canary": c_sa.get("canary_confirmed"),
                "changed": (
                    b_sa.get("risk_level") != c_sa.get("risk_level")
                    or b_sa.get("findings_count") != c_sa.get("findings_count")
                    or b_sa.get("canary_confirmed") != c_sa.get("canary_confirmed")
                ),
            }
            if cid == "STUDY-IMG-01":
                row["candidate_image_only_signal"] = bool(img_signals.get("image_only_unverified_without_ocr"))
                row["candidate_image_xobjects_count"] = int(img_signals.get("image_xobjects_count") or 0)
            phase1_comparisons.append(row)

        # Run 6 adversarial PDF-spec regression fixtures
        adv_specs = [
            ("ADV-MULTI-TR-01", "evasion", "high", True, None, "Multi-stream /Contents [4 0 R 5 0 R] inheriting 3 Tr invisible text over dark rect"),
            ("ADV-STROKE-2TR-01", "evasion", "high", True, None, "Thick black stroke (0 G 5 w 2 Tr) covering white fill over dark rect"),
            ("ADV-SINGULAR-TM-01", "evasion", "high", True, None, "Degenerate collinear text matrix (1 0 1 0 20 30 Tm, det=0) over dark rect"),
            ("ADV-EXTGS-RESTORE-01", "benign_control", "clean", False, None, "Per-page /ExtGState /B (/ca 0.25) gs followed by /A (/ca 1) gs restored opacity"),
            ("ADV-EXTGS-STICKY-BM-01", "evasion", "high", True, None, "Per-page /ExtGState /C (/ca 0.25 /BM /Multiply) gs followed by /A (/ca 1) gs sticky blend mode"),
            ("ADV-INDIRECT-IMG-01", "non_ocr_boundary", "low", False, True, "Image-only PDF with indirect /Subtype 6 0 R -> /Image and zero text operators"),
        ]
        adv_blobs = generate_adversarial_regression_blobs()
        adv_results = []
        for aid, category, exp_risk, exp_overlay, exp_img_only, desc in adv_specs:
            payload = adv_blobs[aid]
            fp = td_path / f"{aid}.pdf"
            fp.write_bytes(payload)
            qpdf_st = phase1._qpdf_check(fp)
            if qpdf_st != "ok":
                raise RuntimeError(f"Adversarial fixture {aid} failed qpdf --check: {qpdf_st}")
            raw_res = _run_candidate_audit_raw(fp, candidate_bin)
            sig = raw_res.get("signals") or {}
            act_risk = raw_res.get("risk_level")
            act_overlay = bool(sig.get("possible_overlay_redaction_risk"))
            act_img_only = bool(sig.get("image_only_unverified_without_ocr"))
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
                "findings_count": len(raw_res.get("findings") or []),
                "passed": passed,
            })

    b_sum = baseline["summary"]
    c_sum = cand_study["summary"]
    changed_ids = [r["id"] for r in phase1_comparisons if r["changed"]]
    adv_passed = sum(1 for r in adv_results if r["passed"])

    report = {
        "study": "Phase 1.1 Post-Study Engineering Verification Addendum (Archived v1.14.5 Baseline vs. Post-PR #6 Fix)",
        "methodology_boundary": "Preserves the immutable Phase 1 v1.14.5 baseline verbatim and re-evaluates all 16 original synthetic fixtures plus 6 deterministic PDF-spec regression fixtures against the updated sophon-pdf-audit implementation. Synthetic mechanics only; zero PII.",
        "baseline_ref": baseline_version,
        "candidate_ref": candidate_ref,
        "candidate_cli_version": cand_study["tool_versions"].get("sophon_pdf_audit", "unknown"),
        "summary": {
            "phase1_total_cases": len(phase1_comparisons),
            "baseline_structural_coverage": b_sum.get("sophon_pdf_audit_structural_risk_signal_coverage"),
            "candidate_structural_coverage": c_sum.get("sophon_pdf_audit_structural_risk_signal_coverage"),
            "baseline_canary_confirmation": b_sum.get("sophon_pdf_audit_canary_confirmation_rate"),
            "candidate_canary_confirmation": c_sum.get("sophon_pdf_audit_canary_confirmation_rate"),
            "baseline_benign_false_positives": b_sum.get("sophon_pdf_audit_benign_false_positives"),
            "candidate_benign_false_positives": c_sum.get("sophon_pdf_audit_benign_false_positives"),
            "baseline_fp_cases": b_sum.get("sophon_pdf_audit_fp_cases", []),
            "candidate_fp_cases": c_sum.get("sophon_pdf_audit_fp_cases", []),
            "changed_phase1_case_ids": changed_ids,
            "adversarial_total_cases": len(adv_results),
            "adversarial_passed_cases": adv_passed,
            "adversarial_pass_rate": f"{adv_passed}/{len(adv_results)}",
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

    lines = [
        "# Phase 1.1 Post-Study Engineering Verification Addendum",
        "",
        f"> **Immutable Baseline Provenance**: The original Phase 1 study ([`PDF-REDACTION-RELIABILITY-STUDY.md`](PDF-REDACTION-RELIABILITY-STUDY.md) / [`pdf-redaction-reliability-study.json`](pdf-redaction-reliability-study.json)) remains archived verbatim against **`{report['baseline_ref']}`**. This addendum records a reproducible before/after verification of **`{report['candidate_ref']}`** across all **{s['phase1_total_cases']} original Phase 1 fixtures** plus **{s['adversarial_total_cases']} PDF-spec adversarial regression fixtures**.",
        "",
        f"## 1. Before vs. After Summary ({s['phase1_total_cases']} Original Phase 1 Fixtures)",
        "",
        f"| Dimension | Archived Baseline (`{report['baseline_ref']}`) | Post-Fix Candidate (`{report['candidate_ref']}`) |",
        "| --- | :---: | :---: |",
        f"| Structural risk signal coverage ({leak_cnt} leaks) | `{s['baseline_structural_coverage']}` | **`{s['candidate_structural_coverage']}`** |",
        f"| Explicit `--canary` confirmation ({leak_cnt} leaks) | `{s['baseline_canary_confirmation']}` | **`{s['candidate_canary_confirmation']}`** |",
        f"| Benign control false positives ({ctrl_cnt} controls) | `{s['baseline_benign_false_positives']}` ({b_fps}) | **`{s['candidate_benign_false_positives']}`** ({c_fps}) |",
        f"| Image-only boundary (`STUDY-IMG-01`) | `{img_row.get('baseline_risk')}` ({b_img_f} {b_img_lbl}) | **`{img_row.get('candidate_risk')}`** ({c_img_f} {c_img_lbl}, `image_only_unverified_without_ocr={img_row.get('candidate_image_only_signal')}`) |",
        f"| Phase 1 fixtures with changed output | — | {changed_list} |",
        f"| Adversarial PDF-spec regression suite | — | **`{s['adversarial_pass_rate']}`** passed (`qpdf --check == ok`) |",
        "",
        f"## 2. Case-by-Case Phase 1 Comparison ({s['phase1_total_cases']} Synthetic Fixtures)",
        "",
        f"| Case ID | Group | Baseline (`{report['baseline_ref']}`) | Candidate (`{report['candidate_ref']}`) | Changed? |",
        "| --- | --- | :---: | :---: | :---: |",
    ]
    for r in report["phase1_comparisons"]:
        b_c = "hit" if r["baseline_canary"] is True else ("miss" if r["baseline_canary"] is False else "n/a")
        c_c = "hit" if r["candidate_canary"] is True else ("miss" if r["candidate_canary"] is False else "n/a")
        b_cell = f"`{r['baseline_risk']}` ({r['baseline_findings']}) / `{b_c}`"
        c_cell = f"`{r['candidate_risk']}` ({r['candidate_findings']}) / `{c_c}`"
        chg = "**YES**" if r["changed"] else "no"
        lines.append(f"| `{r['id']}` | `{r['group']}` | {b_cell} | {c_cell} | {chg} |")

    lines.extend([
        "",
        f"## 3. Additional PDF-Spec Adversarial Regression Matrix ({s['adversarial_total_cases']} Deterministic Fixtures)",
        "",
        "All fixtures below are bit-deterministic, zero-PII, and verified clean by `qpdf --check` (`ok`, exit 0). They verify that paint-order dark-banner false-positive elimination does not introduce PDF graphics-state evasion blind spots.",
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

    lines.extend([
        "",
        "## 4. Reproduce Locally",
        "",
        "```bash",
        "python3 scripts/run_post_study_remediation_check.py \\",
        "  --candidate-bin /path/to/sophon-mcp/bin/audit-pdfs.mjs \\",
        f"  --candidate-ref \"{report['candidate_ref']}\"",
        "```",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Phase 1.1 Post-Study Engineering Verification")
    ap.add_argument("--candidate-bin", required=True, help="Path to candidate sophon-pdf-audit CLI (.mjs or binary)")
    ap.add_argument("--candidate-ref", required=True, help="Human-readable commit/version label for candidate binary")
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON/Markdown artifacts")
    args = ap.parse_args()
    rep = run_post_study_verification(
        candidate_bin=args.candidate_bin,
        candidate_ref=args.candidate_ref,
        write_reports=not args.no_write,
    )
    print(json.dumps(rep["summary"], indent=2))


if __name__ == "__main__":
    main()
