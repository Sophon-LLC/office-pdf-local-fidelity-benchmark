#!/usr/bin/env python3
"""
Empirical CLI Remediation Benchmark (`gs` & `qpdf`) over the synthetic PDF privacy fixtures.
Tests which common command-line transformations ACTUALLY remove hidden byte streams vs.
leave underlying canary tokens intact:
  1. `gs -sDEVICE=pdfwrite` (vector PDF rewrite) on `PDF-02` black-box fake redaction -> STILL LEAKS
  2. `gs -sDEVICE=pdfimage24 -r150` (rasterized page image PDF) on `PDF-02` -> ELIMINATES LEAK
  3. `qpdf --empty --pages` (structural page copy) on `PDF-01` `/CropBox` margin -> STILL LEAKS
  4. `gs -sDEVICE=pdfimage24 -dUseCropBox -r150` on `PDF-01` -> ELIMINATES LEAK
  5. `qpdf --stream-data=compress --object-streams=generate` on `PDF-08` -> lossless byte reduction
"""
import json
import os
import shutil
import subprocess
import tempfile

import audit_suite

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS_DIR = os.path.join(ROOT, "corpus")
RESULTS_DIR = os.path.join(ROOT, "results")


def run_remediation_experiments(write_reports: bool = True) -> dict:
    gs_bin = shutil.which("gs")
    qpdf_bin = shutil.which("qpdf")
    if not gs_bin or not qpdf_bin:
        raise RuntimeError("Both `gs` (Ghostscript) and `qpdf` are required to run CLI remediation experiments.")

    if write_reports:
        os.makedirs(RESULTS_DIR, exist_ok=True)
    experiments = []

    with tempfile.TemporaryDirectory() as td:
        pdf01 = os.path.join(CORPUS_DIR, "PDF-01-cropbox-hidden-margin-trap.pdf")
        pdf02 = os.path.join(CORPUS_DIR, "PDF-02-black-box-fake-redaction.pdf")
        pdf08 = os.path.join(CORPUS_DIR, "PDF-08-uncompressed-stream-size.pdf")

        # Exp 1: Vector pdfwrite on black-rectangle overlay (common misconception!)
        out1 = os.path.join(td, "exp1-pdfwrite-overlay.pdf")
        subprocess.run([gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfwrite", f"-sOutputFile={out1}", pdf02], check=True)
        res1 = audit_suite.audit_pdf_file(out1)
        experiments.append({
            "id": "REM-01",
            "fixture": "PDF-02 (Black-Box Overlay)",
            "command": "gs -sDEVICE=pdfwrite",
            "still_leaks": res1["leak_detected"],
            "canaries_found": res1["canaries_detected"],
            "expected_still_leaks": True,
            "finding": "Vector PDF rewrite preserves selectable text stream underneath the black rectangle.",
        })

        # Exp 2: Rasterized pdfimage24 on black-rectangle overlay
        out2 = os.path.join(td, "exp2-pdfimage24-overlay.pdf")
        subprocess.run([gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfimage24", "-r150", f"-sOutputFile={out2}", pdf02], check=True)
        res2 = audit_suite.audit_pdf_file(out2)
        experiments.append({
            "id": "REM-02",
            "fixture": "PDF-02 (Black-Box Overlay)",
            "command": "gs -sDEVICE=pdfimage24 -r150",
            "still_leaks": res2["leak_detected"],
            "canaries_found": res2["canaries_detected"],
            "expected_still_leaks": False,
            "finding": "Full-page rasterization destroys underlying text operators, eliminating byte leak (trades off vector text searchability).",
        })

        # Exp 3: Structural qpdf copy on CropBox hidden margin
        out3 = os.path.join(td, "exp3-qpdf-cropbox.pdf")
        subprocess.run([qpdf_bin, "--empty", "--pages", pdf01, "1", "--", out3], check=True)
        res3 = audit_suite.audit_pdf_file(out3)
        experiments.append({
            "id": "REM-03",
            "fixture": "PDF-01 (/CropBox Margin)",
            "command": "qpdf --empty --pages in.pdf 1 -- out.pdf",
            "still_leaks": res3["leak_detected"],
            "canaries_found": res3["canaries_detected"],
            "expected_still_leaks": True,
            "finding": "Page extraction preserves full MediaBox content streams outside the non-destructive CropBox.",
        })

        # Exp 4: Rasterized pdfimage24 honoring -dUseCropBox
        out4 = os.path.join(td, "exp4-pdfimage24-usecropbox.pdf")
        subprocess.run([gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-dUseCropBox", "-sDEVICE=pdfimage24", "-r150", f"-sOutputFile={out4}", pdf01], check=True)
        res4 = audit_suite.audit_pdf_file(out4)
        experiments.append({
            "id": "REM-04",
            "fixture": "PDF-01 (/CropBox Margin)",
            "command": "gs -dUseCropBox -sDEVICE=pdfimage24 -r150",
            "still_leaks": res4["leak_detected"],
            "canaries_found": res4["canaries_detected"],
            "expected_still_leaks": False,
            "finding": "Rasterizing strictly within CropBox removes out-of-frame text streams completely.",
        })

        # Exp 5: Lossless qpdf stream + object-stream compression on PDF-08
        out5 = os.path.join(td, "exp5-qpdf-compress.pdf")
        subprocess.run([qpdf_bin, "--stream-data=compress", "--object-streams=generate", pdf08, out5], check=True)
        orig_b = os.path.getsize(pdf08)
        comp_b = os.path.getsize(out5)
        reduction_pct = round((1.0 - (comp_b / orig_b)) * 100.0, 1)
        experiments.append({
            "id": "REM-05",
            "fixture": "PDF-08 (Uncompressed Stream)",
            "command": "qpdf --stream-data=compress --object-streams=generate",
            "orig_bytes": orig_b,
            "compressed_bytes": comp_b,
            "reduction_pct": reduction_pct,
            "expected_min_reduction_pct": 50.0,
            "finding": f"Lossless Flate + object-stream packing reduced file size from {orig_b}B to {comp_b}B (-{reduction_pct}%).",
        })

    all_ok = True
    for exp in experiments:
        if "expected_still_leaks" in exp and exp["still_leaks"] != exp["expected_still_leaks"]:
            all_ok = False
        if "expected_min_reduction_pct" in exp and exp["reduction_pct"] < exp["expected_min_reduction_pct"]:
            all_ok = False

    report = {"allAssertionsPassed": all_ok, "experiments": experiments}
    if write_reports:
        with open(os.path.join(RESULTS_DIR, "cli-remediation-experiments.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
            f.write("\n")

        md = [
            "# Empirical CLI Remediation Matrix (`Ghostscript` & `qpdf`)",
            "",
            "| ID | Fixture | CLI Transformation | Outcome | Technical Finding |",
            "| --- | --- | --- | --- | --- |",
        ]
        for e in experiments:
            if "still_leaks" in e:
                outcome = f"**STILL LEAKS** (`{e['canaries_found'][0]}`)" if e["still_leaks"] else "**CLEAN (`0` byte leaks)**"
            else:
                outcome = f"**`-{e['reduction_pct']}%` lossless** (`{e['orig_bytes']}B → {e['compressed_bytes']}B`)"
            md.append(f"| `{e['id']}` | {e['fixture']} | `{e['command']}` | {outcome} | {e['finding']} |")

        with open(os.path.join(RESULTS_DIR, "CLI-REMEDIATION-MATRIX.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")

    return report


if __name__ == "__main__":
    rep = run_remediation_experiments()
    print(f"CLI REMEDIATION BENCHMARK: passed={rep['allAssertionsPassed']} ({len(rep['experiments'])} experiments)")
    if not rep["allAssertionsPassed"]:
        raise SystemExit(1)
