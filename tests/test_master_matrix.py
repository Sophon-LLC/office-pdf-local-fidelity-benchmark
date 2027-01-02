#!/usr/bin/env python3
"""Unit tests for _pdf_study_lib, Master Forensic Matrix aggregator, ReadTheDocs IA & GEO parity."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import _pdf_study_lib as lib  # noqa: E402
import build_master_matrix as mm  # noqa: E402

_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def _extract_mkdocs_nav_paths(mkdocs_text: str) -> list[str]:
    """Pure-stdlib extractor for all Markdown file targets under `nav:` in mkdocs.yml."""
    paths: list[str] = []
    in_nav = False
    for raw_line in mkdocs_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line.startswith((" ", "\t")):
            in_nav = raw_line.strip() == "nav:"
            continue
        if not in_nav:
            continue
        m = re.search(r":\s*([^\s#]+\.md)\s*$", raw_line)
        if m:
            paths.append(m.group(1).strip("'\""))
    return paths


class PdfStudyLibTests(unittest.TestCase):
    def test_strict_json_equal_edge_cases(self):
        a = {"k": [1, 2.5, True, False, None, "abc", {"nested": 0}]}
        b = {"k": [1, 2.5, True, False, None, "abc", {"nested": 0}]}
        self.assertTrue(lib.strict_json_equal(a, b))

        # bool vs int must NOT be equal
        self.assertFalse(lib.strict_json_equal(True, 1))
        self.assertFalse(lib.strict_json_equal(False, 0))
        self.assertFalse(lib.strict_json_equal({"flag": True}, {"flag": 1}))
        self.assertFalse(lib.strict_json_equal([False], [0]))

        # int vs float must NOT be equal
        self.assertFalse(lib.strict_json_equal(0, 0.0))
        self.assertFalse(lib.strict_json_equal(1, 1.0))

        # -0.0 vs 0.0 must NOT be equal
        self.assertFalse(lib.strict_json_equal(-0.0, 0.0))
        self.assertTrue(lib.strict_json_equal(-0.0, -0.0))
        self.assertTrue(lib.strict_json_equal(0.0, 0.0))

        # NaN is never equal to NaN
        self.assertFalse(lib.strict_json_equal(float("nan"), float("nan")))

        # Dict key & list length mismatches
        self.assertFalse(lib.strict_json_equal({"a": 1}, {"a": 1, "b": 2}))
        self.assertFalse(lib.strict_json_equal([1, 2], [1, 2, 3]))

    def test_parse_p5_pgm_valid_and_invalid(self):
        pixels = bytes([0, 128, 255, 10, 245, 200])
        raw = b"P5\n# generated comment\n3 2 # inline comment\n255\n" + pixels
        w, h, out = lib.parse_p5_pgm(raw)
        self.assertEqual((w, h, out), (3, 2, pixels))

        for bad in (
            b"P2\n2 2\n255\n0 0 0 0",
            b"P5\n2 2\n65535\n" + b"\x00" * 8,
            b"P5\n2 2\n255\n\x00\x00",
            b"P5\n2",
            b"P5\n+2 2\n255\n\x00\x00\x00\x00",
            b"P5\n1_0 1\n255\n" + b"\x00" * 10,
        ):
            with self.assertRaises(ValueError):
                lib.parse_p5_pgm(bad)

    def test_count_ink_and_diff_pixels(self):
        clean = bytes([255, 255, 255, 200, 100])
        sample = bytes([244, 250, 255, 150, 100])
        ink, diff = lib.count_ink_and_diff_pixels(sample, clean, threshold=10)
        self.assertEqual(ink, 3)
        self.assertEqual(diff, 2)

        ink0, diff0 = lib.count_ink_and_diff_pixels(clean, clean, threshold=10)
        self.assertEqual(ink0, 2)
        self.assertEqual(diff0, 0)

        with self.assertRaises(ValueError):
            lib.count_ink_and_diff_pixels(b"\x00", b"\x00\x00")
        with self.assertRaises(ValueError):
            lib.count_ink_and_diff_pixels(b"\x00", b"\x00", threshold=-1)

    def test_build_minimal_pdf_17_structure_and_qpdf_check(self):
        stream = b"BT /F1 12 Tf 72 720 Td (Hello PDF 1.7) Tj ET\n"
        objects = {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            5: f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream",
            6: b"<< /Producer (SynthLib) >>",
        }
        pdf1 = lib.build_minimal_pdf_17(objects, root_id=1, info_id=6)
        pdf2 = lib.build_minimal_pdf_17(objects, root_id=1, info_id=6)
        self.assertEqual(pdf1, pdf2)
        self.assertTrue(pdf1.startswith(b"%PDF-1.7\n"))
        self.assertIn(b"/Info 6 0 R", pdf1)

        m = re.search(rb"startxref\n(\d+)\n%%EOF\n$", pdf1)
        self.assertIsNotNone(m)
        xref_pos = int(m.group(1))
        self.assertEqual(pdf1[xref_pos : xref_pos + 5], b"xref\n")

        sparse_pdf = lib.build_minimal_pdf_17({1: objects[1], 2: objects[2], 4: objects[4]}, root_id=1)
        self.assertIn(b"0000000000 65535 f \n", sparse_pdf)

        # Invalid inputs fail closed (including bool root_id/info_id)
        with self.assertRaises(ValueError):
            lib.build_minimal_pdf_17({})
        with self.assertRaises(ValueError):
            lib.build_minimal_pdf_17({1: objects[1]}, root_id=99)
        with self.assertRaises(ValueError):
            lib.build_minimal_pdf_17({1: objects[1]}, root_id=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            lib.build_minimal_pdf_17({1: objects[1]}, root_id=1, info_id=True)  # type: ignore[arg-type]

        if shutil.which("qpdf"):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "sample.pdf"
                p.write_bytes(pdf1)
                proc = lib.run_cmd(["qpdf", "--check", str(p)], check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))

    def test_run_cmd_require_tools_and_verify_committed_artifacts(self):
        proc = lib.run_cmd([sys.executable, "-c", "print('ok')"])
        self.assertEqual(proc.stdout.strip(), b"ok")
        with self.assertRaises(RuntimeError):
            lib.run_cmd([sys.executable, "-c", "import sys; sys.exit(3)"], check=True)

        versions = lib.require_tools([(sys.executable, [sys.executable, "--version"])])
        self.assertIn("Python", versions[sys.executable])
        with self.assertRaises(RuntimeError):
            lib.require_tools([("__definitely_missing_binary_xyz__", ["__definitely_missing_binary_xyz__"])])

        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "study.json"
            mp = Path(td) / "STUDY.md"
            payload = {"items": [1, 2], "summary": {"count": 2}}
            jp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            mp.write_text("# Count: 2\n", encoding="utf-8")

            parsed = lib.verify_committed_artifacts(
                jp,
                mp,
                recompute_summary=lambda d: {"count": len(d["items"])},
                render_markdown=lambda d: f"# Count: {d['summary']['count']}\n",
            )
            self.assertEqual(parsed, payload)

            mp.write_text("# Count: 999\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                lib.verify_committed_artifacts(
                    jp,
                    mp,
                    render_markdown=lambda d: f"# Count: {d['summary']['count']}\n",
                )

            jp.write_text(json.dumps({"items": [1], "summary": {"count": True}}), encoding="utf-8")
            mp.write_text("# Count: True\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                lib.verify_committed_artifacts(
                    jp,
                    mp,
                    recompute_summary=lambda d: {"count": len(d["items"])},
                )


class MasterMatrixTests(unittest.TestCase):
    def test_committed_master_matrix_check_passes_byte_for_byte(self):
        matrix = mm.verify_all_artifacts()
        s = matrix["summary"]
        json_count = len(
            [p for p in (ROOT / "results").glob("*.json") if p.name != mm.MATRIX_JSON_FILENAME]
        )
        self.assertEqual(s["total_studies"], json_count)
        self.assertGreaterEqual(s["total_studies"], 24)
        self.assertTrue(s["all_gated_studies_passed"])
        self.assertEqual(s["gated_studies_passed"], s["gated_studies_count"])
        self.assertEqual(
            s["gated_studies_count"] + s["ungated_studies_count"], s["total_studies"]
        )

        valid_domains = ("pdf", "ooxml", "cross-runtime", "corpus-baseline")
        for entry in matrix["studies"]:
            self.assertIn(entry["domain"], valid_domains)
            self.assertGreater(entry["scenario_count"], 0)
            self.assertRegex(entry["json_sha256_prefix"], r"^[0-9a-f]{12}$")
            self.assertTrue((ROOT / entry["json_path"]).is_file(), entry["json_path"])
            self.assertIsNotNone(entry["report_path"], entry["study_id"])
            self.assertTrue((ROOT / entry["report_path"]).is_file(), entry["report_path"])
            self.assertTrue((ROOT / entry["docs_study_path"]).is_file(), entry["docs_study_path"])

        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "build_master_matrix.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_lens_a_p1_and_p2_regression_invariants(self):
        matrix = mm.verify_all_artifacts()
        by_id = {e["study_id"]: e for e in matrix["studies"]}

        # P1-1: Phase 8 gs_no_output_fonts folds vector_outline_surviving (3) + raw_surviving (1) = 4/10
        p8 = by_id["phase8_pdf_text_visual_divergence"]
        nofont = p8["pipeline_survival_rates"]["gs_no_output_fonts"]
        self.assertEqual(nofont["leaked"], 4)
        self.assertEqual(nofont["total"], 10)
        self.assertEqual(nofont["survival_rate_pct"], 40.0)
        self.assertEqual(nofont["raw_surviving"], 1)
        self.assertEqual(nofont["vector_outline_surviving"], 3)

        # P1-2: Phase 1 ungated baseline has all_passed=None and renders `BASELINE` (never `PASS`)
        p1 = by_id["pdf-redaction-reliability-study"]
        self.assertIsNone(p1["all_passed"])
        res_md = (ROOT / "results" / mm.MATRIX_MD_FILENAME).read_text(encoding="utf-8")
        self.assertIn("| `P1` | [PDF Redaction Reliability", res_md)
        p1_line = next(
            l for l in res_md.splitlines() if l.startswith("| `P1` | [PDF Redaction Reliability")
        )
        self.assertIn("| `BASELINE` |", p1_line)
        self.assertNotIn("| `PASS` |", p1_line)

        # P1-3: cli-remediation-experiments passed_count is accurately 5/5
        cli_mat = by_id["cli-remediation-experiments"]
        self.assertEqual(cli_mat["passed_count"], 5)
        self.assertTrue(cli_mat["all_passed"])

        # P1-4: Phase 9 pdfimages gs-def blind spot is under by_pipeline and rendered as 1/10 (not 1/12)
        p9 = by_id["phase9_pdf_image_forensics"]
        p9_bs = p9["poppler_blind_spots"]
        self.assertNotIn("pdfimages_blindspot_gs_pdfwrite_still_surviving_count", p9_bs)
        self.assertEqual(
            p9_bs["by_pipeline"]["gs_pdfwrite_default"]["pdfimages_blind_spot_count"], 1
        )
        self.assertIn("pdfimages (source): 2/12; pdfimages (gs-def): 1/10", res_md)
        self.assertNotIn("pdfimages (gs-def): 1/12", res_md)

        # Phase 19 OOXML study aggregated cleanly with stages + Poppler blind spot 2/5
        p19 = by_id["phase19-ooxml-redline-media-forensics-study"]
        self.assertEqual(p19["domain"], "ooxml")
        self.assertEqual(p19["scenario_count"], 11)
        self.assertEqual(p19["leak_scenario_count"], 10)
        self.assertEqual(p19["pipeline_survival_rates"]["naive_body_xml_strip"]["leaked"], 10)
        self.assertEqual(p19["pipeline_survival_rates"]["soffice_pdf_export"]["leaked"], 5)
        self.assertEqual(p19["pipeline_survival_rates"]["strict_opc_media_sanitizer"]["leaked"], 0)
        self.assertIn("poppler (soffice-pdf): 2/5", res_md)

        # P2: baseline-verification classified cleanly as corpus-baseline
        base = by_id["baseline-verification"]
        self.assertEqual(base["domain"], "corpus-baseline")

        # P2: --check --sync-docs-studies is rejected as mutually exclusive
        bad_cli = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "build_master_matrix.py"),
                "--check",
                "--sync-docs-studies",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_cli.returncode, 0)

    def test_post_audit_suite_and_benchmark_cli_ci_mutation_resilience(self):
        """Simulate `.github/workflows/ci.yml` running audit_suite.py + benchmark_cli_remediations.py."""
        with tempfile.TemporaryDirectory() as td:
            res_copy = Path(td) / "results"
            docs_copy = Path(td) / "docs"
            shutil.copytree(ROOT / "results", res_copy)
            shutil.copytree(ROOT / "docs", docs_copy)

            # Mutate baseline-verification.json the exact way `python3 scripts/audit_suite.py` does in CI
            bv_path = res_copy / "baseline-verification.json"
            bv = json.loads(bv_path.read_text(encoding="utf-8"))
            bv["toolsDetected"]["soffice"] = "skipped"
            for row in bv["results"]:
                row["metrics"].pop("soffice_pdf_export_ok", None)
                row["metrics"].pop("soffice_export_ms", None)
            bv_path.write_text(json.dumps(bv, indent=2) + "\n", encoding="utf-8")

            # Mutate BASELINE-REPORT.md the exact way `audit_suite.py` does in CI
            br_path = res_copy / "BASELINE-REPORT.md"
            br_text = br_path.read_text(encoding="utf-8")
            br_text = br_text.replace("`soffice=True`", "`soffice=skipped`")
            br_text = re.sub(r", soffice_pdf=[0-9.]+ms", "", br_text)
            br_path.write_text(br_text, encoding="utf-8")

            # Mutate REM-05 qpdf compressed_bytes the way an alternate Ubuntu qpdf version might
            cli_j_path = res_copy / "cli-remediation-experiments.json"
            cli_j = json.loads(cli_j_path.read_text(encoding="utf-8"))
            cli_j["experiments"][4]["compressed_bytes"] = 1015
            cli_j["experiments"][4]["reduction_pct"] = 79.9
            cli_j["experiments"][4]["finding"] = (
                "Lossless Flate + object-stream packing reduced file size from 5052B to 1015B (-79.9%)."
            )
            cli_j_path.write_text(json.dumps(cli_j, indent=2) + "\n", encoding="utf-8")

            cli_m_path = res_copy / "CLI-REMEDIATION-MATRIX.md"
            cli_m = cli_m_path.read_text(encoding="utf-8")
            cli_m = cli_m.replace("-80.2%", "-79.9%").replace("1001B", "1015B")
            cli_m_path.write_text(cli_m, encoding="utf-8")

            # Must still PASS verification despite host-runtime CI mutations
            mm.verify_all_artifacts(res_copy, docs_copy)

            # Real structural drift (e.g. changing PASS -> FAIL) must still FAIL CLOSED
            br_path.write_text(br_text.replace("| PASS |", "| FAIL |", 1), encoding="utf-8")
            with self.assertRaises(ValueError):
                mm.verify_all_artifacts(res_copy, docs_copy)

    def test_dynamic_aggregation_on_synthetic_temp_results_zero_hardcoding(self):
        with tempfile.TemporaryDirectory() as td:
            res_dir = Path(td) / "results"
            docs_dir = Path(td) / "docs"
            res_dir.mkdir()
            docs_dir.mkdir()

            legacy_json = {
                "study": "Phase 2 Synthetic OOXML Legacy Format",
                "cases": [{"id": "C1"}, {"id": "C2"}, {"id": "C3"}],
                "summary": {
                    "total_fixtures": 3,
                    "structured_parity_matches": 3,
                    "verification_passed": True,
                },
            }
            (res_dir / "ooxml-legacy-study.json").write_text(
                json.dumps(legacy_json, indent=2) + "\n", encoding="utf-8"
            )
            (res_dir / "OOXML-LEGACY-STUDY.md").write_text(
                "# Phase 2 Synthetic OOXML Legacy Study\n\nSee [json](ooxml-legacy-study.json).\n",
                encoding="utf-8",
            )

            p20_json = {
                "schema_version": "1.0.0",
                "study_id": "phase20-pdf-synthetic-future-study",
                "scenarios": [
                    {"scenario_id": "P20-01", "is_control": False},
                    {"scenario_id": "P20-02", "is_control": False},
                    {"scenario_id": "P20-03", "is_control": False},
                    {"scenario_id": "P20-CTRL", "is_control": True},
                ],
                "summary": {
                    "total_scenarios": 4,
                    "leak_scenarios": 3,
                    "control_scenarios": 1,
                    "scenarios_passed": 4,
                    "gate_passed": True,
                    "original_poppler_blind_spot_count": 2,
                    "pipelines": {
                        "qpdf": {"hidden_canary_leak_count": 3, "poppler_blind_spot_count": 2},
                        "gs_pdfwrite_default": {"hidden_canary_leak_count": 1, "poppler_blind_spot_count": 1},
                        "gs_pdfimage24": {"hidden_canary_leak_count": 0, "poppler_blind_spot_count": 0},
                    },
                },
            }
            (res_dir / "pdf-phase20-future-study.json").write_text(
                json.dumps(p20_json, indent=2) + "\n", encoding="utf-8"
            )
            (res_dir / "PDF-PHASE20-FUTURE-STUDY.md").write_text(
                "# Phase 20: Synthetic Future PDF Forensics Study\n\n"
                "See [sibling](OOXML-LEGACY-STUDY.md), [json](pdf-phase20-future-study.json), "
                "[script](../scripts/run_p20.py), ![chart](../docs/p20.svg), "
                "and inline code `[untouched](foo.json)`.\n\n"
                "```markdown\n[fenced](../scripts/untouched.py)\n```\n",
                encoding="utf-8",
            )

            w_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "build_master_matrix.py"),
                    "--write",
                    "--results-dir",
                    str(res_dir),
                    "--docs-dir",
                    str(docs_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(w_proc.returncode, 0, w_proc.stderr)

            c_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "build_master_matrix.py"),
                    "--check",
                    "--results-dir",
                    str(res_dir),
                    "--docs-dir",
                    str(docs_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(c_proc.returncode, 0, c_proc.stderr)

            matrix = json.loads((res_dir / mm.MATRIX_JSON_FILENAME).read_text(encoding="utf-8"))
            self.assertEqual(matrix["summary"]["total_studies"], 2)
            self.assertEqual(matrix["summary"]["total_scenarios"], 7)
            self.assertEqual(matrix["summary"]["total_leak_scenarios"], 3)
            self.assertEqual(matrix["summary"]["studies_with_pipeline_rates"], 1)
            self.assertEqual(matrix["summary"]["studies_with_poppler_blind_spots"], 1)

            by_id = {e["study_id"]: e for e in matrix["studies"]}
            p20 = by_id["phase20-pdf-synthetic-future-study"]
            self.assertEqual(p20["phase"], "20")
            self.assertEqual(p20["domain"], "pdf")
            self.assertEqual(p20["pipeline_survival_rates"]["qpdf"]["leaked"], 3)
            self.assertEqual(p20["pipeline_survival_rates"]["gs_pdfimage24"]["leaked"], 0)
            self.assertEqual(p20["poppler_blind_spots"]["original_poppler_blind_spot_count"], 2)

            mirrored = (docs_dir / "studies" / "PDF-PHASE20-FUTURE-STUDY.md").read_text(encoding="utf-8")
            self.assertIn("[sibling](OOXML-LEGACY-STUDY.md)", mirrored)
            self.assertIn("![chart](../p20.svg)", mirrored)
            self.assertIn(f"{mm.GITHUB_REPO_BLOB_BASE}/results/pdf-phase20-future-study.json", mirrored)
            self.assertIn(f"{mm.GITHUB_REPO_BLOB_BASE}/scripts/run_p20.py", mirrored)
            # Inline code and fenced code blocks must NOT be rewritten
            self.assertIn("`[untouched](foo.json)`", mirrored)
            self.assertIn("[fenced](../scripts/untouched.py)", mirrored)

            # Adding a new study JSON must cause --check to fail until --write is re-run
            (res_dir / "pdf-phase21-extra.json").write_text(
                json.dumps({"study_id": "phase21-extra", "scenarios": [{"id": "X1"}], "summary": {"gate_passed": True}}),
                encoding="utf-8",
            )
            fail_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "build_master_matrix.py"),
                    "--check",
                    "--results-dir",
                    str(res_dir),
                    "--docs-dir",
                    str(docs_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0)


class DocsAndGeoIntegrityTests(unittest.TestCase):
    def test_mkdocs_nav_integrity_and_zero_broken_local_links(self):
        mkdocs_text = (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        nav_paths = _extract_mkdocs_nav_paths(mkdocs_text)
        self.assertGreaterEqual(len(nav_paths), 26, f"Expected >=26 ReadTheDocs nav pages, got {len(nav_paths)}")
        self.assertEqual(len(nav_paths), len(set(nav_paths)), "Duplicate entries in mkdocs.yml nav")

        docs_dir = ROOT / "docs"
        for rel in nav_paths:
            self.assertTrue((docs_dir / rel).is_file(), f"mkdocs.yml nav points to missing file: docs/{rel}")

        expected_docs = {"index.md", mm.DOCS_MATRIX_MD_FILENAME}
        for p in (docs_dir / "studies").glob("*.md"):
            expected_docs.add(f"studies/{p.name}")
        self.assertEqual(set(nav_paths), expected_docs, "mkdocs.yml nav and docs/**/*.md out of sync")

        # Verify zero broken local relative links across docs/index.md, MASTER_FORENSIC_MATRIX.md, and docs/studies/*.md
        pages_to_check = [
            docs_dir / "index.md",
            docs_dir / mm.DOCS_MATRIX_MD_FILENAME,
        ] + sorted((docs_dir / "studies").glob("*.md"))
        for page in pages_to_check:
            text = page.read_text(encoding="utf-8")
            for target in _MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0]
                resolved = (page.parent / target_path).resolve()
                self.assertTrue(
                    resolved.is_file(),
                    f"Broken local link {target!r} in {page.relative_to(ROOT)} -> {resolved}",
                )

    def test_llms_txt_byte_for_byte_parity_and_freshness(self):
        root_llms = (ROOT / "llms.txt").read_bytes()
        docs_llms = (ROOT / "docs" / "llms.txt").read_bytes()
        self.assertEqual(root_llms, docs_llms, "llms.txt and docs/llms.txt must be byte-for-byte identical")

        text = root_llms.decode("utf-8")
        self.assertNotIn("v1.14.3", text, "Stale version v1.14.3 found in llms.txt")
        self.assertIn("v1.14.5", text)
        self.assertIn("MASTER-FORENSIC-MATRIX.md", text)
        self.assertIn("MASTER_FORENSIC_MATRIX", text)
        for phase_num in range(1, 20):
            self.assertIn(f"Phase {phase_num} ", text, f"Missing Phase {phase_num} in llms.txt")

    def test_readme_and_docs_index_no_runon_lines_and_complete_coverage(self):
        readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
        index_text = (ROOT / "docs" / "index.md").read_text(encoding="utf-8")

        max_readme = max(len(line) for line in readme_text.splitlines())
        max_index = max(len(line) for line in index_text.splitlines())
        self.assertLessEqual(max_readme, 2000, f"README.md has run-on line of {max_readme} chars")
        self.assertLessEqual(max_index, 2000, f"docs/index.md has run-on line of {max_index} chars")

        all_reports = sorted(p.name for p in (ROOT / "results").glob("*.md"))
        for report_name in all_reports:
            self.assertIn(report_name, readme_text, f"README.md missing link to {report_name}")
            expected_in_index = (
                mm.DOCS_MATRIX_MD_FILENAME if report_name == mm.MATRIX_MD_FILENAME else report_name
            )
            self.assertIn(expected_in_index, index_text, f"docs/index.md missing link to {expected_in_index}")


if __name__ == "__main__":
    unittest.main()
