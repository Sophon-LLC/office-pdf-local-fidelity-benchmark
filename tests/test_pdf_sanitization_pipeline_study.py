#!/usr/bin/env python3
"""Unit & live-E2E test suite for Phase 4 PDF Sanitization Pipeline Survival Study."""
from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_pdf_sanitization_pipeline_study as p4  # noqa: E402


class PdfSanitizationPipelineStudyTests(unittest.TestCase):
    def test_deterministic_pdf_blobs_and_baseline_canary_prechecks(self):
        first = p4.build_study_pdf_blobs()
        second = p4.build_study_pdf_blobs()

        self.assertEqual(frozenset(first.keys()), p4.EXPECTED_FIXTURE_IDS)
        self.assertEqual(len(first), p4.EXPECTED_TOTAL_FIXTURES)
        self.assertEqual(
            {k: p4._sha256_bytes(v) for k, v in first.items()},
            {k: p4._sha256_bytes(v) for k, v in second.items()},
        )
        # All 13 PDFs must be distinct valid PDF headers
        self.assertEqual(len(set(first.values())), p4.EXPECTED_TOTAL_FIXTURES)
        for fid, group, _cls, canary, _vis, expect_leak, _desc in p4.FIXTURE_SPECS:
            blob = first[fid]
            self.assertTrue(blob.startswith(b"%PDF-1.7\n"), fid)
            self.assertEqual(p4._canary_in_bytes(blob, canary), expect_leak, fid)

    def test_committed_artifacts_match_check_and_renderer(self):
        committed = p4.verify_committed_artifacts()
        s = committed["summary"]
        pipes = committed["pipelines"]

        self.assertEqual(committed["schema_version"], p4.SCHEMA_VERSION)
        self.assertEqual(committed["study"], p4.STUDY_NAME)
        self.assertTrue(s["verification_passed"])
        self.assertTrue(s["ids_exact"])
        self.assertTrue(s["invariants_ok"])
        self.assertEqual(s["total_fixtures"], 13)
        self.assertEqual(s["threat_fixtures"], 12)
        self.assertEqual(s["benign_controls"], 1)
        self.assertEqual(s["pipeline_count"], 4)
        self.assertEqual(s["total_pipeline_runs"], 52)
        self.assertEqual(s["baseline_threats_detected"], 12)
        self.assertEqual(s["baseline_controls_clean"], 1)
        self.assertEqual(s["fixtures_passed_count"], 13)

        self.assertEqual(pipes["qpdf_rewrite"]["threats_purged"], 1)
        self.assertEqual(pipes["gs_pdfwrite_default"]["threats_purged"], 4)
        self.assertEqual(pipes["gs_pdfwrite_hardened"]["threats_purged"], 7)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["threats_purged"], 12)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["searchable_count"], 0)
        self.assertEqual(p4.main(["--check"]), 0)

    def test_markdown_and_summary_dynamically_reflect_case_mutations(self):
        committed = p4.verify_committed_artifacts()
        mutated = copy.deepcopy(committed["fixtures"])

        # Flip raster pipeline on P4-PDF-BLACK-OVERLAY to leaked (breaks security invariant!)
        mutated[7]["pipelines"]["gs_pdfimage24_raster"]["canary_detected"] = True
        mutated[7]["pipelines"]["gs_pdfimage24_raster"]["detection_channels"] = ["raw_pdf"]

        recomputed = p4.evaluate_study_summary(mutated, committed["environment"])
        self.assertFalse(recomputed["summary"]["invariants_ok"])
        self.assertFalse(recomputed["summary"]["verification_passed"])
        self.assertEqual(recomputed["pipelines"]["gs_pdfimage24_raster"]["threats_purged"], 11)
        self.assertEqual(recomputed["pipelines"]["gs_pdfimage24_raster"]["threats_leaked"], 1)

        md = p4.render_sanitization_study_markdown(recomputed)
        self.assertIn("**`11/12 (91.7%)`**", md)
        self.assertIn("Overall Phase 4 study verification = **FAIL**", md)

    def test_fail_closed_against_forged_json_type_coercion_and_cli_errors(self):
        committed = p4.verify_committed_artifacts()

        def _assert_rejected(mutator, label: str) -> None:
            bad = copy.deepcopy(committed)
            mutator(bad)
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                tmp_json = td_path / "study.json"
                tmp_md = td_path / "study.md"
                tmp_json.write_text(json.dumps(bad), encoding="utf-8")
                tmp_md.write_text(p4.render_sanitization_study_markdown(bad), encoding="utf-8")
                with mock.patch.object(p4, "OUT_JSON_PATH", tmp_json), mock.patch.object(p4, "OUT_MD_PATH", tmp_md):
                    with self.assertRaises(ValueError, msg=f"Expected ValueError for {label}"):
                        p4.verify_committed_artifacts()
                    self.assertEqual(p4.main(["--check"]), 1, f"main --check must return 1 for {label}")

        # 1. Boolean/int type coercion in summary (1 instead of True)
        _assert_rejected(lambda d: d["summary"].update({"verification_passed": 1}), "summary bool coerced to int")

        # 2. Float input_bytes
        _assert_rejected(
            lambda d: d["fixtures"][0].update({"input_bytes": float(d["fixtures"][0]["input_bytes"])}),
            "float input_bytes",
        )

        # 3. False as qpdf_exit_code (False == 0 in Python)
        _assert_rejected(
            lambda d: d["fixtures"][0]["baseline"].update({"qpdf_exit_code": False}),
            "bool False as exit code",
        )

        # 4. Baseline output_bytes mismatch vs input_bytes
        _assert_rejected(
            lambda d: d["fixtures"][0]["baseline"].update({"output_bytes": 999999}),
            "baseline output_bytes mismatch",
        )

        # 5. Size ratio mismatch vs output_bytes / input_bytes
        _assert_rejected(
            lambda d: d["fixtures"][0]["pipelines"]["qpdf_rewrite"].update({"size_ratio": 99.99}),
            "size_ratio drift",
        )

        # 6. Contradictory canary_detected=False with non-empty detection_channels
        _assert_rejected(
            lambda d: d["fixtures"][12]["pipelines"]["qpdf_rewrite"].update({"detection_channels": ["raw_pdf"]}),
            "channels mismatch canary_detected",
        )

        # 7. Non-canonical fixture order
        _assert_rejected(lambda d: d["fixtures"].reverse(), "reordered fixtures")

        # 8. Bad schema_version and empty environment
        _assert_rejected(lambda d: d.update({"schema_version": "0.0.0"}), "bad schema_version")
        _assert_rejected(lambda d: d["environment"].update({"gs": ""}), "empty gs env")

        # 9. Non-dict root JSON and null fixture entry fail cleanly with rc=1
        for bad_raw in ("[]", '{"fixtures": [null]}'):
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                tmp_json = td_path / "study.json"
                tmp_md = td_path / "study.md"
                tmp_json.write_text(bad_raw, encoding="utf-8")
                tmp_md.write_text("# bad\n", encoding="utf-8")
                with mock.patch.object(p4, "OUT_JSON_PATH", tmp_json), mock.patch.object(p4, "OUT_MD_PATH", tmp_md):
                    self.assertEqual(p4.main(["--check"]), 1)

        # 10. Drifted Markdown fails with rc=1
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            tmp_json = td_path / "study.json"
            tmp_md = td_path / "study.md"
            tmp_json.write_text(p4.OUT_JSON_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            tmp_md.write_text("# drifted\n", encoding="utf-8")
            with mock.patch.object(p4, "OUT_JSON_PATH", tmp_json), mock.patch.object(p4, "OUT_MD_PATH", tmp_md):
                self.assertEqual(p4.main(["--check"]), 1)

        # 11. Conflicting CLI flags --check --no-write return rc=1
        self.assertEqual(p4.main(["--check", "--no-write"]), 1)

    def test_live_pdf_sanitization_pipeline_invariants_if_tools_present(self):
        if not (shutil.which("qpdf") and shutil.which("gs") and shutil.which("pdftotext")):
            self.skipTest("qpdf, gs, or pdftotext not installed")

        report = p4.run_pdf_sanitization_pipeline_study(write_reports=False)
        s = report["summary"]
        pipes = report["pipelines"]

        self.assertTrue(s["verification_passed"], json.dumps(s, indent=2))
        self.assertEqual(s["total_fixtures"], 13)
        self.assertEqual(s["baseline_threats_detected"], 12)
        self.assertEqual(s["baseline_controls_clean"], 1)
        self.assertEqual(s["fixtures_passed_count"], 13)

        # Version-invariant security laws verified live on macOS & Ubuntu CI
        self.assertIn("P4-PDF-INCREMENTAL-HIST", pipes["qpdf_rewrite"]["purged_fixture_ids"])
        self.assertEqual(pipes["qpdf_rewrite"]["searchable_count"], 13)
        self.assertIn("P4-PDF-BLACK-OVERLAY", pipes["gs_pdfwrite_default"]["leaked_fixture_ids"])
        self.assertIn("P4-PDF-WHITE-ON-WHITE", pipes["gs_pdfwrite_default"]["leaked_fixture_ids"])
        self.assertEqual(pipes["gs_pdfwrite_default"]["searchable_count"], 13)
        self.assertGreaterEqual(
            pipes["gs_pdfwrite_hardened"]["threats_purged"],
            pipes["gs_pdfwrite_default"]["threats_purged"],
        )
        self.assertIn("P4-PDF-BLACK-OVERLAY", pipes["gs_pdfwrite_hardened"]["leaked_fixture_ids"])
        self.assertIn("P4-PDF-WHITE-ON-WHITE", pipes["gs_pdfwrite_hardened"]["leaked_fixture_ids"])
        self.assertEqual(pipes["gs_pdfwrite_hardened"]["searchable_count"], 13)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["threats_purged"], 12)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["threats_leaked"], 0)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["searchable_count"], 0)


if __name__ == "__main__":
    unittest.main()
