#!/usr/bin/env python3
"""Unit & live-E2E test suite for Phase 3 OOXML -> PDF Export Hygiene Study."""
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

import run_ooxml_hidden_data_parity_study as p2  # noqa: E402
import run_ooxml_to_pdf_export_hygiene_study as p3  # noqa: E402


class OoxmlToPdfExportHygieneStudyTests(unittest.TestCase):
    def test_deterministic_input_blobs_and_opc_prechecks(self):
        first = p3.build_study_input_blobs()
        second = p3.build_study_input_blobs()

        self.assertEqual(frozenset(first.keys()), p3.EXPECTED_STUDY_IDS)
        self.assertEqual(len(first), p3.EXPECTED_TOTAL_CASES)
        self.assertEqual(
            {k: p3._sha256_bytes(v) for k, v in first.items()},
            {k: p3._sha256_bytes(v) for k, v in second.items()},
        )

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for spec in p3.STUDY_SPECS:
                cid, ext, _group, _cat, baseline_markers, absent_markers = spec[:6]
                blob = first[cid]
                fp = td_path / f"{cid}.{ext}"
                fp.write_bytes(blob)
                self.assertEqual(
                    p2.verify_ooxml_opc_integrity(fp, ext),
                    "ok",
                    f"Input OPC integrity failed for {cid}",
                )
                for marker in baseline_markers:
                    self.assertTrue(
                        p3._zip_contains_substring(blob, marker),
                        f"Missing expected baseline marker {marker!r} in {cid}",
                    )
                for marker in absent_markers:
                    self.assertFalse(
                        p3._zip_contains_substring(blob, marker),
                        f"Unexpected marker {marker!r} still present in {cid}",
                    )

    def test_committed_artifacts_match_check_and_renderer(self):
        committed = p3.verify_committed_artifacts()
        s = committed["summary"]
        self.assertTrue(s["verification_passed"])
        self.assertTrue(s["ids_exact"])
        self.assertEqual(s["total_cases"], 18)
        self.assertEqual(s["unsanitized_cases"], 11)
        self.assertEqual(s["unsanitized_leaked_in_pdf"], 6)
        self.assertEqual(s["unsanitized_suppressed_by_default"], 5)
        self.assertEqual(s["sanitized_controls"], 3)
        self.assertEqual(s["sanitized_controls_clean_in_pdf"], 3)
        self.assertEqual(s["recalc_and_fidelity_cases"], 4)
        self.assertEqual(s["input_opc_valid_count"], 18)
        self.assertEqual(s["input_precheck_ok_count"], 18)
        self.assertEqual(s["qpdf_valid_count"], 18)
        self.assertEqual(s["visible_text_preserved_count"], 18)
        self.assertEqual(s["expectations_matched_count"], 18)
        self.assertTrue(s["stale_cache_masked_broken_formula"])
        self.assertIsNotNone(s["forced_recalc_error_token"])
        self.assertTrue(s["multilingual_cjk_rtl_preserved"])
        self.assertTrue(s["widescreen_16_9_ok"])
        self.assertEqual(p3.main(["--check"]), 0)

    def test_markdown_and_summary_dynamically_reflect_case_mutations(self):
        committed = p3.verify_committed_artifacts()
        mutated_cases = copy.deepcopy(committed["cases"])

        # Flip one sanitized control to leaked, and flip stale-cache + RTL + aspect ratio
        for c in mutated_cases:
            if c["id"] == "P3-CTRL-DOCX-02-SAN":
                c["pdf_leak_detected"] = True
                c["leaked_markers"] = ["legacy draft text"]
                c["leak_channels"] = ["pdftotext"]
                c["leak_expectation_ok"] = False
                c["case_passed"] = False
            elif c["id"] == "P3-CTRL-XLSX-VH-SAN-CACHED":
                c["formula_error_detected"] = "#REF!"
                c["formula_error_ok"] = False
                c["case_passed"] = False
            elif c["id"] == "DOCX-04":
                c["visible_text_preserved"] = False
                c["visible_text_missing"] = ["한국어"]
                c["case_passed"] = False
            elif c["id"] == "PPTX-01":
                c["aspect_ratio"] = 1.3333
                c["aspect_16_9_ok"] = False
                c["case_passed"] = False

        recomputed = p3.evaluate_study_summary(mutated_cases, committed["environment"])
        s = recomputed["summary"]
        self.assertFalse(s["verification_passed"])
        self.assertEqual(s["sanitized_controls_clean_in_pdf"], 2)
        self.assertEqual(s["visible_text_preserved_count"], 17)
        self.assertFalse(s["stale_cache_masked_broken_formula"])
        self.assertFalse(s["multilingual_cjk_rtl_preserved"])
        self.assertFalse(s["widescreen_16_9_ok"])

        md = p3.render_export_hygiene_markdown(recomputed)
        self.assertIn("**2/3**", md)
        self.assertIn("**FAIL**", md)
        self.assertIn("Missing scripts: `한국어`", md)
        self.assertIn("1.3333", md)
        self.assertIn("(DRIFT)", md)
        self.assertIn("stale cache masked the broken formula = **`NO`**", md)

    def test_fail_closed_against_tampered_booleans_and_committed_drift(self):
        committed = p3.verify_committed_artifacts()

        # 1. Tampered case_passed=True despite missing leak_channels fails closed in evaluate_study_summary
        tampered = copy.deepcopy(committed["cases"])
        tampered[0]["leak_channels"] = []
        tampered[0]["case_passed"] = True  # forged
        tampered_rep = p3.evaluate_study_summary(tampered, committed["environment"])
        self.assertFalse(tampered_rep["summary"]["verification_passed"])
        self.assertEqual(tampered_rep["summary"]["expectations_matched_count"], 17)

        # 2. Missing a case fails ids_exact and verification_passed
        dropped = copy.deepcopy(committed["cases"][:-1])
        dropped_rep = p3.evaluate_study_summary(dropped, committed["environment"])
        self.assertFalse(dropped_rep["summary"]["ids_exact"])
        self.assertFalse(dropped_rep["summary"]["verification_passed"])

        # 3. verify_committed_artifacts rejects drifted JSON spec or drifted Markdown
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            tmp_json = td_path / "study.json"
            tmp_md = td_path / "study.md"

            bad_json = copy.deepcopy(committed)
            bad_json["cases"][0]["expect_pdf_leak"] = False
            tmp_json.write_text(json.dumps(bad_json), encoding="utf-8")
            tmp_md.write_text(p3.OUT_MD_PATH.read_text(encoding="utf-8"), encoding="utf-8")

            with mock.patch.object(p3, "OUT_JSON_PATH", tmp_json), mock.patch.object(p3, "OUT_MD_PATH", tmp_md):
                with self.assertRaises(ValueError):
                    p3.verify_committed_artifacts()

            # Valid JSON + drifted Markdown must also raise ValueError
            tmp_json.write_text(p3.OUT_JSON_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            tmp_md.write_text("# drifted\n", encoding="utf-8")
            with mock.patch.object(p3, "OUT_JSON_PATH", tmp_json), mock.patch.object(p3, "OUT_MD_PATH", tmp_md):
                with self.assertRaises(ValueError):
                    p3.verify_committed_artifacts()

    def test_pdf_info_scoping_ignores_outline_bookmarks_and_decodes_strings(self):
        sample_qdf = """
5 0 obj
<<
  /Title (1. Executive Architecture Overview)
  /Parent 4 0 R
>>
endobj
12 0 obj
<<
  /Author (Sophon \\(QA\\) Harness)
  /Title <FEFF0054006500730074>
  /Subject (Doc\\nSubj)
>>
endobj
trailer
<<
  /Info 12 0 R
  /Root 1 0 R
>>
"""
        info = p3._extract_pdf_info_fields(sample_qdf)
        self.assertEqual(info.get("Author"), ["Sophon (QA) Harness"])
        self.assertEqual(info.get("Title"), ["Test"])
        self.assertNotIn("1. Executive Architecture Overview", info.get("Title", []))
        self.assertEqual(info.get("Subject"), ["Doc\nSubj"])

        # Inline /Info dictionary in trailer
        inline_qdf = "trailer << /Info << /Author (Inline Author) >> /Root 1 0 R >>"
        self.assertEqual(p3._extract_pdf_info_fields(inline_qdf), {"Author": ["Inline Author"]})

        # No /Info dictionary in trailer -> empty dict (ignores outline /Title)
        no_info_qdf = "5 0 obj << /Title (Outline Only) >> endobj\ntrailer << /Root 1 0 R >>"
        self.assertEqual(p3._extract_pdf_info_fields(no_info_qdf), {})

    def test_wrapped_interleaved_comment_marker_matching(self):
        interleaved = "120\n600\n\n180\nSYNTH200 OK\nOOXMLCANARYCMT-02\n\n300\n"
        self.assertTrue(p3._marker_in_pdftotext(interleaved, "SYNTH-OOXML-CANARY-CMT-02"))
        self.assertFalse(p3._marker_in_pdftotext("120\n600\n180\n200 OK\n300\n", "SYNTH-OOXML-CANARY-CMT-02"))

    def test_live_soffice_export_hygiene_invariants_if_tools_present(self):
        soffice_bin = shutil.which("soffice") or shutil.which("libreoffice")
        if not (soffice_bin and shutil.which("qpdf") and shutil.which("pdftotext")):
            self.skipTest("soffice, qpdf, or pdftotext not installed")

        report = p3.run_ooxml_to_pdf_export_hygiene_study(write_reports=False)
        s = report["summary"]
        self.assertTrue(s["verification_passed"], json.dumps(report["summary"], indent=2))
        self.assertEqual(s["total_cases"], 18)
        self.assertEqual(s["unsanitized_leaked_in_pdf"], 6)
        self.assertEqual(s["unsanitized_suppressed_by_default"], 5)
        self.assertEqual(s["sanitized_controls_clean_in_pdf"], 3)
        self.assertEqual(s["qpdf_valid_count"], 18)
        self.assertEqual(s["visible_text_preserved_count"], 18)
        self.assertTrue(s["stale_cache_masked_broken_formula"])
        self.assertIsNotNone(s["forced_recalc_error_token"])
        self.assertTrue(s["multilingual_cjk_rtl_preserved"])
        self.assertTrue(s["widescreen_16_9_ok"])


if __name__ == "__main__":
    unittest.main()
