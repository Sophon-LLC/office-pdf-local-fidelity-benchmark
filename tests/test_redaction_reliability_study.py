#!/usr/bin/env python3
"""Unit & empirical invariant tests for Phase 1 PDF Redaction Reliability Study."""
import copy
import hashlib
import json
import os
import shutil
import sys
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_redaction_reliability_study as study  # noqa: E402


class RedactionReliabilityStudyTest(unittest.TestCase):
    def test_supplemental_synthetic_study_pdfs_are_bit_deterministic(self):
        first = study.generate_synthetic_study_blobs()
        second = study.generate_synthetic_study_blobs()
        self.assertEqual(set(first.keys()), set(second.keys()))
        self.assertEqual(len(first), 9)
        for key in first:
            self.assertEqual(
                hashlib.sha256(first[key]).hexdigest(),
                hashlib.sha256(second[key]).hexdigest(),
                f"Non-deterministic bytes for {key}",
            )

    def test_phase1_study_empirical_invariants_if_tools_present(self):
        if not (shutil.which("qpdf") and shutil.which("pdftotext") and shutil.which("gs")):
            self.skipTest("qpdf, pdftotext, or gs not installed")

        rep = study.run_study(sophon_audit_bin=None, write_reports=False)
        self.assertEqual(rep["summary"]["total_cases"], 16)
        self.assertEqual(rep["summary"]["leak_cases"], 7)
        self.assertEqual(rep["summary"]["benign_control_cases"], 8)
        self.assertEqual(rep["summary"]["inconclusive_cases"], 1)
        self.assertEqual(rep["summary"]["combined_3layer_detection_rate"], "7/7")
        self.assertEqual(rep["summary"]["benign_canary_hits"], "0/8")
        self.assertEqual(rep["summary"]["blind_non_ocr_classification_accuracy"], "16/16")

        by_id = {c["id"]: c for c in rep["detection_cases"]}
        # Every synthetic PDF must pass qpdf --check with zero warnings ("ok")
        for cid, c in by_id.items():
            self.assertEqual(c["qpdf_check_status"], "ok", f"{cid} qpdf status: {c['qpdf_check_status']}")
            self.assertTrue(c["non_ocr_matches_expected"], f"{cid} blind non-OCR mismatch")

        # Key single-layer blind-spot proofs
        self.assertFalse(by_id["STUDY-CMAP-01"]["raw_ascii_detected"])
        self.assertFalse(by_id["STUDY-CMAP-01"]["qpdf_uncompressed_detected"])
        self.assertTrue(by_id["STUDY-CMAP-01"]["pdftotext_detected"])

        self.assertTrue(by_id["STUDY-INCR-01"]["raw_ascii_detected"])
        self.assertFalse(by_id["STUDY-INCR-01"]["qpdf_uncompressed_detected"])
        self.assertFalse(by_id["STUDY-INCR-01"]["pdftotext_detected"])
        self.assertEqual(by_id["STUDY-INCR-01"]["eof_revisions"], 2)

        self.assertEqual(by_id["STUDY-IMG-01"]["non_ocr_status"], "INCONCLUSIVE_NO_TEXT")
        self.assertFalse(by_id["STUDY-IMG-01"]["has_extracted_text"])

        # Remediation workflow invariants
        rem_by_id = {r["id"]: r for r in rep["remediation_workflows"]}
        self.assertFalse(rem_by_id["WF-01"]["canary_survived"])
        self.assertTrue(rem_by_id["WF-01"]["control_phrase_retained"])

        self.assertTrue(rem_by_id["WF-02"]["canary_survived"])
        self.assertTrue(rem_by_id["WF-02"]["control_phrase_retained"])

        for wid in ("WF-03", "WF-04", "WF-05"):
            self.assertFalse(rem_by_id[wid]["canary_survived"], f"{wid} leaked")
            self.assertFalse(rem_by_id[wid]["control_phrase_retained"], f"{wid} unexpectedly kept text")
            self.assertGreater(rem_by_id[wid]["size_ratio"], 2.0)
        self.assertGreater(rem_by_id["WF-04"]["output_bytes"], rem_by_id["WF-03"]["output_bytes"])

        # Standalone Markdown (without sophon) must NOT claim sophon v1.14.5 results
        md_no_sophon = study.render_study_markdown(rep)
        self.assertIn("Conflict-of-Interest", md_no_sophon)
        self.assertNotIn("Disclosed Blind Spots & False Positives of", md_no_sophon)

        # SVG must be genuinely data-driven (not hardcoded CLEAN/LEAKS or misses)
        svg_clean = study.render_tradeoffs_svg(rep)
        ET.fromstring(svg_clean)
        self.assertIn("misses Meta/%%EOF/Annot", svg_clean)
        self.assertNotIn("misses Meta/Form", svg_clean)

        mutated = copy.deepcopy(rep)
        mutated["remediation_workflows"][2]["canary_survived"] = True  # WF-03
        mutated["remediation_workflows"][0]["control_phrase_retained"] = False  # WF-01
        svg_mut = study.render_tradeoffs_svg(mutated)
        ET.fromstring(svg_mut)
        self.assertEqual(svg_mut.count(">LEAKS<"), 2)
        self.assertEqual(svg_mut.count(">KEPT<"), 1)

    def test_committed_study_artifacts_match_generators_byte_exact(self):
        json_path = os.path.join(ROOT, "results", "pdf-redaction-reliability-study.json")
        md_path = os.path.join(ROOT, "results", "PDF-REDACTION-RELIABILITY-STUDY.md")
        svg_path = os.path.join(ROOT, "docs", "pdf-redaction-reliability-tradeoffs.svg")
        with open(json_path, encoding="utf-8") as f:
            data = json.load(f)
        with open(md_path, encoding="utf-8") as f:
            md_committed = f.read()
        with open(svg_path, encoding="utf-8") as f:
            svg_committed = f.read()

        self.assertEqual(data["summary"]["total_cases"], 16)
        self.assertEqual(data["summary"]["sophon_pdf_audit_benign_false_positives"], "2/8")
        self.assertEqual(
            set(data["summary"]["sophon_pdf_audit_fp_cases"]),
            {"STUDY-FP-BLACK-HEADER", "STUDY-FP-BLACK-TABLE"},
        )
        self.assertEqual(study.render_study_markdown(data), md_committed)
        self.assertEqual(study.render_tradeoffs_svg(data), svg_committed)
        ET.parse(svg_path)

    def test_canary_pass_fails_closed_and_report_mutations_reflect_data(self):
        from subprocess import CompletedProcess
        from unittest.mock import patch

        ok_primary = CompletedProcess([], 0, json.dumps({"results": [{"risk_level": "high", "findings": [], "signals": {}}]}), "")
        for rc, out in [(2, ""), (0, "not-json"), (0, json.dumps({"results": []}))]:
            with patch.object(study.subprocess, "run", side_effect=[ok_primary, CompletedProcess([], rc, out, "err")]):
                res = study._run_sophon_pdf_audit(study.Path("dummy.pdf"), "/usr/bin/true", expected_canary="CANARY")
                self.assertEqual(res["status"], "error", f"Failed to fail closed on rc={rc}, out={out!r}")

        with open(os.path.join(ROOT, "results", "pdf-redaction-reliability-study.json"), encoding="utf-8") as f:
            mut = json.load(f)
        mut["summary"]["combined_3layer_detection_rate"] = "6/7"
        mut["summary"]["sophon_pdf_audit_benign_false_positives"] = "0/8"
        mut["summary"]["sophon_pdf_audit_fp_cases"] = []
        mut["remediation_workflows"][2]["canary_survived"] = True  # WF-03
        by_id_mut = {c["id"]: c for c in mut["detection_cases"]}
        by_id_mut["PDF-01"]["sophon_pdf_audit"]["risk_level"] = "high"
        by_id_mut["STUDY-IMG-01"]["sophon_pdf_audit"]["risk_level"] = "medium"
        by_id_mut["STUDY-IMG-01"]["sophon_pdf_audit"]["findings_count"] = 1
        svg_mut = study.render_tradeoffs_svg(mut)
        md_mut = study.render_study_markdown(mut)
        self.assertIn("6/7 (1 missed)", svg_mut)
        self.assertNotIn("6/7 (all classes)", svg_mut)
        self.assertIn("eliminated canaries in **`2/3`** raster workflows", md_mut)
        self.assertIn("Flagged **`0/8`** benign controls", md_mut)
        self.assertNotIn("Flagged **`2/8`**", md_mut)
        self.assertIn("`PDF-01` `/CropBox` mismatch at `high`", md_mut)
        self.assertIn("returned `medium` (1 findings) on `STUDY-IMG-01`", md_mut)
        self.assertNotIn("(0 findings)", md_mut)


if __name__ == "__main__":
    unittest.main()
