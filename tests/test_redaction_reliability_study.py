#!/usr/bin/env python3
"""Unit & empirical invariant tests for Phase 1 PDF Redaction Reliability Study."""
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
        self.assertEqual(len(first), 7)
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
        self.assertEqual(rep["summary"]["total_cases"], 14)
        self.assertEqual(rep["summary"]["leak_cases"], 7)
        self.assertEqual(rep["summary"]["benign_control_cases"], 6)
        self.assertEqual(rep["summary"]["inconclusive_cases"], 1)
        self.assertEqual(rep["summary"]["combined_3layer_detection_rate"], "7/7")
        self.assertEqual(rep["summary"]["inconclusive_correctly_flagged_no_text"], "1/1")

        by_id = {c["id"]: c for c in rep["detection_cases"]}
        # Every synthetic PDF must be structurally valid per qpdf --check
        for cid, c in by_id.items():
            self.assertTrue(c["qpdf_valid"], f"{cid} failed qpdf --check")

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
        self.assertTrue(rem_by_id["WF-01"]["searchable_text_retained"])

        self.assertTrue(rem_by_id["WF-02"]["canary_survived"])
        self.assertTrue(rem_by_id["WF-02"]["searchable_text_retained"])

        for wid in ("WF-03", "WF-04", "WF-05"):
            self.assertFalse(rem_by_id[wid]["canary_survived"], f"{wid} leaked")
            self.assertFalse(rem_by_id[wid]["searchable_text_retained"], f"{wid} unexpectedly kept text")
            self.assertGreater(rem_by_id[wid]["size_ratio"], 2.0)
        self.assertGreater(rem_by_id["WF-04"]["output_bytes"], rem_by_id["WF-03"]["output_bytes"])

        # Rendered Markdown & SVG sanity
        md = study.render_study_markdown(rep)
        self.assertIn("Conflict-of-Interest Disclosure", md)
        self.assertIn("INCONCLUSIVE_NO_TEXT", md)
        svg = study.render_tradeoffs_svg(rep)
        ET.fromstring(svg)

    def test_committed_study_artifacts_are_valid(self):
        json_path = os.path.join(ROOT, "results", "pdf-redaction-reliability-study.json")
        md_path = os.path.join(ROOT, "results", "PDF-REDACTION-RELIABILITY-STUDY.md")
        svg_path = os.path.join(ROOT, "docs", "pdf-redaction-reliability-tradeoffs.svg")
        self.assertTrue(os.path.isfile(json_path))
        self.assertTrue(os.path.isfile(md_path))
        self.assertTrue(os.path.isfile(svg_path))
        with open(json_path, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["summary"]["total_cases"], 14)
        ET.parse(svg_path)


if __name__ == "__main__":
    unittest.main()
