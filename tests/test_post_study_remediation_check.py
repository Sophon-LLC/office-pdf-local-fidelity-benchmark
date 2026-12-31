#!/usr/bin/env python3
"""Unit, determinism, qpdf syntax, fail-closed, and mutation tests for Phase 1.1 Verification Addendum."""
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_post_study_remediation_check as addendum  # noqa: E402
import run_redaction_reliability_study as phase1  # noqa: E402


class PostStudyRemediationCheckTest(unittest.TestCase):
    def test_adversarial_regression_pdfs_are_deterministic_and_qpdf_clean(self):
        first = addendum.generate_adversarial_regression_blobs()
        second = addendum.generate_adversarial_regression_blobs()
        self.assertEqual(set(first.keys()), set(second.keys()))
        self.assertEqual(len(first), 6)
        for key, blob in first.items():
            self.assertEqual(
                hashlib.sha256(blob).hexdigest(),
                hashlib.sha256(second[key]).hexdigest(),
                f"Non-deterministic bytes for {key}",
            )

        if not shutil.which("qpdf"):
            self.skipTest("qpdf not installed")
        with tempfile.TemporaryDirectory() as td:
            for key, blob in first.items():
                p = Path(td) / f"{key}.pdf"
                p.write_bytes(blob)
                self.assertEqual(phase1._qpdf_check(p), "ok", f"{key} failed qpdf --check")

    def test_candidate_runner_fails_closed_on_bad_exit_or_json(self):
        for rc, out in [(2, ""), (0, "not-json"), (0, json.dumps({"results": []}))]:
            with patch.object(addendum.subprocess, "run", return_value=CompletedProcess([], rc, out, "err")):
                with self.assertRaises(RuntimeError):
                    addendum._run_candidate_audit_raw(Path("dummy.pdf"), "/usr/bin/true")

    def test_committed_phase1_1_artifacts_match_generator_and_mutations(self):
        json_path = Path(ROOT) / "results" / "phase-1.1-post-study-verification.json"
        md_path = Path(ROOT) / "results" / "PHASE-1.1-POST-STUDY-VERIFICATION.md"
        data = json.loads(json_path.read_text(encoding="utf-8"))
        md_committed = md_path.read_text(encoding="utf-8")

        self.assertEqual(data["summary"]["phase1_total_cases"], 16)
        self.assertEqual(data["summary"]["baseline_benign_false_positives"], "2/8")
        self.assertEqual(data["summary"]["candidate_benign_false_positives"], "0/8")
        self.assertEqual(data["summary"]["adversarial_pass_rate"], "6/6")
        self.assertEqual(addendum.render_post_study_markdown(data), md_committed)

        # Mutation proof: every reported figure in Markdown must reflect the JSON data (zero hardcoded claims)
        mut = copy.deepcopy(data)
        mut["summary"]["candidate_benign_false_positives"] = "1/8"
        mut["summary"]["candidate_fp_cases"] = ["STUDY-FP-BLACK-TABLE"]
        mut["summary"]["adversarial_pass_rate"] = "5/6"
        mut["adversarial_regressions"][0]["passed"] = False
        mut["adversarial_regressions"][0]["actual_risk"] = "clean"
        for row in mut["phase1_comparisons"]:
            if row["id"] == "STUDY-IMG-01":
                row["candidate_risk"] = "clean"
                row["candidate_findings"] = 0
                row["candidate_image_only_signal"] = False
        md_mut = addendum.render_post_study_markdown(mut)
        self.assertIn("**`1/8`** (`STUDY-FP-BLACK-TABLE`)", md_mut)
        self.assertNotIn("**`0/8`**", md_mut)
        self.assertIn("**`5/6`** passed", md_mut)
        self.assertIn("**FAIL**", md_mut)
        self.assertIn("`image_only_unverified_without_ocr=False`", md_mut)


if __name__ == "__main__":
    unittest.main()
