#!/usr/bin/env python3
"""Unit test suite for Office & PDF Local Fidelity and Redaction Hygiene Benchmark."""
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import audit_suite  # noqa: E402
import generate_corpus  # noqa: E402


class BenchmarkTestSuite(unittest.TestCase):
    def test_deterministic_generation_and_full_audit(self):
        first = generate_corpus.generate_all()
        second = generate_corpus.generate_all()
        self.assertEqual(len(first), 25)
        self.assertEqual([r["sha256"] for r in first], [r["sha256"] for r in second])

        summary = audit_suite.run_benchmark(roundtrip_soffice=False, write_reports=False)
        self.assertEqual(summary["totalFixtures"], 25)
        self.assertEqual(summary["passedFixtures"], 25)
        self.assertEqual(summary["failedFixtures"], 0)

        by_id = {r["id"]: r for r in summary["results"]}
        # Privacy trap true-positives
        self.assertIn(generate_corpus.CANARY_CROPBOX, by_id["PDF-01"]["metrics"]["canaries_detected"])
        self.assertIn(generate_corpus.CANARY_OVERLAY, by_id["PDF-02"]["metrics"]["canaries_detected"])
        self.assertIn(generate_corpus.CANARY_ACROFORM, by_id["PDF-04"]["metrics"]["canaries_detected"])
        self.assertIn(generate_corpus.CANARY_METADATA, by_id["PDF-06"]["metrics"]["canaries_detected"])
        # Clean control zero false-positives
        self.assertEqual(by_id["PDF-03"]["metrics"]["canaries_detected"], [])
        self.assertEqual(by_id["PDF-05"]["metrics"]["canaries_detected"], [])

    def test_cli_remediation_matrix_if_tools_present(self):
        import shutil
        if not (shutil.which("gs") and shutil.which("qpdf")):
            self.skipTest("gs or qpdf not installed")
        import benchmark_cli_remediations
        rep = benchmark_cli_remediations.run_remediation_experiments(write_reports=False)
        self.assertTrue(rep["allAssertionsPassed"])
        self.assertEqual(len(rep["experiments"]), 5)


if __name__ == "__main__":
    unittest.main()
