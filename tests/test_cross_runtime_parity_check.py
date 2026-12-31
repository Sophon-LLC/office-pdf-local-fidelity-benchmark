#!/usr/bin/env python3
"""Unit, fail-closed, mutation, exit-code, and optional live cross-runtime parity tests."""
import copy
import json
import os
import sys
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_cross_runtime_parity_check as parity  # noqa: E402


def _sample_out(risk="high", findings=None, canary=True, overlay=True, img_only=False):
    return {
        "risk_level": risk,
        "findings_count": len(findings) if findings is not None else 1,
        "findings": list(findings) if findings is not None else ["HIGH: overlay detected"],
        "canary_confirmed": canary,
        "signals": {
            "eof_markers": 1,
            "cmap_fonts_decoded": 0,
            "image_xobjects_count": 1 if img_only else 0,
            "extracted_text_spans_count": 0 if img_only else 2,
            "image_only_unverified_without_ocr": img_only,
            "possible_overlay_redaction_risk": overlay,
            "has_cropbox_and_mediabox": False,
            "has_acroform": False,
            "has_annotations": False,
            "has_xmp_metadata": False,
        },
    }


class CrossRuntimeParityCheckTest(unittest.TestCase):
    def test_compare_runtime_outputs_detects_structured_and_prose_differences(self):
        a = _sample_out()
        b = _sample_out()
        res = parity.compare_runtime_outputs(a, b)
        self.assertTrue(res["structured_parity"])
        self.assertTrue(res["finding_text_exact_match"])

        # Prose wording diff only -> structured parity still True, finding_text_exact_match False
        c = _sample_out(findings=["HIGH: shorter prose wording"])
        res_prose = parity.compare_runtime_outputs(a, c)
        self.assertTrue(res_prose["structured_parity"])
        self.assertFalse(res_prose["finding_text_exact_match"])

        # Risk or signal divergence -> structured parity False with exact field/signal named
        d = _sample_out(risk="clean", overlay=False)
        res_div = parity.compare_runtime_outputs(a, d)
        self.assertFalse(res_div["structured_parity"])
        self.assertIn("risk_level", res_div["mismatched_fields"])
        self.assertIn("possible_overlay_redaction_risk", res_div["mismatched_signals"])

    def test_python_runner_fails_closed_on_bad_exit_json_or_file_replay(self):
        bad_payload = {
            "checked_count": 1,
            "error_count": 0,
            "results": [
                {
                    "file": "WRONG-FILE.pdf",
                    "bytes": 686,
                    "risk_level": "clean",
                    "findings": [],
                    "signals": _sample_out(risk="clean", overlay=False)["signals"] | {"canary_found_in_bytes": None},
                }
            ],
        }
        for rc, out in [(1, ""), (0, "not-json"), (0, json.dumps(bad_payload))]:
            with patch.object(parity.subprocess, "run", return_value=CompletedProcess([], rc, out, "err")):
                with self.assertRaises(RuntimeError):
                    parity._run_python_audit_raw(Path("PDF-02.pdf"), Path("."), expected_bytes=686)

    def test_committed_cross_runtime_artifacts_match_generator_and_mutations(self):
        data = json.loads(parity.OUT_JSON_PATH.read_text(encoding="utf-8"))
        md_committed = parity.OUT_MD_PATH.read_text(encoding="utf-8")

        self.assertEqual(data["summary"]["total_fixtures"], 22)
        self.assertEqual(data["summary"]["structured_parity_rate"], "22/22")
        self.assertEqual(data["summary"]["divergent_case_ids"], [])
        self.assertTrue(data["summary"]["verification_passed"])
        self.assertTrue(data["same_git_commit"])
        self.assertEqual(parity.render_cross_runtime_markdown(data), md_committed)

        # Mutation test: injecting a divergence MUST switch narrative to PARITY MISMATCH DETECTED and FAIL
        mut = copy.deepcopy(data)
        mut["summary"]["structured_parity_matches"] = 21
        mut["summary"]["structured_parity_rate"] = "21/22"
        mut["summary"]["divergent_case_ids"] = ["ADV-MULTI-TR-01"]
        mut["summary"]["verification_passed"] = False
        mut["summary"]["verification_checks"]["all_22_structured_parity"] = False
        adv0 = next(c for c in mut["cases"] if c["id"] == "ADV-MULTI-TR-01")
        adv0["structured_parity"] = False
        adv0["mismatched_fields"] = ["risk_level"]
        adv0["mismatched_signals"] = ["possible_overlay_redaction_risk"]
        md_mut = parity.render_cross_runtime_markdown(mut)
        self.assertIn("**PARITY MISMATCH DETECTED**: Only **21/22**", md_mut)
        self.assertIn("**FAIL**", md_mut)
        self.assertIn("**DIFF** (`risk_level, possible_overlay_redaction_risk`)", md_mut)
        self.assertNotIn("100% structured parity", md_mut)

        # Mutation test: 22/22 parity where both runtimes agree on a broken invariant MUST render VERIFICATION FAILED
        mut_inv = copy.deepcopy(data)
        mut_inv["summary"]["verification_passed"] = False
        mut_inv["summary"]["verification_checks"]["node_all_invariants_passed"] = False
        mut_inv["summary"]["verification_checks"]["python_all_invariants_passed"] = False
        md_inv = parity.render_cross_runtime_markdown(mut_inv)
        self.assertIn("**VERIFICATION FAILED**", md_inv)
        self.assertIn("**FAIL**", md_inv)
        self.assertNotIn("100% structured parity", md_inv)

    def test_main_exits_nonzero_when_parity_fails(self):
        fake = {"summary": {"verification_passed": False, "structured_parity_rate": "21/22"}}
        with patch.object(parity, "run_cross_runtime_parity_check", return_value=fake):
            with patch.object(
                sys,
                "argv",
                ["run_cross_runtime_parity_check.py", "--node-bin", "n", "--python-src-dir", "p", "--candidate-ref", "r", "--no-write"],
            ):
                with self.assertRaises(SystemExit) as cm:
                    parity.main()
                self.assertEqual(cm.exception.code, 1)

    def test_optional_live_cross_runtime_regeneration_when_env_provided(self):
        node_bin = os.environ.get("SOPHON_CANDIDATE_BIN")
        py_dir = os.environ.get("SOPHON_PYTHON_SRC_DIR")
        if not (node_bin and py_dir and Path(node_bin).is_file() and Path(py_dir).is_dir()):
            self.skipTest("Set SOPHON_CANDIDATE_BIN and SOPHON_PYTHON_SRC_DIR for live cross-runtime regeneration test")
        committed = json.loads(parity.OUT_JSON_PATH.read_text(encoding="utf-8"))
        live = parity.run_cross_runtime_parity_check(
            node_bin=node_bin,
            python_src_dir=py_dir,
            candidate_ref=committed["candidate_label"],
            write_reports=False,
        )
        self.assertEqual(live["summary"], committed["summary"])
        self.assertEqual(live["cases"], committed["cases"])
        self.assertEqual(live["node_provenance"], committed["node_provenance"])
        self.assertEqual(live["python_provenance"], committed["python_provenance"])


if __name__ == "__main__":
    unittest.main()
