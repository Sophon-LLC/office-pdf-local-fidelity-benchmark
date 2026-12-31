#!/usr/bin/env python3
"""Unit, fail-closed, runtime-identity, mutation, cardinality, exit-code, and live cross-runtime parity tests."""
import copy
import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_cross_runtime_parity_check as parity  # noqa: E402
import run_post_study_remediation_check as addendum  # noqa: E402

EXISTING_CORPUS_PDF = Path(ROOT) / "corpus" / "PDF-01-cropbox-hidden-margin-trap.pdf"
EXISTING_CORPUS_BYTES = EXISTING_CORPUS_PDF.stat().st_size
OTHER_CORPUS_PDF = Path(ROOT) / "corpus" / "PDF-02-black-box-fake-redaction.pdf"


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


def _valid_python_payload(**overrides):
    base = {
        "checked_count": 1,
        "failed_count": 0,
        "error_count": 0,
        "fail_on": "none",
        "highest_risk": "clean",
        "results": [
            {
                "file": str(EXISTING_CORPUS_PDF),
                "bytes": EXISTING_CORPUS_BYTES,
                "failed": False,
                "exceeded": False,
                "valid_pdf_header": True,
                "risk_level": "clean",
                "findings": [],
                "signals": _sample_out(risk="clean", overlay=False)["signals"] | {"canary_found_in_bytes": None},
            }
        ],
    }
    base.update(overrides)
    return base


class CrossRuntimeParityCheckTest(unittest.TestCase):
    def test_compare_runtime_outputs_detects_structured_and_prose_differences(self):
        a = _sample_out()
        b = _sample_out()
        res = parity.compare_runtime_outputs(a, b)
        self.assertTrue(res["structured_parity"])
        self.assertTrue(res["finding_text_exact_match"])

        c = _sample_out(findings=["HIGH: shorter prose wording"])
        res_prose = parity.compare_runtime_outputs(a, c)
        self.assertTrue(res_prose["structured_parity"])
        self.assertFalse(res_prose["finding_text_exact_match"])

        d = _sample_out(risk="clean", overlay=False)
        res_div = parity.compare_runtime_outputs(a, d)
        self.assertFalse(res_div["structured_parity"])
        self.assertIn("risk_level", res_div["mismatched_fields"])
        self.assertIn("possible_overlay_redaction_risk", res_div["mismatched_signals"])

    def test_runtime_identity_enforcement_for_node_esm_and_python_isolation(self):
        # P1-01 & canonical entrypoint: non-audit-pdfs.mjs executables and missing files MUST be rejected
        with self.assertRaises(RuntimeError):
            parity._validate_node_esm_entrypoint(sys.executable)
        with self.assertRaises(RuntimeError):
            parity._validate_node_esm_entrypoint(Path(ROOT) / "scripts" / "run_cross_runtime_parity_check.py")
        with self.assertRaises(RuntimeError):
            parity._validate_node_esm_entrypoint(Path(ROOT) / "nonexistent-entrypoint.mjs")
        with tempfile.TemporaryDirectory() as td:
            wrong_mjs = Path(td) / "audit-ooxml.mjs"
            wrong_mjs.write_text("export {};\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                parity._validate_node_esm_entrypoint(wrong_mjs)

        # P1-01: isolated Python launcher MUST use -I and fail if sophon_pdf_audit directory is missing
        with self.assertRaises(FileNotFoundError):
            parity._run_python_cli(Path(ROOT) / "scripts", ["--version"])
        self.assertIn("pkg_root not in _mp.parents", parity._ISOLATED_PYTHON_LAUNCHER)

    def test_python_isolated_launcher_blocks_cwd_shadowing(self):
        # Prove a hostile sophon_pdf_audit package in CWD cannot shadow the requested python_src_dir
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            real_pkg = td_path / "real_src" / "sophon_pdf_audit"
            real_pkg.mkdir(parents=True)
            (real_pkg / "__init__.py").write_text("", encoding="utf-8")
            (real_pkg / "core.py").write_text("ORIGIN = 'real'\n", encoding="utf-8")
            (real_pkg / "pdf_cmap.py").write_text("ORIGIN = 'real'\n", encoding="utf-8")
            (real_pkg / "cli.py").write_text(
                "def main(argv=None):\n    print('FROM_REAL_SRC')\n    return 0\n",
                encoding="utf-8",
            )

            shadow_cwd = td_path / "shadow_cwd"
            shadow_pkg = shadow_cwd / "sophon_pdf_audit"
            shadow_pkg.mkdir(parents=True)
            (shadow_pkg / "__init__.py").write_text("", encoding="utf-8")
            (shadow_pkg / "core.py").write_text("ORIGIN = 'shadow'\n", encoding="utf-8")
            (shadow_pkg / "pdf_cmap.py").write_text("ORIGIN = 'shadow'\n", encoding="utf-8")
            (shadow_pkg / "cli.py").write_text(
                "def main(argv=None):\n    print('FROM_SHADOW_CWD')\n    return 0\n",
                encoding="utf-8",
            )

            proc = parity._run_python_cli(td_path / "real_src", ["--version"], cwd=shadow_cwd)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "FROM_REAL_SRC")

    def test_python_runner_fails_closed_on_bad_exit_json_replay_or_contradictory_metadata(self):
        # Replay wrong file, wrong bytes, contradictory failure fields (P1-02 + P2-01)
        wrong_file = _valid_python_payload()
        wrong_file["results"][0]["file"] = str(OTHER_CORPUS_PDF)

        bad_failed_count = _valid_python_payload(failed_count=1)
        bad_fail_on = _valid_python_payload(fail_on="high")
        bad_highest = _valid_python_payload(highest_risk="high")

        bad_failed_flag = _valid_python_payload()
        bad_failed_flag["results"][0]["failed"] = True

        bad_header = _valid_python_payload()
        bad_header["results"][0]["valid_pdf_header"] = False

        bad_unreadable = _valid_python_payload()
        bad_unreadable["results"][0]["signals"]["is_invalid_or_unreadable"] = True

        cases = [
            (1, ""),
            (0, "not-json"),
            (0, json.dumps(wrong_file)),
            (0, json.dumps(bad_failed_count)),
            (0, json.dumps(bad_fail_on)),
            (0, json.dumps(bad_highest)),
            (0, json.dumps(bad_failed_flag)),
            (0, json.dumps(bad_header)),
            (0, json.dumps(bad_unreadable)),
        ]
        for rc, out in cases:
            with patch.object(parity, "_run_python_cli", return_value=CompletedProcess([], rc, out, "err")):
                with self.assertRaises(RuntimeError):
                    parity._run_python_audit_raw(
                        EXISTING_CORPUS_PDF,
                        Path(ROOT),
                        expected_bytes=EXISTING_CORPUS_BYTES,
                    )

        # Missing file or bool expected_bytes rejected before CLI call
        with self.assertRaises(RuntimeError):
            parity._run_python_audit_raw(Path(ROOT) / "corpus" / "MISSING.pdf", Path(ROOT))
        with self.assertRaises(RuntimeError):
            parity._run_python_audit_raw(EXISTING_CORPUS_PDF, Path(ROOT), expected_bytes=True)

    def test_committed_cross_runtime_artifacts_match_generator_and_case_mutations(self):
        data = json.loads(parity.OUT_JSON_PATH.read_text(encoding="utf-8"))
        md_committed = parity.OUT_MD_PATH.read_text(encoding="utf-8")

        self.assertEqual(data["summary"]["total_fixtures"], 22)
        self.assertEqual(data["summary"]["structured_parity_rate"], "22/22")
        self.assertEqual(data["summary"]["divergent_case_ids"], [])
        self.assertTrue(data["summary"]["verification_passed"])
        self.assertTrue(data["same_git_commit"])
        self.assertTrue(data["summary"]["verification_checks"]["same_git_commit"])
        self.assertTrue(data["summary"]["verification_checks"]["expected_22_fixture_corpus_complete"])
        self.assertIn("full_source_tree_sha256_12", data["node_provenance"])
        self.assertEqual(parity.render_cross_runtime_markdown(data), md_committed)

        # P1-03 Mutation 1: actual case mutation — both runtimes miss PDF-01 canary
        mut_canary = copy.deepcopy(data)
        pdf01 = next(c for c in mut_canary["cases"] if c["id"] == "PDF-01")
        pdf01["node"]["canary_confirmed"] = False
        pdf01["python"]["canary_confirmed"] = False
        mut_canary["summary"], mut_canary["same_git_commit"] = parity.build_cross_runtime_summary(
            mut_canary["cases"], mut_canary["node_provenance"], mut_canary["python_provenance"]
        )
        self.assertFalse(mut_canary["summary"]["verification_passed"])
        md_canary = parity.render_cross_runtime_markdown(mut_canary)
        self.assertIn("**VERIFICATION FAILED**", md_canary)
        self.assertIn("`6/7` canary (missed: PDF-01)", md_canary)
        self.assertNotIn("`7/7` canary", md_canary)
        self.assertIn("invariant fail: `node:canary=miss; python:canary=miss`", md_canary)

        # P1-03 Mutation 2: actual case mutation — both runtimes lose ADV-MULTI-TR-01 overlay risk
        mut_adv = copy.deepcopy(data)
        adv0 = next(c for c in mut_adv["cases"] if c["id"] == "ADV-MULTI-TR-01")
        adv0["node"]["signals"]["possible_overlay_redaction_risk"] = False
        adv0["python"]["signals"]["possible_overlay_redaction_risk"] = False
        mut_adv["summary"], mut_adv["same_git_commit"] = parity.build_cross_runtime_summary(
            mut_adv["cases"], mut_adv["node_provenance"], mut_adv["python_provenance"]
        )
        self.assertFalse(mut_adv["summary"]["verification_passed"])
        md_adv = parity.render_cross_runtime_markdown(mut_adv)
        self.assertIn("`5/6` adv (failed: ADV-MULTI-TR-01)", md_adv)
        self.assertNotIn("`6/6` adv", md_adv)
        self.assertIn("**MATCH** (invariant fail: `node:overlay=False!=True; python:overlay=False!=True`)", md_adv)

        # Mutation 3: parity divergence between Node and Python
        mut_div = copy.deepcopy(data)
        adv_div = next(c for c in mut_div["cases"] if c["id"] == "ADV-MULTI-TR-01")
        adv_div["python"]["risk_level"] = "clean"
        adv_div["python"]["signals"]["possible_overlay_redaction_risk"] = False
        adv_div.update(parity.compare_runtime_outputs(adv_div["node"], adv_div["python"]))
        mut_div["summary"], mut_div["same_git_commit"] = parity.build_cross_runtime_summary(
            mut_div["cases"], mut_div["node_provenance"], mut_div["python_provenance"]
        )
        md_div = parity.render_cross_runtime_markdown(mut_div)
        self.assertIn("**PARITY MISMATCH DETECTED**: Only **21/22**", md_div)
        self.assertIn("**FAIL**", md_div)
        self.assertIn("**DIFF** (`risk_level, possible_overlay_redaction_risk`)", md_div)
        self.assertNotIn("100% structured parity", md_div)

        # P1-01 Mutation 4: mismatched Git commits MUST fail verification and emit dual checkout blocks
        mut_rev = copy.deepcopy(data)
        mut_rev["python_provenance"]["git_commit"] = "deadbeef00000000000000000000000000000000"
        mut_rev["summary"], mut_rev["same_git_commit"] = parity.build_cross_runtime_summary(
            mut_rev["cases"], mut_rev["node_provenance"], mut_rev["python_provenance"]
        )
        self.assertFalse(mut_rev["same_git_commit"])
        self.assertFalse(mut_rev["summary"]["verification_passed"])
        md_rev = parity.render_cross_runtime_markdown(mut_rev)
        self.assertIn("different/unverified Git commits", md_rev)
        self.assertIn("/tmp/sophon-mcp-node", md_rev)
        self.assertIn("/tmp/sophon-mcp-python", md_rev)
        self.assertIn("deadbeef00000000000000000000000000000000", md_rev)

        # P2-02 Mutation 5: deleting an adversarial fixture, duplicating an adversarial fixture, or substituting a Phase 1 ID MUST fail
        mut_short = copy.deepcopy(data)
        mut_short["cases"] = [c for c in mut_short["cases"] if c["id"] != "ADV-INDIRECT-IMG-01"]
        mut_short["summary"], mut_short["same_git_commit"] = parity.build_cross_runtime_summary(
            mut_short["cases"], mut_short["node_provenance"], mut_short["python_provenance"]
        )
        self.assertFalse(mut_short["summary"]["verification_passed"])
        self.assertFalse(mut_short["summary"]["verification_checks"]["expected_22_fixture_corpus_complete"])
        self.assertFalse(mut_short["summary"]["verification_checks"]["all_22_structured_parity"])
        self.assertFalse(mut_short["summary"]["node_invariants"]["adversarial_6_of_6"])

        mut_dup = copy.deepcopy(data)
        mut_dup["cases"] = [c for c in mut_dup["cases"] if c["id"] != "ADV-INDIRECT-IMG-01"]
        mut_dup["cases"].append(copy.deepcopy(next(c for c in mut_dup["cases"] if c["id"] == "ADV-EXTGS-STICKY-BM-01")))
        mut_dup["summary"], mut_dup["same_git_commit"] = parity.build_cross_runtime_summary(
            mut_dup["cases"], mut_dup["node_provenance"], mut_dup["python_provenance"]
        )
        self.assertFalse(mut_dup["summary"]["verification_passed"])
        self.assertFalse(mut_dup["summary"]["verification_checks"]["expected_22_fixture_corpus_complete"])
        self.assertFalse(mut_dup["summary"]["node_invariants"]["adversarial_6_of_6"])

        mut_p1_sub = copy.deepcopy(data)
        mut_p1_sub["cases"][0]["id"] = "PDF-UNKNOWN-99"
        mut_p1_sub["summary"], mut_p1_sub["same_git_commit"] = parity.build_cross_runtime_summary(
            mut_p1_sub["cases"], mut_p1_sub["node_provenance"], mut_p1_sub["python_provenance"]
        )
        self.assertFalse(mut_p1_sub["summary"]["verification_passed"])
        self.assertFalse(mut_p1_sub["summary"]["verification_checks"]["expected_22_fixture_corpus_complete"])

        # Dirty or unknown Git working tree MUST fail clean_git_checkouts
        for dirty_val in (True, None):
            mut_dirty = copy.deepcopy(data)
            mut_dirty["node_provenance"]["git_dirty"] = dirty_val
            mut_dirty["summary"], mut_dirty["same_git_commit"] = parity.build_cross_runtime_summary(
                mut_dirty["cases"], mut_dirty["node_provenance"], mut_dirty["python_provenance"]
            )
            self.assertFalse(mut_dirty["summary"]["verification_checks"]["clean_git_checkouts"])
            self.assertFalse(mut_dirty["summary"]["verification_passed"])

    def test_pre_import_spec_deletion_and_duplication_still_fail_completeness_gate(self):
        # P2-02: mutating addendum.ADV_REGRESSION_SPECS BEFORE reloading parity MUST NOT shrink expected corpus
        data = json.loads(parity.OUT_JSON_PATH.read_text(encoding="utf-8"))
        orig_specs = addendum.ADV_REGRESSION_SPECS
        try:
            # 1. Pre-import deletion (5 specs)
            addendum.ADV_REGRESSION_SPECS = orig_specs[:-1]
            reloaded = importlib.reload(parity)
            short_cases = [c for c in data["cases"] if c["id"] != orig_specs[-1][0]]
            summary_short, _ = reloaded.build_cross_runtime_summary(
                short_cases, data["node_provenance"], data["python_provenance"]
            )
            self.assertFalse(summary_short["verification_checks"]["expected_22_fixture_corpus_complete"])
            self.assertFalse(summary_short["verification_checks"]["all_22_structured_parity"])
            self.assertFalse(summary_short["node_invariants"]["adversarial_6_of_6"])
            self.assertFalse(summary_short["verification_passed"])

            # 2. Pre-import duplication (6 specs, 5 unique)
            addendum.ADV_REGRESSION_SPECS = (*orig_specs[:-1], orig_specs[-2])
            reloaded = importlib.reload(parity)
            dup_cases = [c for c in data["cases"] if c["id"] != orig_specs[-1][0]]
            dup_cases.append(copy.deepcopy(next(c for c in dup_cases if c["id"] == orig_specs[-2][0])))
            summary_dup, _ = reloaded.build_cross_runtime_summary(
                dup_cases, data["node_provenance"], data["python_provenance"]
            )
            self.assertFalse(summary_dup["verification_checks"]["expected_22_fixture_corpus_complete"])
            self.assertFalse(summary_dup["node_invariants"]["adversarial_6_of_6"])
            self.assertFalse(summary_dup["verification_passed"])
        finally:
            addendum.ADV_REGRESSION_SPECS = orig_specs
            importlib.reload(parity)

    def test_shared_adv_regression_specs_cardinality(self):
        expected_p1, expected_adv = parity._load_expected_corpus_ids()
        self.assertEqual(len(expected_p1), 16)
        self.assertEqual(len(expected_adv), 6)
        self.assertEqual(len(addendum.ADV_REGRESSION_SPECS), 6)
        self.assertEqual({s[0] for s in addendum.ADV_REGRESSION_SPECS}, expected_adv)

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

        # Also prove CWD shadowing cannot hijack Python runtime (-I isolation check)
        proc = parity._run_python_cli(Path(py_dir), ["--version"], cwd=Path(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stderr)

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
