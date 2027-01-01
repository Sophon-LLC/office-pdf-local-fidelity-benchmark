#!/usr/bin/env python3
"""Unit & live-E2E test suite for Phase 7 PDF Merge, Split & Linearization Hygiene Study."""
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

import run_pdf_merge_split_hygiene_study as p7  # noqa: E402


class PdfMergeSplitHygieneStudyTests(unittest.TestCase):
    def test_deterministic_synthetic_sources_and_scenario_specs(self):
        first = p7.build_synthetic_source_blobs()
        second = p7.build_synthetic_source_blobs()

        self.assertEqual(tuple(first.keys()), p7.SOURCE_IDS)
        self.assertEqual(
            {k: p7._sha256_bytes(v) for k, v in first.items()},
            {k: p7._sha256_bytes(v) for k, v in second.items()},
        )
        self.assertEqual(p7._count_eof_markers(first["SRC-CLEAN-1P"]), 1)
        self.assertEqual(p7._count_eof_markers(first["SRC-TOXIC-2P"]), 1)
        self.assertEqual(p7._count_eof_markers(first["SRC-INCR-1P"]), 2)

        self.assertEqual(len(p7.SCENARIO_SPECS), p7.EXPECTED_TOTAL_SCENARIOS)
        ids = [spec[0] for spec in p7.SCENARIO_SPECS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(frozenset(ids), p7.EXPECTED_SCENARIO_IDS)

        group_counts: dict[str, int] = {}
        for spec in p7.SCENARIO_SPECS:
            sid, group, op_label, src_ids, exp_p, exp_vis, exp_leaks, exp_emb, check_lin, exp_out, desc = spec
            self.assertIn(group, p7.VALID_GROUPS)
            self.assertTrue(op_label and desc)
            self.assertTrue(all(s in first for s in src_ids))
            self.assertGreaterEqual(exp_p, 1)
            self.assertGreaterEqual(len(exp_vis), 1)
            self.assertEqual(list(exp_leaks), sorted(exp_leaks))
            self.assertTrue(all(k in p7.LEAK_KEYS for k in exp_leaks))
            self.assertGreaterEqual(exp_emb, 0)
            self.assertIsInstance(check_lin, bool)
            self.assertIn(exp_out, p7.VALID_OUTCOMES)
            group_counts[group] = group_counts.get(group, 0) + 1
        self.assertEqual(group_counts, p7.EXPECTED_GROUP_COUNTS)

    def test_committed_artifacts_match_check_and_renderer(self):
        committed = p7.verify_committed_artifacts()
        s = committed["summary"]

        self.assertEqual(committed["schema_version"], p7.SCHEMA_VERSION)
        self.assertEqual(committed["study"], p7.STUDY_NAME)
        self.assertTrue(s["verification_passed"])
        self.assertTrue(s["ids_exact"])
        self.assertEqual(s["expected_total_scenarios"], 12)
        self.assertEqual(s["total_scenarios"], 12)
        self.assertEqual(s["source_precheck_ok_count"], 12)
        self.assertEqual(s["scenarios_passed"], 12)
        self.assertEqual(s["split_scenarios"], 4)
        self.assertEqual(s["split_leaking_catalog_count"], 3)
        self.assertTrue(s["split_qpdf_empty_zero_leaks"])
        self.assertEqual(s["merge_scenarios"], 4)
        self.assertTrue(s["merge_qpdf_toxic_template_leaked_all5"])
        self.assertTrue(s["merge_qpdf_empty_zero_leaks"])
        self.assertTrue(s["merge_order_symmetry_verified"])
        self.assertTrue(s["pdfunite_embed_carried_both_orders"])
        self.assertTrue(s["gs_js_and_embed_carried_both_orders"])
        self.assertTrue(s["linearize_preserved_all6_toxic_leaks"])
        self.assertTrue(s["linearize_purged_incremental_history"])
        self.assertEqual(p7.main(["--check"]), 0)

    def test_parsers_classifier_and_dynamic_markdown_mutations(self):
        self.assertEqual(p7._parse_pdfinfo_pages("Title: Foo\nPages:          3\n"), 3)
        self.assertIsNone(p7._parse_pdfinfo_pages("Title: Foo\n"))
        self.assertEqual(p7._parse_pdfdetach_count("0 embedded files\n"), 0)
        self.assertEqual(p7._parse_pdfdetach_count("1 embedded files\n1: secret-appendix.txt\n"), 1)
        self.assertIsNone(p7._parse_pdfdetach_count("unexpected output"))

        committed = p7.verify_committed_artifacts()

        # 1. Wrong page count or non-linearized Group D -> unexpected
        bad_p = copy.deepcopy(committed)
        bad_p["scenarios"][0]["metrics"]["output_page_count"] = 2
        self.assertEqual(
            p7.classify_scenario_outcome(
                bad_p["scenarios"][0]["id"],
                bad_p["scenarios"][0]["expected_page_count"],
                bad_p["scenarios"][0]["expected_embed_count"],
                bad_p["scenarios"][0]["check_linearized"],
                bad_p["scenarios"][0]["metrics"],
            ),
            "unexpected",
        )

        # 2. Mutate merge order symmetry (pdfunite toxic-first drops embed) -> dynamic Markdown reflects NO
        mut_sym = copy.deepcopy(committed)
        pu_tc = next(sc for sc in mut_sym["scenarios"] if sc["id"] == "P7-MERGE-PDFUNITE-TOXIC-FIRST")
        pu_tc["metrics"]["leaks_detected"]["embedded_file"] = False
        pu_tc["metrics"]["output_embedded_file_count"] = 0
        pu_tc["observed_outcome"] = "unexpected"
        pu_tc["outcome_ok"] = False
        pu_tc["scenario_passed"] = False
        rep_sym = p7.evaluate_study_summary(mut_sym["scenarios"], mut_sym["sources"], mut_sym["environment"])
        self.assertFalse(rep_sym["summary"]["pdfunite_embed_carried_both_orders"])
        self.assertFalse(rep_sym["summary"]["merge_order_symmetry_verified"])
        self.assertFalse(rep_sym["summary"]["verification_passed"])
        md_sym = p7.render_merge_split_hygiene_markdown(rep_sym)
        self.assertIn("**MISMATCH**", md_sym)
        self.assertIn("merge order-symmetry verification = **`NO`**", md_sym)
        self.assertNotIn("Merging a clean cover PDF first does NOT shield", md_sym)

        # 3. Mutate P7-LINEARIZE-QPDF-INCR so incremental history leaks -> dynamic Markdown reflects NO
        mut_lin = copy.deepcopy(committed)
        lin_sc = next(sc for sc in mut_lin["scenarios"] if sc["id"] == "P7-LINEARIZE-QPDF-INCR")
        lin_sc["metrics"]["leaks_detected"]["incremental_history"] = True
        lin_sc["observed_outcome"] = "unexpected"
        lin_sc["outcome_ok"] = False
        lin_sc["scenario_passed"] = False
        rep_lin = p7.evaluate_study_summary(mut_lin["scenarios"], mut_lin["sources"], mut_lin["environment"])
        self.assertFalse(rep_lin["summary"]["linearize_purged_incremental_history"])
        md_lin = p7.render_merge_split_hygiene_markdown(rep_lin)
        self.assertIn("Linearization split", md_lin)
        self.assertIn("`Incr %%EOF`", md_lin)

    def test_verify_committed_artifacts_fails_closed_on_tampering(self):
        committed = p7.verify_committed_artifacts()
        committed_md = p7.OUT_MD_PATH.read_text(encoding="utf-8")

        def _assert_rejected(mut_json: dict, mut_md: str | None = None):
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "study.json"
                mp = Path(td) / "STUDY.md"
                jp.write_text(json.dumps(mut_json, indent=2) + "\n", encoding="utf-8")
                mp.write_text(committed_md if mut_md is None else mut_md, encoding="utf-8")
                with self.assertRaises(ValueError):
                    p7.verify_committed_artifacts(jp, mp)

        # Extra root key
        m = copy.deepcopy(committed)
        m["extra"] = 1
        _assert_rejected(m)

        # Multiline env string
        m = copy.deepcopy(committed)
        m["environment"]["qpdf"] = "qpdf 12\ninjected"
        _assert_rejected(m)

        # Tampered source sha256
        m = copy.deepcopy(committed)
        m["sources"][0]["sha256"] = "0" * 64
        _assert_rejected(m)

        # Extra scenario key
        m = copy.deepcopy(committed)
        m["scenarios"][0]["extra_key"] = True
        _assert_rejected(m)

        # Bool-for-int coercion in output_page_count
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["output_page_count"] = True
        _assert_rejected(m)

        # Impossible output_bytes
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["output_bytes"] = 10
        _assert_rejected(m)

        # Non-null output_linearized when check_linearized is False
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["output_linearized"] = False
        _assert_rejected(m)

        # Non-linearized scenario with output_eof_count == 2 fails classifier
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["output_eof_count"] = 2
        _assert_rejected(m)

        # output_embedded_file_count > 0 contradicts leaks_detected.embedded_file == False
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["leaks_detected"]["embedded_file"] = False
        _assert_rejected(m)

        # Extra leak key
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["leaks_detected"]["extra_leak"] = False
        _assert_rejected(m)

        # Extra summary key
        m = copy.deepcopy(committed)
        m["summary"]["extra_summary"] = 0
        _assert_rejected(m)

        # Bool-for-int in summary
        m = copy.deepcopy(committed)
        m["summary"]["split_leaking_catalog_count"] = True
        _assert_rejected(m)

        # Markdown drift
        _assert_rejected(committed, committed_md + "\n<!-- drift -->\n")

        # CLI flags & error exits
        self.assertEqual(p7.main(["--check", "--no-write"]), 2)
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.json"
            with mock.patch.object(p7, "OUT_JSON_PATH", missing):
                self.assertEqual(p7.main(["--check"]), 1)
        with mock.patch.object(p7, "verify_committed_artifacts", side_effect=PermissionError("denied")):
            self.assertEqual(p7.main(["--check"]), 1)
        with mock.patch.object(p7, "run_pdf_merge_split_hygiene_study", side_effect=RuntimeError("missing tool")):
            self.assertEqual(p7.main(["--no-write"]), 1)

    def test_live_pdf_merge_split_hygiene_invariants_if_tools_present(self):
        required = ("qpdf", "gs", "pdfseparate", "pdfunite", "pdfdetach", "pdfinfo", "pdftotext")
        missing = [t for t in required if not shutil.which(t)]
        if missing:
            self.skipTest(f"Missing CLI tools for live E2E test: {', '.join(missing)}")

        report = p7.run_pdf_merge_split_hygiene_study(write_reports=False)
        s = report["summary"]
        self.assertTrue(s["verification_passed"], f"Live Phase 7 verification failed: {s}")
        self.assertEqual(s["total_scenarios"], 12)
        self.assertEqual(s["scenarios_passed"], 12)
        self.assertEqual(s["split_leaking_catalog_count"], 3)
        self.assertTrue(s["split_qpdf_empty_zero_leaks"])
        self.assertTrue(s["merge_qpdf_toxic_template_leaked_all5"])
        self.assertTrue(s["merge_qpdf_empty_zero_leaks"])
        self.assertTrue(s["merge_order_symmetry_verified"])
        self.assertTrue(s["linearize_preserved_all6_toxic_leaks"])
        self.assertTrue(s["linearize_purged_incremental_history"])

        live_md = p7.render_merge_split_hygiene_markdown(report)
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "live.json"
            mp = Path(td) / "live.md"
            jp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            mp.write_text(live_md, encoding="utf-8")
            verified = p7.verify_committed_artifacts(jp, mp)
            self.assertTrue(verified["summary"]["verification_passed"])


if __name__ == "__main__":
    unittest.main()
