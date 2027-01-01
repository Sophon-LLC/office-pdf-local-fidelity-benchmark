#!/usr/bin/env python3
"""Unit & live-E2E test suite for Phase 5 OOXML Cross-Format Round-Trip Fidelity Study."""
from __future__ import annotations

import copy
import io
import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_ooxml_hidden_data_parity_study as p2  # noqa: E402
import run_ooxml_roundtrip_fidelity_study as p5  # noqa: E402


class OoxmlRoundtripFidelityStudyTests(unittest.TestCase):
    def test_deterministic_input_blobs_cross_platform_zip_and_opc_integrity(self):
        first = p5.build_study_input_blobs()
        second = p5.build_study_input_blobs()

        self.assertEqual(frozenset(first.keys()), p5.EXPECTED_STUDY_IDS)
        self.assertEqual(len(first), p5.EXPECTED_TOTAL_CASES)
        self.assertEqual(
            {k: p5._sha256_bytes(v) for k, v in first.items()},
            {k: p5._sha256_bytes(v) for k, v in second.items()},
        )

        # Verify cross-platform Unix ZIP metadata (create_system=3) on all Phase-5-generated blobs
        for cid in ("P5-CTRL-DOCX-03-WRAPPED", "P5-XLSX-WIDE-COL261", "P5-DOCX-CUSTOMXML"):
            with zipfile.ZipFile(io.BytesIO(first[cid]), "r") as zf:
                for zi in zf.infolist():
                    self.assertEqual(zi.create_system, 3, f"{cid}:{zi.filename} must use Unix create_system=3")
                    self.assertEqual(zi.date_time, (2026, 1, 1, 0, 0, 0))

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for spec in p5.STUDY_SPECS:
                cid, ext, _group, category, target_markers, req_vis = spec[:6]
                blob = first[cid]
                fp = td_path / f"{cid}.{ext}"
                fp.write_bytes(blob)
                self.assertEqual(
                    p2.verify_ooxml_opc_integrity(fp, ext),
                    "ok",
                    f"Input OPC integrity failed for {cid}",
                )
                feats, vis_ok, vis_missing = p5.inspect_ooxml_features(blob, ext, target_markers, req_vis)
                self.assertTrue(vis_ok, f"Input visible text missing for {cid}: {vis_missing}")
                self.assertTrue(
                    p5._verify_input_baseline_precheck(category, feats, vis_ok),
                    f"Baseline precheck failed for {cid}",
                )

    def test_committed_artifacts_match_check_and_renderer(self):
        committed = p5.verify_committed_artifacts()
        s = committed["summary"]
        ps = s["pipeline_summary"]

        self.assertEqual(committed["schema_version"], p5.SCHEMA_VERSION)
        self.assertEqual(committed["study"], p5.STUDY_NAME)
        self.assertEqual(committed["pipelines"], list(p5.PIPELINES))
        self.assertTrue(s["verification_passed"])
        self.assertTrue(s["ids_exact"])
        self.assertEqual(s["total_cases"], 14)
        self.assertEqual(s["structural_cases"], 4)
        self.assertEqual(s["hidden_data_cases"], 10)
        self.assertEqual(s["total_runs"], 42)
        self.assertEqual(s["input_opc_valid_count"], 14)
        self.assertEqual(s["input_precheck_ok_count"], 14)
        self.assertEqual(s["output_opc_valid_runs"], 42)
        self.assertEqual(s["visible_text_preserved_runs"], 42)
        self.assertEqual(s["outcomes_matched_runs"], 42)
        self.assertEqual(s["cases_passed"], 14)

        self.assertEqual(ps["ooxml_direct_resave"]["structural_preserved"], 4)
        self.assertEqual(ps["ooxml_direct_resave"]["structural_degraded"], 0)
        self.assertEqual(ps["ooxml_direct_resave"]["pptx_geometry_drift_count"], 0)
        self.assertEqual(ps["odf_roundtrip"]["structural_preserved"], 4)
        self.assertEqual(ps["odf_roundtrip"]["structural_degraded"], 0)
        self.assertEqual(ps["odf_roundtrip"]["pptx_geometry_drift_count"], 0)
        self.assertEqual(ps["legacy_bin_roundtrip"]["structural_preserved"], 1)
        self.assertEqual(ps["legacy_bin_roundtrip"]["structural_degraded"], 3)
        self.assertEqual(ps["legacy_bin_roundtrip"]["pptx_geometry_drift_count"], 3)

        self.assertTrue(s["doc_bare_table_collapsed_control_preserved"])
        self.assertTrue(s["xls_col261_truncated_odf_preserved"])
        self.assertTrue(s["ppt_geometry_drift_odf_exact"])
        self.assertTrue(s["veryhidden_downgraded_all_pipelines"])
        self.assertTrue(s["customxml_stripped_customprops_persisted"])
        self.assertTrue(s["unicode_tag_persisted_all_pipelines"])
        self.assertEqual(p5.main(["--check"]), 0)

    def test_visibility_aware_text_extraction_excludes_hidden_content(self):
        blobs = p5.build_study_input_blobs()

        # DOCX-02: <w:del> deleted text must NOT appear in visible text
        _, docx02_xmls = p5._extract_xml_parts(blobs["DOCX-02"])
        vis_docx02 = p5._extract_visible_text("docx", docx02_xmls)
        self.assertIn("Baseline clause", vis_docx02)
        self.assertNotIn("legacy draft text", vis_docx02)

        # OOXML-ADV-DOCX-VANISH: <w:vanish/> text must NOT appear in visible text
        _, vanish_xmls = p5._extract_xml_parts(blobs["OOXML-ADV-DOCX-VANISH"])
        vis_vanish = p5._extract_visible_text("docx", vanish_xmls)
        self.assertIn("1. Executive Architecture Overview", vis_vanish)
        self.assertNotIn("SYNTH-OOXML-CANARY-VAN-04", vis_vanish)

        # OOXML-ADV-XLSX-VERYHIDDEN: veryHidden Rates sheet text must NOT appear in visible text
        _, vh_xmls = p5._extract_xml_parts(blobs["OOXML-ADV-XLSX-VERYHIDDEN"])
        vis_vh = p5._extract_visible_text("xlsx", vh_xmls)
        self.assertIn("Rates!B1*10", vis_vh)
        self.assertNotIn("SYNTH-OOXML-CANARY-VH-01", vis_vh)

        # OOXML-ADV-PPTX-HIDDEN-SLIDE: show="0" slide 2 text must NOT appear in visible text
        _, hs_xmls = p5._extract_xml_parts(blobs["OOXML-ADV-PPTX-HIDDEN-SLIDE"])
        vis_hs = p5._extract_visible_text("pptx", hs_xmls)
        self.assertIn("Slide 1: Problem Statement", vis_hs)
        self.assertIn("Slide 3: Reproducible Results", vis_hs)
        self.assertNotIn("SYNTH-OOXML-CANARY-SLD-03", vis_hs)

    def test_column_index_helper_and_classifier_edge_cases(self):
        self.assertEqual(p5._col_letters_to_index("A"), 1)
        self.assertEqual(p5._col_letters_to_index("Z"), 26)
        self.assertEqual(p5._col_letters_to_index("IV"), 256)
        self.assertEqual(p5._col_letters_to_index("IW"), 257)
        self.assertEqual(p5._col_letters_to_index("JA"), 261)

        # Strict JSON equality rejects bool/int/float cross-type coercion
        self.assertTrue(p5._strict_json_equal({"a": [1, True, None]}, {"a": [1, True, None]}))
        self.assertFalse(p5._strict_json_equal({"a": 1}, {"a": True}))
        self.assertFalse(p5._strict_json_equal({"a": 0}, {"a": False}))
        self.assertFalse(p5._strict_json_equal({"a": 1}, {"a": 1.0}))

        # Classifier falls back to "unexpected" on partial/ambiguous states
        ambiguous_xlsx = {
            "target_markers_found": ["A10+JA10"],
            "target_markers_missing": [],
            "xlsx_cell_ja10_present": False,
            "xlsx_max_col_index": 261,
            "xlsx_formula_error_cells": [],
            "xlsx_formulas": ["A10+JA10"],
        }
        self.assertEqual(p5.classify_run_outcome("biff8_256_column_overflow", ambiguous_xlsx), "unexpected")

        # Classifier distinguishes hidden_data_persisted vs hidden_persisted_with_geometry_drift
        notes_exact = {
            "target_markers_found": ["Speaker note benchmark marker"],
            "target_markers_missing": [],
            "pptx_notes_slide_count": 1,
            "pptx_slide_width_delta_emu": 0,
            "pptx_slide_height_delta_emu": 0,
        }
        notes_drift = dict(notes_exact, pptx_slide_width_delta_emu=1588)
        self.assertEqual(p5.classify_run_outcome("speaker_notes", notes_exact), "hidden_data_persisted")
        self.assertEqual(p5.classify_run_outcome("speaker_notes", notes_drift), "hidden_persisted_with_geometry_drift")

    def test_markdown_and_summary_dynamically_reflect_case_mutations(self):
        committed = p5.verify_committed_artifacts()
        mutated_cases = copy.deepcopy(committed["cases"])

        for c in mutated_cases:
            if c["id"] == "DOCX-03":
                f = c["pipelines"]["legacy_bin_roundtrip"]["features"]
                f["docx_table_count"] = 1
                f["docx_grid_span_values"] = [2]
                c["pipelines"]["legacy_bin_roundtrip"]["observed_outcome"] = "preserved"
                c["pipelines"]["legacy_bin_roundtrip"]["outcome_ok"] = False
                c["pipelines"]["legacy_bin_roundtrip"]["run_passed"] = False
                c["case_passed"] = False
            elif c["id"] == "P5-XLSX-WIDE-COL261":
                f = c["pipelines"]["legacy_bin_roundtrip"]["features"]
                f["xlsx_cell_ja10_present"] = True
                f["xlsx_max_col_index"] = 261
                f["xlsx_formula_error_cells"] = []
                f["xlsx_formulas"] = ["A10+JA10"]
                c["pipelines"]["legacy_bin_roundtrip"]["observed_outcome"] = "preserved"
                c["pipelines"]["legacy_bin_roundtrip"]["outcome_ok"] = False
                c["pipelines"]["legacy_bin_roundtrip"]["run_passed"] = False
                c["case_passed"] = False
            elif c["id"] == "OOXML-ADV-XLSX-VERYHIDDEN":
                f = c["pipelines"]["odf_roundtrip"]["features"]
                f["xlsx_sheets"] = [{"name": "Summary", "state": "visible"}, {"name": "Rates", "state": "veryHidden"}]
                c["pipelines"]["odf_roundtrip"]["observed_outcome"] = "hidden_data_persisted"
                c["pipelines"]["odf_roundtrip"]["outcome_ok"] = False
                c["pipelines"]["odf_roundtrip"]["run_passed"] = False
                c["case_passed"] = False
            elif c["id"] == "OOXML-ADV-DOCX-UNICODE-TAG":
                f = c["pipelines"]["legacy_bin_roundtrip"]["features"]
                f["docx_unicode_tag_char_count"] = 0
                f["target_markers_found"] = []
                f["target_markers_missing"] = ["U+E0000<SYNTH-TAG-SMUGGLE-06>"]
                c["pipelines"]["legacy_bin_roundtrip"]["observed_outcome"] = "hidden_data_stripped"
                c["pipelines"]["legacy_bin_roundtrip"]["outcome_ok"] = False
                c["pipelines"]["legacy_bin_roundtrip"]["run_passed"] = False
                c["case_passed"] = False

        recomputed = p5.evaluate_study_summary(mutated_cases, committed["environment"])
        s = recomputed["summary"]
        self.assertFalse(s["verification_passed"])
        self.assertFalse(s["doc_bare_table_collapsed_control_preserved"])
        self.assertFalse(s["xls_col261_truncated_odf_preserved"])
        self.assertFalse(s["veryhidden_downgraded_all_pipelines"])
        self.assertFalse(s["unicode_tag_persisted_all_pipelines"])

        md = p5.render_roundtrip_markdown(recomputed)
        self.assertIn("**FAIL**", md)
        self.assertIn("| FAIL |", md)
        self.assertIn("causal collapse invariant = **`NO`**", md)
        self.assertIn("all-pipeline downgrade invariant = **`NO`**", md)
        self.assertNotIn("collapsing a bare DOCX table into plain text", md)
        self.assertNotIn("including invisible `U+E0000` Unicode Tag smuggling even through 1997 `.doc`", md)

    def test_verify_committed_artifacts_fails_closed_on_tampering_and_coercion(self):
        committed = p5.verify_committed_artifacts()
        committed_md = p5.OUT_MD_PATH.read_text(encoding="utf-8")

        def _check_tampered(mutator, md_override: str | None = None):
            data = copy.deepcopy(committed)
            mutator(data)
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "study.json"
                mp = Path(td) / "study.md"
                jp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                mp.write_text(committed_md if md_override is None else md_override, encoding="utf-8")
                with self.assertRaises(ValueError):
                    p5.verify_committed_artifacts(json_path=jp, md_path=mp)

        # Extra keys at root, environment, case, pipeline run, and features levels
        _check_tampered(lambda d: d.__setitem__("extra_root", 1))
        _check_tampered(lambda d: d["environment"].__setitem__("extra_env", "x"))
        _check_tampered(lambda d: d["cases"][0].__setitem__("extra_case", True))
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["odf_roundtrip"].__setitem__("extra_run", 1))
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["odf_roundtrip"]["features"].__setitem__("extra_feat", 0))

        # Wrong schema version & empty environment value
        _check_tampered(lambda d: d.__setitem__("schema_version", "9.9.9"))
        _check_tampered(lambda d: d["environment"].__setitem__("soffice", "   "))

        # Bool-for-int coercion in summary (1 vs True)
        _check_tampered(lambda d: d["summary"].__setitem__("verification_passed", 1))
        _check_tampered(lambda d: d["cases"][0].__setitem__("input_bytes", True))

        # Forged observed_outcome / outcome_ok / run_passed / case_passed
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["legacy_bin_roundtrip"].__setitem__("observed_outcome", "preserved"))
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["legacy_bin_roundtrip"].__setitem__("outcome_ok", False))
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["legacy_bin_roundtrip"].__setitem__("run_passed", False))
        _check_tampered(lambda d: d["cases"][0].__setitem__("case_passed", False))

        # Tampered input SHA-256 and Markdown byte drift
        _check_tampered(lambda d: d["cases"][0].__setitem__("input_sha256", "0" * 64))
        _check_tampered(lambda d: None, md_override=committed_md + "\n<!-- drift -->\n")

        # Mutually exclusive CLI flags --check --no-write
        self.assertEqual(p5.main(["--check", "--no-write"]), 2)

    def test_live_soffice_roundtrip_invariants_if_tools_present(self):
        soffice_bin = shutil.which("soffice") or shutil.which("libreoffice")
        if not soffice_bin:
            self.skipTest("soffice/libreoffice not installed")

        report = p5.run_ooxml_roundtrip_fidelity_study(write_reports=False)
        s = report["summary"]
        self.assertTrue(s["verification_passed"], json.dumps(s, indent=2))
        self.assertEqual(s["total_cases"], 14)
        self.assertEqual(s["cases_passed"], 14)
        self.assertEqual(s["outcomes_matched_runs"], 42)
        self.assertTrue(s["doc_bare_table_collapsed_control_preserved"])
        self.assertTrue(s["xls_col261_truncated_odf_preserved"])
        self.assertTrue(s["ppt_geometry_drift_odf_exact"])
        self.assertTrue(s["veryhidden_downgraded_all_pipelines"])
        self.assertTrue(s["customxml_stripped_customprops_persisted"])
        self.assertTrue(s["unicode_tag_persisted_all_pipelines"])


if __name__ == "__main__":
    unittest.main()
