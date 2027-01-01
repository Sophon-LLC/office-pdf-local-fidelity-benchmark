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
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from unittest import mock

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

        # Verify cross-platform Unix ZIP metadata on all Phase-5-generated blobs
        for cid in ("P5-CTRL-DOCX-03-WRAPPED", "P5-XLSX-WIDE-COL261", "P5-DOCX-CUSTOMXML"):
            with zipfile.ZipFile(io.BytesIO(first[cid]), "r") as zf:
                for zi in zf.infolist():
                    self.assertEqual(zi.create_system, 3, f"{cid}:{zi.filename} must use Unix create_system=3")
                    self.assertEqual(zi.date_time, (2026, 1, 1, 0, 0, 0))
                    self.assertEqual(zi.flag_bits, 0)

        # P2-1: P5-CTRL-DOCX-03-WRAPPED is a single-variable control (NO leading <w:p>, ONLY trailing <w:p> before <w:sectPr>)
        with zipfile.ZipFile(io.BytesIO(first["P5-CTRL-DOCX-03-WRAPPED"]), "r") as zf:
            wrapped_doc = zf.read("word/document.xml").decode("utf-8")
            self.assertIn("<w:body><w:tbl>", wrapped_doc)
            self.assertIn("</w:tbl><w:p><w:r><w:t>Trailing paragraph</w:t></w:r></w:p><w:sectPr>", wrapped_doc)

        # P0-1: P5-DOCX-CUSTOMXML includes valid ECMA-376 customXml/item1.xml + itemProps1.xml + rels
        with zipfile.ZipFile(io.BytesIO(first["P5-DOCX-CUSTOMXML"]), "r") as zf:
            names = set(zf.namelist())
            self.assertIn("customXml/item1.xml", names)
            self.assertIn("customXml/itemProps1.xml", names)
            self.assertIn("customXml/_rels/item1.xml.rels", names)
            self.assertIn("ds:datastoreItem", zf.read("customXml/itemProps1.xml").decode("utf-8"))
            self.assertIn("customXmlProperties+xml", zf.read("[Content_Types].xml").decode("utf-8"))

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
        self.assertEqual(s["pptx_cases"], 3)
        self.assertEqual(s["total_runs"], 42)
        self.assertEqual(s["input_opc_valid_count"], 14)
        self.assertEqual(s["input_precheck_ok_count"], 14)
        self.assertEqual(s["output_opc_valid_runs"], 42)
        self.assertEqual(s["visible_text_preserved_runs"], 42)
        self.assertEqual(s["outcomes_matched_runs"], 42)
        self.assertEqual(s["cases_passed"], 14)

        self.assertEqual(ps["ooxml_direct_resave"]["structural_preserved"], 4)
        self.assertEqual(ps["ooxml_direct_resave"]["structural_degraded"], 0)
        self.assertEqual(ps["ooxml_direct_resave"]["hidden_data_persisted"], 8)
        self.assertEqual(ps["ooxml_direct_resave"]["hidden_state_downgraded"], 1)
        self.assertEqual(ps["ooxml_direct_resave"]["hidden_data_stripped"], 1)
        self.assertEqual(ps["ooxml_direct_resave"]["hidden_unexpected"], 0)
        self.assertEqual(ps["ooxml_direct_resave"]["pptx_geometry_drift_count"], 0)

        self.assertEqual(ps["odf_roundtrip"]["structural_preserved"], 4)
        self.assertEqual(ps["odf_roundtrip"]["structural_degraded"], 0)
        self.assertEqual(ps["odf_roundtrip"]["hidden_data_persisted"], 7)
        self.assertEqual(ps["odf_roundtrip"]["hidden_state_downgraded"], 1)
        self.assertEqual(ps["odf_roundtrip"]["hidden_data_stripped"], 2)
        self.assertEqual(ps["odf_roundtrip"]["hidden_unexpected"], 0)
        self.assertEqual(ps["odf_roundtrip"]["pptx_geometry_drift_count"], 0)

        self.assertEqual(ps["legacy_bin_roundtrip"]["structural_preserved"], 1)
        self.assertEqual(ps["legacy_bin_roundtrip"]["structural_degraded"], 3)
        self.assertEqual(ps["legacy_bin_roundtrip"]["hidden_data_persisted"], 7)
        self.assertEqual(ps["legacy_bin_roundtrip"]["hidden_state_downgraded"], 1)
        self.assertEqual(ps["legacy_bin_roundtrip"]["hidden_data_stripped"], 2)
        self.assertEqual(ps["legacy_bin_roundtrip"]["hidden_unexpected"], 0)
        self.assertEqual(ps["legacy_bin_roundtrip"]["pptx_geometry_drift_count"], 3)

        self.assertTrue(s["doc_bare_table_collapsed_control_preserved"])
        self.assertTrue(s["xls_col261_truncated_odf_preserved"])
        self.assertTrue(s["ppt_geometry_drift_odf_exact"])
        self.assertTrue(s["veryhidden_downgraded_all_pipelines"])
        self.assertTrue(s["customxml_resave_persisted_crossformat_stripped"])
        self.assertTrue(s["unicode_tag_persisted_all_pipelines"])
        self.assertEqual(p5.main(["--check"]), 0)

    def test_visibility_aware_text_extraction_and_opc_parsers_handle_edge_cases(self):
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

        # P1-3: DOCX nested <w:txbxContent> vanish/webHidden/val="off", block-level <w:del> & <w:moveFrom>
        nested_docx_xml = (
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
            '<w:p><w:r><w:t>Outer </w:t><w:drawing><w:txbxContent><w:p>'
            '<w:r><w:rPr><w:vanish/></w:rPr><w:t>SECRET-TXBX-VANISH</w:t></w:r>'
            '<w:r><w:rPr><w:webHidden/></w:rPr><w:t>SECRET-WEBHIDDEN</w:t></w:r>'
            '<w:r><w:rPr><w:vanish w:val="off"/></w:rPr><w:t>VISIBLE-OFF</w:t></w:r>'
            '</w:p></w:txbxContent></w:drawing></w:r></w:p>'
            '<w:del><w:p><w:r><w:t>SECRET-BLOCK-DEL</w:t></w:r></w:p></w:del>'
            '<w:moveFrom><w:p><w:r><w:t>SECRET-MOVEFROM</w:t></w:r></w:p></w:moveFrom>'
            "</w:body></w:document>"
        )
        vis_nested = p5._extract_visible_text("docx", {"word/document.xml": nested_docx_xml})
        self.assertIn("Outer", vis_nested)
        self.assertIn("VISIBLE-OFF", vis_nested)
        self.assertNotIn("SECRET-TXBX-VANISH", vis_nested)
        self.assertNotIn("SECRET-WEBHIDDEN", vis_nested)
        self.assertNotIn("SECRET-BLOCK-DEL", vis_nested)
        self.assertNotIn("SECRET-MOVEFROM", vis_nested)
        # Ensure outer text is not duplicated by nested paragraph recursion
        self.assertEqual(vis_nested.count("VISIBLE-OFF"), 1)

        # P2-2: XML character-entity encoded Unicode Tag codepoints counted consistently with parsed XML
        ent_docx = p5._make_cross_platform_zip({
            "word/document.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                '<w:p><w:r><w:t>Hi&#xe0053;&#xe0059;</w:t></w:r></w:p><!-- &#xe0054; -->'
                "</w:body></w:document>"
            ).encode("utf-8"),
        })
        ent_feats, _, _ = p5.inspect_ooxml_features(ent_docx, "docx", ("\U000e0053\U000e0059",), ("Hi",))
        self.assertEqual(ent_feats["docx_unicode_tag_char_count"], 2)
        self.assertEqual(ent_feats["target_markers_found"], ["\U000e0053\U000e0059"])

        # OOXML-ADV-XLSX-VERYHIDDEN: veryHidden Rates sheet text must NOT appear in visible text
        _, vh_xmls = p5._extract_xml_parts(blobs["OOXML-ADV-XLSX-VERYHIDDEN"])
        vis_vh = p5._extract_visible_text("xlsx", vh_xmls)
        self.assertIn("Rates!B1*10", vis_vh)
        self.assertNotIn("SYNTH-OOXML-CANARY-VH-01", vis_vh)

        # P1-3: XLSX fails closed when workbook.xml or workbook.xml.rels is missing
        self.assertEqual(
            p5._visible_xlsx_sheet_parts({"xl/worksheets/sheet1.xml": "<worksheet/>"}),
            [],
        )

        # OOXML-ADV-PPTX-HIDDEN-SLIDE: show="0" slide 2 text must NOT appear in visible text
        _, hs_xmls = p5._extract_xml_parts(blobs["OOXML-ADV-PPTX-HIDDEN-SLIDE"])
        vis_hs = p5._extract_visible_text("pptx", hs_xmls)
        self.assertIn("Slide 1: Problem Statement", vis_hs)
        self.assertIn("Slide 3: Reproducible Results", vis_hs)
        self.assertNotIn("SYNTH-OOXML-CANARY-SLD-03", vis_hs)

        # P1-3: PPTX uses <p:sldIdLst> order, ignores orphan slide99.xml, and skips sldNum notes placeholders
        pptx_edge = p5._make_cross_platform_zip({
            "ppt/presentation.xml": (
                f'<p:presentation xmlns:p="{p5.P_NS}" xmlns:r="{p5.R_NS}">'
                '<p:sldIdLst><p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId1"/></p:sldIdLst>'
                '<p:sldSz cx="12192000" cy="6858000"/>'
                "</p:presentation>"
            ).encode("utf-8"),
            "ppt/_rels/presentation.xml.rels": (
                f'<Relationships xmlns="{p5.REL_NS}">'
                f'<Relationship Id="rId1" Type="{p5.SLIDE_REL_TYPE}" Target="slides/slide1.xml"/>'
                f'<Relationship Id="rId2" Type="{p5.SLIDE_REL_TYPE}" Target="slides/slide2.xml"/>'
                "</Relationships>"
            ).encode("utf-8"),
            "ppt/slides/slide1.xml": (
                f'<p:sld show="0" xmlns:p="{p5.P_NS}" xmlns:a="{p5.A_NS}">'
                "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Hidden Second</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
            ).encode("utf-8"),
            "ppt/slides/slide2.xml": (
                f'<p:sld xmlns:p="{p5.P_NS}" xmlns:a="{p5.A_NS}">'
                "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Visible First</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
            ).encode("utf-8"),
            "ppt/slides/slide99.xml": (
                f'<p:sld show="0" xmlns:p="{p5.P_NS}" xmlns:a="{p5.A_NS}">'
                "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Orphan Slide</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
            ).encode("utf-8"),
            "ppt/slides/_rels/slide2.xml.rels": (
                f'<Relationships xmlns="{p5.REL_NS}">'
                f'<Relationship Id="rIdN1" Type="{p5.NOTES_SLIDE_REL_TYPE}" Target="../notesSlides/notesSlide1.xml"/>'
                "</Relationships>"
            ).encode("utf-8"),
            "ppt/notesSlides/notesSlide1.xml": (
                f'<p:notes xmlns:p="{p5.P_NS}" xmlns:a="{p5.A_NS}"><p:cSld><p:spTree>'
                '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Slide Number"/><p:cNvSpPr/><p:nvPr><p:ph type="sldNum"/></p:nvPr></p:nvSpPr>'
                '<p:txBody><a:p><a:fld type="slidenum"><a:t>1</a:t></a:fld></a:p></p:txBody></p:sp>'
                '<p:sp><p:nvSpPr><p:cNvPr id="3" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body"/></p:nvPr></p:nvSpPr>'
                "<p:txBody><a:p/></p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:notes>"
            ).encode("utf-8"),
        })
        p_feats, p_vis_ok, _ = p5.inspect_ooxml_features(pptx_edge, "pptx", ("Visible First",), ("Visible First",))
        self.assertTrue(p_vis_ok)
        self.assertEqual(p_feats["pptx_slide_count"], 2)  # orphan slide99.xml ignored
        self.assertEqual(p_feats["pptx_hidden_slide_indices"], [2])  # slide1.xml is 2nd in sldIdLst
        self.assertEqual(p_feats["pptx_notes_slide_count"], 0)  # sldNum placeholder alone is NOT speaker notes

    def test_column_index_helper_classifier_and_drift_badge_edge_cases(self):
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

        # P1-4: height-only and dual-axis drift badges never emit +0 EMU
        h_badge = p5._format_outcome_badge(
            "geometry_quantization_drift",
            {"pptx_slide_width_delta_emu": 0, "pptx_slide_height_delta_emu": -1200},
            "pptx",
        )
        self.assertEqual(h_badge, "**HEIGHT DRIFT** (`-1200` EMU)")
        self.assertNotIn("+0", h_badge)

        dual_badge = p5._format_outcome_badge(
            "hidden_persisted_with_geometry_drift",
            {"pptx_slide_width_delta_emu": 1588, "pptx_slide_height_delta_emu": -600},
            "pptx",
        )
        self.assertEqual(dual_badge, "**PERSISTED + GEOMETRY DRIFT** (`dx=+1588, dy=-600` EMU)")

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
                f["target_markers_found"] = ["A10+JA10"]
                f["target_markers_missing"] = []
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
        self.assertIn("**MISMATCH**", md)
        self.assertIn("causal collapse invariant = **`NO`**", md)
        self.assertIn("all-pipeline downgrade invariant = **`NO`**", md)
        self.assertNotIn("collapsing a bare DOCX table into plain text", md)
        self.assertNotIn("including invisible `U+E0000` Unicode Tag smuggling even through 1997 `.doc`", md)

        # P1-4: Mutating ONLY DOCX-02 (without touching unicode_tag or customxml) must ALSO suppress hardcoded Group B prose
        docx02_mutated = copy.deepcopy(committed["cases"])
        for c in docx02_mutated:
            if c["id"] == "DOCX-02":
                f = c["pipelines"]["odf_roundtrip"]["features"]
                f["docx_has_w_del"] = False
                f["docx_has_comments_part"] = False
                f["target_markers_found"] = []
                f["target_markers_missing"] = ["legacy draft text", "Verify revision preservation after save."]
                c["pipelines"]["odf_roundtrip"]["observed_outcome"] = "hidden_data_stripped"
                c["pipelines"]["odf_roundtrip"]["outcome_ok"] = False
                c["pipelines"]["odf_roundtrip"]["run_passed"] = False
                c["case_passed"] = False
        recomputed_d2 = p5.evaluate_study_summary(docx02_mutated, committed["environment"])
        md_d2 = p5.render_roundtrip_markdown(recomputed_d2)
        self.assertNotIn("tracked changes (`<w:del>`/`<w:ins>`), review comments", md_d2)
        self.assertIn("**MISMATCH**", md_d2)

    def test_verify_committed_artifacts_fails_closed_on_tampering_and_coercion(self):
        committed = p5.verify_committed_artifacts()
        committed_md = p5.OUT_MD_PATH.read_text(encoding="utf-8")

        def _check_tampered(mutator, md_override: str | None = None, re_render_md: bool = False):
            data = copy.deepcopy(committed)
            mutator(data)
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "study.json"
                mp = Path(td) / "study.md"
                jp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                if re_render_md:
                    mp.write_text(p5.render_roundtrip_markdown(data), encoding="utf-8")
                else:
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

        # P1-1 regressions: forged target_markers partition, bogus sheet state, impossible PPTX slide indices, etc.
        _check_tampered(
            lambda d: (
                d["cases"][0]["pipelines"]["odf_roundtrip"]["features"].__setitem__("target_markers_found", ["COMPLETELY-FAKE-MARKER"]),
                d["cases"][0]["pipelines"]["odf_roundtrip"]["features"].__setitem__("target_markers_missing", []),
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: (
                d["cases"][2]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__("target_markers_found", ["FAKE"]),
                d["cases"][2]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__("target_markers_missing", ["FAKE"]),
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__(
                "xlsx_sheets", [{"name": "Budget", "state": "BOGUS_STATE"}]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: (
                d["cases"][-1]["pipelines"]["odf_roundtrip"]["features"].__setitem__("pptx_slide_count", 0),
                d["cases"][-1]["pipelines"]["odf_roundtrip"]["features"].__setitem__("pptx_hidden_slide_indices", [999, 999]),
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: (
                d["cases"][0]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__("docx_grid_span_values", [2]),
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][0]["pipelines"]["odf_roundtrip"]["features"].__setitem__("core_creator", "  "),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: (
                d["cases"][0]["pipelines"]["odf_roundtrip"].__setitem__("visible_text_preserved", False),
                d["cases"][0]["pipelines"]["odf_roundtrip"].__setitem__("visible_text_missing", ["BOGUS-TEXT"]),
            ),
            re_render_md=True,
        )

        # Tampered input SHA-256 and Markdown byte drift
        _check_tampered(lambda d: d["cases"][0].__setitem__("input_sha256", "0" * 64))
        _check_tampered(lambda d: None, md_override=committed_md + "\n<!-- drift -->\n")

        # Mutually exclusive CLI flags --check --no-write
        self.assertEqual(p5.main(["--check", "--no-write"]), 2)

        # P1-2: main(["--check"]) handles PermissionError / BadZipFile / ET.ParseError cleanly with exit 1
        for exc in (PermissionError("denied"), zipfile.BadZipFile("bad zip"), ET.ParseError("bad xml"), RuntimeError("boom")):
            with mock.patch.object(p5, "verify_committed_artifacts", side_effect=exc):
                self.assertEqual(p5.main(["--check"]), 1)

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
        self.assertTrue(s["customxml_resave_persisted_crossformat_stripped"])
        self.assertTrue(s["unicode_tag_persisted_all_pipelines"])


if __name__ == "__main__":
    unittest.main()
