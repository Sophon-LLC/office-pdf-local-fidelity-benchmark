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

        # R1 P1-3 & R2 P1-3: DOCX nested <w:txbxContent>, <mc:AlternateContent>, vanish/webHidden/val="off", block <w:del>/<w:moveFrom>
        nested_docx_xml = (
            f'<w:document xmlns:w="{p5.W_NS}" xmlns:mc="{p5.MC_NS}"><w:body>'
            '<w:p><w:r><w:t>Outer </w:t>'
            '<mc:AlternateContent>'
            '<mc:Choice Requires="wps"><w:drawing><w:txbxContent><w:p>'
            '<w:r><w:rPr><w:vanish/></w:rPr><w:t>SECRET-TXBX-VANISH</w:t></w:r>'
            '<w:r><w:rPr><w:webHidden/></w:rPr><w:t>SECRET-WEBHIDDEN</w:t></w:r>'
            '<w:r><w:rPr><w:vanish w:val="off"/></w:rPr><w:t>VISIBLE-CHOICE</w:t></w:r>'
            '</w:p><w:tbl><w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>T1</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
            '</w:txbxContent></w:drawing></mc:Choice>'
            '<mc:Fallback><w:pict><w:txbxContent><w:p><w:r><w:t>VISIBLE-CHOICE</w:t></w:r></w:p>'
            '<w:tbl><w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>T1</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
            '</w:txbxContent></w:pict></mc:Fallback>'
            '</mc:AlternateContent>'
            '</w:r></w:p>'
            '<w:del><w:p><w:r><w:t>SECRET-BLOCK-DEL</w:t></w:r></w:p></w:del>'
            '<w:moveFrom><w:p><w:r><w:t>SECRET-MOVEFROM</w:t></w:r></w:p></w:moveFrom>'
            "</w:body></w:document>"
        )
        mc_docx = p5._make_cross_platform_zip({"word/document.xml": nested_docx_xml.encode("utf-8")})
        mc_feats, mc_vis_ok, _ = p5.inspect_ooxml_features(mc_docx, "docx", ("VISIBLE-CHOICE",), ("Outer", "VISIBLE-CHOICE"))
        self.assertTrue(mc_vis_ok)
        self.assertEqual(mc_feats["docx_table_count"], 1)  # mc:Fallback table NOT double-counted
        self.assertEqual(mc_feats["docx_grid_span_values"], [2])
        vis_nested = p5._extract_visible_text("docx", {"word/document.xml": nested_docx_xml})
        self.assertEqual(vis_nested.count("VISIBLE-CHOICE"), 1)  # mc:Fallback text NOT duplicated
        self.assertNotIn("SECRET-TXBX-VANISH", vis_nested)
        self.assertNotIn("SECRET-WEBHIDDEN", vis_nested)
        self.assertNotIn("SECRET-BLOCK-DEL", vis_nested)
        self.assertNotIn("SECRET-MOVEFROM", vis_nested)

        # R3 P1-2: Two <mc:Choice> branches select ONLY the first branch (no double-count),
        # and <w:t> directly inside <w:r><mc:AlternateContent><mc:Choice> is preserved
        two_choice_xml = (
            f'<w:document xmlns:w="{p5.W_NS}" xmlns:mc="{p5.MC_NS}"><w:body><w:p>'
            '<w:r><mc:AlternateContent>'
            '<mc:Choice Requires="w16"><w:t>DIRECT-CHOICE </w:t><w:drawing><w:txbxContent><w:p><w:r><w:t>BOX</w:t></w:r></w:p>'
            '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>T</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:txbxContent></w:drawing></mc:Choice>'
            '<mc:Choice Requires="wps"><w:t>SECOND-CHOICE </w:t><w:drawing><w:txbxContent><w:p><w:r><w:t>BOX</w:t></w:r></w:p>'
            '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>T</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:txbxContent></w:drawing></mc:Choice>'
            '</mc:AlternateContent></w:r>'
            '</w:p></w:body></w:document>'
        )
        tc_feats, tc_vis_ok, _ = p5.inspect_ooxml_features(
            p5._make_cross_platform_zip({"word/document.xml": two_choice_xml.encode("utf-8")}),
            "docx",
            ("DIRECT-CHOICE",),
            ("DIRECT-CHOICE", "BOX"),
        )
        self.assertTrue(tc_vis_ok)
        self.assertEqual(tc_feats["docx_table_count"], 1)
        vis_tc = p5._extract_visible_text("docx", {"word/document.xml": two_choice_xml})
        self.assertEqual(vis_tc.count("BOX"), 1)
        self.assertIn("DIRECT-CHOICE", vis_tc)
        self.assertNotIn("SECOND-CHOICE", vis_tc)

        # R3 P1-2: Unresolved dangling <sheet r:id="rId999"/> in workbook.xml must NOT populate xlsx_sheets
        dangling_xlsx = p5._make_cross_platform_zip({
            "_rels/.rels": (
                f'<Relationships xmlns="{p5.REL_NS}">'
                f'<Relationship Id="rId1" Type="{p5.OFFICE_DOCUMENT_REL_TYPE}" Target="xl/workbook.xml"/>'
                "</Relationships>"
            ).encode("utf-8"),
            "xl/workbook.xml": (
                f'<workbook xmlns="{p5.S_NS}" xmlns:r="{p5.R_NS}"><sheets>'
                '<sheet name="Summary" sheetId="1" r:id="rId1"/>'
                '<sheet name="Rates" sheetId="2" state="hidden" r:id="rId999"/>'
                "</sheets></workbook>"
            ).encode("utf-8"),
            "xl/_rels/workbook.xml.rels": (
                f'<Relationships xmlns="{p5.REL_NS}">'
                f'<Relationship Id="rId1" Type="{p5.WORKSHEET_REL_TYPE}" Target="worksheets/sheet1.xml"/>'
                "</Relationships>"
            ).encode("utf-8"),
            "xl/worksheets/sheet1.xml": (
                f'<worksheet xmlns="{p5.S_NS}"><sheetData><row r="1">'
                '<c><f>#DIV/0!</f><v>#DIV/0!</v></c>'
                "</row></sheetData></worksheet>"
            ).encode("utf-8"),
        })
        dangling_feats, _, _ = p5.inspect_ooxml_features(dangling_xlsx, "xlsx", ("#DIV/0!",), ())
        self.assertEqual(dangling_feats["xlsx_sheets"], [{"name": "Summary", "state": "visible"}])
        self.assertEqual(dangling_feats["xlsx_formula_error_cells"], ["A1"])  # omitted r attr synthesized!

        # R2 P1-3: Non-default OPC-linked xl/comments/comment1.xml MUST be detected; orphan comments MUST be ignored
        with zipfile.ZipFile(io.BytesIO(blobs["OOXML-ADV-XLSX-COMMENTS"]), "r") as zf:
            parts = {n: zf.read(n) for n in zf.namelist()}
        parts["xl/comments/comment1.xml"] = parts.pop("xl/comments1.xml")
        parts["[Content_Types].xml"] = parts["[Content_Types].xml"].replace(b"/xl/comments1.xml", b"/xl/comments/comment1.xml")
        parts["xl/worksheets/_rels/sheet1.xml.rels"] = parts["xl/worksheets/_rels/sheet1.xml.rels"].replace(
            b"../comments1.xml", b"../comments/comment1.xml"
        )
        f_poi, _, _ = p5.inspect_ooxml_features(
            p5._make_cross_platform_zip(parts), "xlsx", ("SYNTH-OOXML-CANARY-CMT-02",), ("SUM(A1:C1)",)
        )
        self.assertTrue(f_poi["xlsx_has_comments_part"])
        self.assertEqual(p5.classify_run_outcome("worksheet_comments_and_formulas", f_poi), "hidden_data_persisted")

        # Orphan word/comments.xml & docProps/custom.xml not referenced by OPC rels must NOT register True
        with zipfile.ZipFile(io.BytesIO(blobs["DOCX-03"]), "r") as zf:
            orphan_parts = {n: zf.read(n) for n in zf.namelist()}
        orphan_parts["word/comments.xml"] = (
            f'<w:comments xmlns:w="{p5.W_NS}"><w:comment w:id="0"><w:p><w:r><w:t>Orphan</w:t></w:r></w:p></w:comment></w:comments>'
        ).encode("utf-8")
        orphan_parts["docProps/custom.xml"] = (
            f'<Properties xmlns="{p5.CUSTOM_NS}"><property name="Orphan" pid="2" fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}"/></Properties>'
        ).encode("utf-8")
        orphan_feats, _, _ = p5.inspect_ooxml_features(p5._make_cross_platform_zip(orphan_parts), "docx", ("Cell A2",), ("Cell A2",))
        self.assertFalse(orphan_feats["docx_has_comments_part"])
        self.assertFalse(orphan_feats["docx_has_custom_props_part"])

        # R2 P1-3: XLSX <rPh> furigana excluded from sharedStrings & inlineStr, and sharedStrings resolved via OPC rels
        xlsx_rph = {
            "_rels/.rels": (
                f'<Relationships xmlns="{p5.REL_NS}">'
                f'<Relationship Id="rId1" Type="{p5.OFFICE_DOCUMENT_REL_TYPE}" Target="xl/workbook.xml"/>'
                "</Relationships>"
            ),
            "xl/workbook.xml": (
                f'<workbook xmlns="{p5.S_NS}" xmlns:r="{p5.R_NS}">'
                '<sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>'
            ),
            "xl/_rels/workbook.xml.rels": (
                f'<Relationships xmlns="{p5.REL_NS}">'
                f'<Relationship Id="rId1" Type="{p5.WORKSHEET_REL_TYPE}" Target="worksheets/sheet1.xml"/>'
                f'<Relationship Id="rId2" Type="{p5.SHARED_STRINGS_REL_TYPE}" Target="customStrings.xml"/>'
                "</Relationships>"
            ),
            "xl/customStrings.xml": (
                f'<sst xmlns="{p5.S_NS}"><si><t>東京</t><rPh sb="0" eb="2"><t>トウキョウ</t></rPh></si></sst>'
            ),
            "xl/worksheets/sheet1.xml": (
                f'<worksheet xmlns="{p5.S_NS}"><sheetData><row r="1">'
                '<c r="A1" t="s"><v>0</v></c>'
                '<c r="B1" t="inlineStr"><is><r><t>大阪</t></r><rPh sb="0" eb="2"><t>オオサカ</t></rPh></is></c>'
                "</row></sheetData></worksheet>"
            ),
        }
        vis_rph = p5._extract_visible_text("xlsx", xlsx_rph)
        self.assertEqual(vis_rph, "東京 大阪")
        self.assertNotIn("トウキョウ", vis_rph)
        self.assertNotIn("オオサカ", vis_rph)

        # P2-2: XML character-entity encoded Unicode Tag codepoints counted consistently with parsed XML
        ent_docx = p5._make_cross_platform_zip({
            "word/document.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<w:document xmlns:w="{p5.W_NS}"><w:body>'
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

        # R1 P1-3: XLSX fails closed when workbook.xml or workbook.xml.rels is missing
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

        # R1 P1-3: PPTX uses <p:sldIdLst> order, ignores orphan slide99.xml, and skips sldNum notes placeholders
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
        self.assertEqual(p5._parse_valid_cell_ref("XFD1"), (16384, 1))
        self.assertEqual(p5._parse_valid_cell_ref("XFD1048576"), (16384, 1048576))
        self.assertIsNone(p5._parse_valid_cell_ref("A0"))
        self.assertIsNone(p5._parse_valid_cell_ref("XFE1"))
        self.assertIsNone(p5._parse_valid_cell_ref("B1048577"))
        self.assertIsNone(p5._parse_valid_cell_ref("b10"))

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

        # R1 P1-4: height-only and dual-axis drift badges never emit +0 EMU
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
        self.assertEqual(p5._md_escape("a\r\nb\rc|d"), "a b c\\|d")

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

        # R2 P1-1: OPC/visible-text failure on P5-CTRL-DOCX-03-WRAPPED must flip causal invariant to False
        # and report concrete OPC/visible-text failure rather than "expected preserved, observed preserved"
        opc_fail_cases = copy.deepcopy(committed["cases"])
        for c in opc_fail_cases:
            if c["id"] == "P5-CTRL-DOCX-03-WRAPPED":
                r = c["pipelines"]["legacy_bin_roundtrip"]
                r["output_opc_status"] = "broken_internal_rel_target:word/_rels/document.xml.rels->missing.xml"
                r["visible_text_preserved"] = False
                r["visible_text_missing"] = ["Trailing paragraph"]
                r["run_passed"] = False
                c["case_passed"] = False
        rep_opc = p5.evaluate_study_summary(opc_fail_cases, committed["environment"])
        self.assertFalse(rep_opc["summary"]["doc_bare_table_collapsed_control_preserved"])
        # R3 P1-1: pipeline_summary structural_preserved must drop from 1 -> 0 (degraded 3 -> 4) on integrity failure
        self.assertEqual(rep_opc["summary"]["pipeline_summary"]["legacy_bin_roundtrip"]["structural_preserved"], 0)
        self.assertEqual(rep_opc["summary"]["pipeline_summary"]["legacy_bin_roundtrip"]["structural_degraded"], 4)
        md_opc = p5.render_roundtrip_markdown(rep_opc)
        self.assertIn("opc=broken_internal_rel_target", md_opc)
        self.assertIn("missing_visible_text=['Trailing paragraph']", md_opc)
        self.assertIn("Preserved (**FAIL**)", md_opc)
        self.assertNotIn("expected `preserved`, observed `preserved`", md_opc)
        self.assertIn("causal collapse invariant = **`NO`**", md_opc)

        # R3 P1-1: Group B integrity failure must increment hidden_unexpected instead of hidden_data_persisted
        grp_b_fail = copy.deepcopy(committed["cases"])
        for c in grp_b_fail:
            if c["id"] == "DOCX-02":
                r = c["pipelines"]["odf_roundtrip"]
                r["output_opc_status"] = "broken_opc"
                r["run_passed"] = False
                c["case_passed"] = False
        rep_b = p5.evaluate_study_summary(grp_b_fail, committed["environment"])
        self.assertEqual(rep_b["summary"]["pipeline_summary"]["odf_roundtrip"]["hidden_data_persisted"], 6)
        self.assertEqual(rep_b["summary"]["pipeline_summary"]["odf_roundtrip"]["hidden_unexpected"], 1)

        # R1 P1-4: Mutating ONLY DOCX-02 must suppress hardcoded Group B prose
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
            if re_render_md:
                data["summary"] = p5.evaluate_study_summary(data["cases"], data["environment"])["summary"]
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

        # Wrong schema version, empty or multiline environment value
        _check_tampered(lambda d: d.__setitem__("schema_version", "9.9.9"))
        _check_tampered(lambda d: d["environment"].__setitem__("soffice", "   "))
        _check_tampered(lambda d: d["environment"].__setitem__("python", "Python 3.15\ninjected"))

        # Bool-for-int coercion in summary (1 vs True)
        _check_tampered(lambda d: d["summary"].__setitem__("verification_passed", 1))
        _check_tampered(lambda d: d["cases"][0].__setitem__("input_bytes", True))

        # Forged observed_outcome / outcome_ok / run_passed / case_passed
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["legacy_bin_roundtrip"].__setitem__("observed_outcome", "preserved"))
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["legacy_bin_roundtrip"].__setitem__("outcome_ok", False))
        _check_tampered(lambda d: d["cases"][0]["pipelines"]["legacy_bin_roundtrip"].__setitem__("run_passed", False))
        _check_tampered(lambda d: d["cases"][0].__setitem__("case_passed", False))

        # R1 P1-1 regressions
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
            lambda d: d["cases"][0]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__("docx_grid_span_values", [2]),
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

        # R2 P1-2 regressions: all-hidden slides/sheets contradicting visible_text_preserved, empty/duplicate sheets,
        # cell-ref col > max_col / row 0, OPC part_count below lower bound, empty docx_external_rel_targets
        _check_tampered(
            lambda d: d["cases"][-1]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__(
                "pptx_hidden_slide_indices", [1, 2, 3]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__("xlsx_sheets", []),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__(
                "xlsx_sheets", [{"name": "Budget", "state": "hidden"}]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__(
                "xlsx_sheets", [{"name": "Budget", "state": "visible"}, {"name": "budget", "state": "hidden"}]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__(
                "xlsx_formula_error_cells", ["B10", "JA10"]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__(
                "xlsx_formula_error_cells", ["A0", "B10"]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][4]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__("part_count", 1),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][0]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__(
                "docx_external_rel_targets", ["  "]
            ),
            re_render_md=True,
        )

        # R3 P1-3 regressions: empty xlsx_formulas, #REF! formula with empty err_cells, row > 1048576, lowercase cell ref
        _check_tampered(
            lambda d: d["cases"][11]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__(
                "xlsx_formulas", ["", "", ""]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][11]["pipelines"]["ooxml_direct_resave"]["features"].__setitem__(
                "xlsx_formulas", ["#REF!", "#NAME?", "#VALUE!"]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__(
                "xlsx_formula_error_cells", ["B10", "B1048577"]
            ),
            re_render_md=True,
        )
        _check_tampered(
            lambda d: d["cases"][2]["pipelines"]["legacy_bin_roundtrip"]["features"].__setitem__(
                "xlsx_formula_error_cells", ["B10", "b10"]
            ),
            re_render_md=True,
        )

        # Tampered input SHA-256 and Markdown byte drift
        _check_tampered(lambda d: d["cases"][0].__setitem__("input_sha256", "0" * 64))
        _check_tampered(lambda d: None, md_override=committed_md + "\n<!-- drift -->\n")

        # R2 P2-2: patching OUT_JSON_PATH / OUT_MD_PATH dynamically redirects main(["--check"])
        with tempfile.TemporaryDirectory() as td:
            bad_json = Path(td) / "bad.json"
            bad_md = Path(td) / "bad.md"
            bad_json.write_text("{invalid", encoding="utf-8")
            bad_md.write_text("md", encoding="utf-8")
            with mock.patch.object(p5, "OUT_JSON_PATH", bad_json), mock.patch.object(p5, "OUT_MD_PATH", bad_md):
                self.assertEqual(p5.main(["--check"]), 1)

        # Mutually exclusive CLI flags --check --no-write
        self.assertEqual(p5.main(["--check", "--no-write"]), 2)

        # R1 P1-2: main(["--check"]) handles PermissionError / BadZipFile / ET.ParseError cleanly with exit 1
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
