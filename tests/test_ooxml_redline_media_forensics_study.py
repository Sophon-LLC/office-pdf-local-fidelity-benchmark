#!/usr/bin/env python3
"""Unit, monotonicity, physical-crop, dynamic-Markdown & fail-closed regression tests
for Phase 19 OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media & Orphan OPC Forensics Study.
"""

from __future__ import annotations

import copy
import io
import json
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

from scripts import run_ooxml_redline_media_forensics_study as p19


class TestPhase19OoxmlRedlineMediaForensics(unittest.TestCase):
    def test_deterministic_fixtures_zip_timestamps_and_zero_pii(self) -> None:
        specs_a = p19.build_scenarios()
        specs_b = p19.build_scenarios()
        self.assertEqual(len(specs_a), 11)
        self.assertEqual([s.scenario_id for s in specs_a], [s.scenario_id for s in specs_b])
        self.assertEqual(sum(1 for s in specs_a if s.is_clean_control), 1)
        self.assertEqual(sum(1 for s in specs_a if not s.is_clean_control), 10)

        for a, b in zip(specs_a, specs_b):
            self.assertEqual(a.ooxml_bytes, b.ooxml_bytes, f"{a.scenario_id} not deterministic")
            with zipfile.ZipFile(io.BytesIO(a.ooxml_bytes), "r") as zf:
                infos = zf.infolist()
                names = [zi.filename for zi in infos]
                self.assertEqual(names, sorted(names), f"{a.scenario_id} ZIP members not sorted")
                for zi in infos:
                    self.assertEqual(zi.date_time, p19.DETERMINISTIC_ZIP_DT)
                    self.assertEqual(zi.create_system, 3)

    def test_png_codec_filters_jpeg_com_and_fail_closed_malformed_inputs(self) -> None:
        # Build PNG with text + itxt chunks and verify round-trip decode
        rows = [bytes([255, 255, 255] * 4), bytes([220, 20, 60] * 4)]
        png = p19.build_rgb_png(
            4,
            2,
            rows,
            text_chunks=(("Comment", "CANARY_T"),),
            itxt_chunks=(("Description", "CANARY_I"),),
        )
        parsed = p19.parse_png(png)
        self.assertEqual((parsed["width"], parsed["height"]), (4, 2))
        self.assertEqual(p19.count_crimson_pixels_in_rows(parsed["rgb_rows"]), 4)
        self.assertEqual(len(parsed["metadata_chunks"]), 2)
        self.assertEqual(p19.count_cropped_out_crimson_pixels(png, b_units=50000), 4)

        # Stripping metadata removes text/itxt chunks while preserving pixels
        stripped = p19.strip_png_metadata_chunks(png)
        parsed_s = p19.parse_png(stripped)
        self.assertEqual(parsed_s["metadata_chunks"], [])
        self.assertEqual(p19.count_crimson_pixels_in_rows(parsed_s["rgb_rows"]), 4)

        # Physical crop removes bottom crimson row & metadata chunks
        cropped = p19.physically_crop_png(png, b_units=50000)
        parsed_c = p19.parse_png(cropped)
        self.assertEqual((parsed_c["width"], parsed_c["height"]), (4, 1))
        self.assertEqual(p19.count_crimson_pixels_in_rows(parsed_c["rgb_rows"]), 0)
        self.assertEqual(parsed_c["metadata_chunks"], [])

        # Verify PNG Sub/Up/Average/Paeth filter decoding (build a 2x2 Sub+Up filtered RGB PNG)
        raw_scanlines = bytes([
            1, 220, 20, 60, 0, 0, 0,  # row 0 (Sub): (220,20,60), (220,20,60)
            2, 0, 0, 0, 0, 0, 0,      # row 1 (Up):  (220,20,60), (220,20,60)
        ])
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        filtered_png = (
            b"\x89PNG\r\n\x1a\n"
            + p19._png_chunk(b"IHDR", ihdr)
            + p19._png_chunk(b"IDAT", zlib.compress(raw_scanlines))
            + p19._png_chunk(b"IEND", b"")
        )
        pf = p19.parse_png(filtered_png)
        self.assertEqual(p19.count_crimson_pixels_in_rows(pf["rgb_rows"]), 4)

        # JPEG COM round-trip
        jpeg = p19.build_minimal_jpeg_with_comment("CANARY_JPEG_TEST")
        self.assertTrue(jpeg.startswith(b"\xff\xd8"))
        self.assertTrue(jpeg.endswith(b"\xff\xd9"))
        self.assertEqual(p19.extract_jpeg_com_segments(jpeg), ["CANARY_JPEG_TEST"])

        # Fail-closed malformed PNG inputs
        with self.assertRaises(ValueError):
            p19.parse_png(b"not a png")
        bad_crc = bytearray(png)
        bad_crc[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            p19.parse_png(bytes(bad_crc))

        # Fail-closed malformed OOXML inputs
        with self.assertRaises(ValueError):
            p19.audit_ooxml_bytes(b"not a zip", ext="docx", visible_text="x", expected_hidden_canaries=())
        with self.assertRaises(ValueError):
            p19.sanitize_ooxml_strict(b"not a zip")
        with self.assertRaises(ValueError):
            p19.sanitize_ooxml_naive_body_only(b"not a zip")

        # Malformed OPC (unresolved .rels target & broken XML)
        broken_xml_zip = p19.make_deterministic_zip({
            "[Content_Types].xml": "<Types><unclosed>",
            "_rels/.rels": "<Relationships/>",
        })
        with self.assertRaises(ValueError):
            p19.audit_ooxml_bytes(broken_xml_zip, ext="docx", visible_text="x", expected_hidden_canaries=())
        with self.assertRaises(ValueError):
            p19.sanitize_ooxml_strict(broken_xml_zip)

        dangling_rel_zip = p19.make_deterministic_zip({
            "[Content_Types].xml": f'<Types xmlns="{p19.CT_NS}"/>',
            "_rels/.rels": (
                f'<Relationships xmlns="{p19.OPC_REL_NS}">'
                f'<Relationship Id="rId1" Type="{p19.REL_OFFICE_DOC}" Target="word/missing.xml"/>'
                "</Relationships>"
            ),
        })
        with self.assertRaises(ValueError):
            p19.audit_ooxml_bytes(dangling_rel_zip, ext="docx", visible_text="x", expected_hidden_canaries=())
        with self.assertRaises(ValueError):
            p19.sanitize_ooxml_strict(dangling_rel_zip)

    def test_cropped_media_pixel_band_survival_vs_physical_crop_elimination(self) -> None:
        specs = {s.scenario_id: s for s in p19.build_scenarios()}
        for sid in ("P19-DOCX-SRCRECT-MEDIA", "P19-PPTX-SRCRECT-MEDIA"):
            spec = specs[sid]
            raw_audit = p19.audit_ooxml_bytes(
                spec.ooxml_bytes,
                ext=spec.ext,
                visible_text=spec.visible_text,
                expected_hidden_canaries=spec.expected_hidden_canaries,
            )
            self.assertEqual(raw_audit["cropped_media_hidden_pixels"], 7200)
            self.assertEqual(raw_audit["png_dimensions"], [[120, 120]])
            self.assertEqual(raw_audit["canary_tokens_found"], list(spec.expected_hidden_canaries))

            naive_bytes = p19.sanitize_ooxml_naive_body_only(spec.ooxml_bytes)
            naive_audit = p19.audit_ooxml_bytes(
                naive_bytes,
                ext=spec.ext,
                visible_text=spec.visible_text,
                expected_hidden_canaries=spec.expected_hidden_canaries,
            )
            self.assertEqual(naive_audit["cropped_media_hidden_pixels"], 7200)
            self.assertTrue(naive_audit["leak_detected"])

            strict_bytes = p19.sanitize_ooxml_strict(spec.ooxml_bytes)
            strict_audit = p19.audit_ooxml_bytes(
                strict_bytes,
                ext=spec.ext,
                visible_text=spec.visible_text,
                expected_hidden_canaries=spec.expected_hidden_canaries,
            )
            self.assertEqual(strict_audit["cropped_media_hidden_pixels"], 0)
            self.assertEqual(strict_audit["embedded_png_crimson_pixels"], 0)
            self.assertEqual(strict_audit["png_dimensions"], [[120, 60]])
            self.assertEqual(strict_audit["png_metadata_chunk_count"], 0)
            self.assertEqual(strict_audit["canary_tokens_found"], [])
            self.assertFalse(strict_audit["leak_detected"])
            self.assertTrue(strict_audit["visible_text_preserved"])

        # End-to-end live check: exporting the strictly cropped DOCX to PDF yields 120x60 with 0 crimson pixels
        if all(shutil.which(t) for t in ("soffice", "pdfimages", "qpdf", "pdftotext", "pdfinfo")):
            spec_docx = specs["P19-DOCX-SRCRECT-MEDIA"]
            san_spec = p19.ScenarioSpec(
                scenario_id="P19-DOCX-SRCRECT-MEDIA-SAN",
                ext="docx",
                category=spec_docx.category,
                title=spec_docx.title,
                description=spec_docx.description,
                is_clean_control=False,
                visible_text=spec_docx.visible_text,
                expected_hidden_canaries=spec_docx.expected_hidden_canaries,
                expected_cropped_crimson_pixels=0,
                ooxml_bytes=p19.sanitize_ooxml_strict(spec_docx.ooxml_bytes),
            )
            with tempfile.TemporaryDirectory() as td:
                tdp = Path(td)
                prof = tdp / "prof"
                prof.mkdir()
                res = p19._run_soffice_pdf_export_and_audit(san_spec, tdp, prof)
                self.assertTrue(res["qpdf_valid"])
                self.assertTrue(res["visible_text_preserved"])
                self.assertEqual(res["pdf_extracted_crimson_pixels"], 0)
                self.assertEqual(res["pdf_image_dimensions"], [[120, 60]])
                self.assertFalse(res["leak_detected"])

    def test_shared_media_crop_isolation_and_negative_src_rect_outset(self) -> None:
        # (a) DOCX with TWO <pic:blipFill> referencing the SAME word/media/image1.png with b="50000":
        #     both cropped parts must be 120x60 (NEVER double-cropped to 120x30!) and original uncropped PNG dropped.
        secret_png = p19._make_bicolor_secret_png("CANARY_SHARED_DOUBLE_CROP")
        docx_body = (
            "<w:p><w:r><w:t>Shared Media Calibration</w:t></w:r></w:p>"
            + p19._docx_drawing_paragraph("rIdImg1", cx=1143000, cy=571500, src_rect_attrs='b="50000"')
            + p19._docx_drawing_paragraph("rIdImg1", cx=1143000, cy=571500, src_rect_attrs='b="50000"')
            + "<w:sectPr/>"
        )
        shared_docx = p19.make_deterministic_zip(
            p19._build_base_docx_entries(
                docx_body,
                extra_doc_rels=f'<Relationship Id="rIdImg1" Type="{p19.REL_IMAGE}" Target="media/image1.png"/>',
                extra_defaults='<Default Extension="png" ContentType="image/png"/>',
                extra_entries={"word/media/image1.png": secret_png},
            )
        )
        san_docx = p19.sanitize_ooxml_strict(shared_docx)
        san_docx_entries = p19.read_zip_entries(san_docx)
        self.assertNotIn("word/media/image1.png", san_docx_entries)
        self.assertIn("word/media/image1_crop1.png", san_docx_entries)
        self.assertIn("word/media/image1_crop2.png", san_docx_entries)
        docx_audit = p19.audit_ooxml_bytes(
            san_docx,
            ext="docx",
            visible_text="Shared Media Calibration",
            expected_hidden_canaries=("CANARY_SHARED_DOUBLE_CROP",),
        )
        self.assertTrue(docx_audit["opc_valid"])
        self.assertEqual(docx_audit["png_dimensions"], [[120, 60], [120, 60]])
        self.assertEqual(docx_audit["embedded_png_crimson_pixels"], 0)
        self.assertFalse(docx_audit["leak_detected"])

        # (b) PPTX slide1 cropped (b="50000") + slide2 UNCROPPED referencing the same ppt/media/image1.png:
        #     slide1 gets a separate 120x60 cropped part (0 crimson px) while slide2 preserves full 120x120!
        shared_pptx_entries: dict[str, bytes | str] = {
            "[Content_Types].xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<Types xmlns="{p19.CT_NS}">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Default Extension="png" ContentType="image/png"/>'
                '<Override PartName="/ppt/presentation.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
                '<Override PartName="/ppt/slides/slide1.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
                '<Override PartName="/ppt/slides/slide2.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
                "</Types>"
            ),
            "_rels/.rels": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<Relationships xmlns="{p19.OPC_REL_NS}">'
                f'<Relationship Id="rId1" Type="{p19.REL_OFFICE_DOC}" Target="ppt/presentation.xml"/>'
                "</Relationships>"
            ),
            "ppt/presentation.xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<p:presentation xmlns:p="{p19.P_NS}" xmlns:r="{p19.R_NS}">'
                '<p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst>'
                '<p:sldSz cx="9144000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/>'
                "</p:presentation>"
            ),
            "ppt/_rels/presentation.xml.rels": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<Relationships xmlns="{p19.OPC_REL_NS}">'
                f'<Relationship Id="rId1" Type="{p19.REL_SLIDE}" Target="slides/slide1.xml"/>'
                f'<Relationship Id="rId2" Type="{p19.REL_SLIDE}" Target="slides/slide2.xml"/>'
                "</Relationships>"
            ),
            "ppt/slides/_rels/slide1.xml.rels": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<Relationships xmlns="{p19.OPC_REL_NS}">'
                f'<Relationship Id="rIdImg1" Type="{p19.REL_IMAGE}" Target="../media/image1.png"/>'
                "</Relationships>"
            ),
            "ppt/slides/_rels/slide2.xml.rels": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<Relationships xmlns="{p19.OPC_REL_NS}">'
                f'<Relationship Id="rIdImg1" Type="{p19.REL_IMAGE}" Target="../media/image1.png"/>'
                "</Relationships>"
            ),
            "ppt/slides/slide1.xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<p:sld xmlns:p="{p19.P_NS}" xmlns:a="{p19.A_NS}" xmlns:r="{p19.R_NS}">'
                "<p:cSld><p:spTree>"
                '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>'
                '<p:pic><p:nvPicPr><p:cNvPr id="2" name="P1"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>'
                '<p:blipFill><a:blip r:embed="rIdImg1"/><a:srcRect b="50000"/><a:stretch><a:fillRect/></a:stretch></p:blipFill>'
                '<p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="1143000" cy="571500"/></a:xfrm></p:spPr></p:pic>'
                "</p:spTree></p:cSld></p:sld>"
            ),
            "ppt/slides/slide2.xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<p:sld xmlns:p="{p19.P_NS}" xmlns:a="{p19.A_NS}" xmlns:r="{p19.R_NS}">'
                "<p:cSld><p:spTree>"
                '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>'
                '<p:pic><p:nvPicPr><p:cNvPr id="2" name="P2"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>'
                '<p:blipFill><a:blip r:embed="rIdImg1"/><a:stretch><a:fillRect/></a:stretch></p:blipFill>'
                '<p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="1143000" cy="1143000"/></a:xfrm></p:spPr></p:pic>'
                "</p:spTree></p:cSld></p:sld>"
            ),
            "ppt/media/image1.png": secret_png,
        }
        san_pptx = p19.sanitize_ooxml_strict(p19.make_deterministic_zip(shared_pptx_entries))
        san_pptx_entries = p19.read_zip_entries(san_pptx)
        self.assertIn("ppt/media/image1.png", san_pptx_entries)
        self.assertIn("ppt/media/image1_crop1.png", san_pptx_entries)
        p_full = p19.parse_png(san_pptx_entries["ppt/media/image1.png"])
        p_crop = p19.parse_png(san_pptx_entries["ppt/media/image1_crop1.png"])
        self.assertEqual((p_full["width"], p_full["height"]), (120, 120))
        self.assertEqual(p_full["metadata_chunks"], [])
        self.assertEqual((p_crop["width"], p_crop["height"]), (120, 60))
        self.assertEqual(p19.count_crimson_pixels_in_rows(p_crop["rgb_rows"]), 0)

        # (c) Negative <a:srcRect> outset preservation (pure outset skipped; mixed preserves negative side)
        mixed_body = (
            "<w:p><w:r><w:t>Negative Outset Calibration</w:t></w:r></w:p>"
            + p19._docx_drawing_paragraph("rIdImg1", cx=1143000, cy=571500, src_rect_attrs='l="-10000" b="50000"')
            + "<w:sectPr/>"
        )
        mixed_docx = p19.make_deterministic_zip(
            p19._build_base_docx_entries(
                mixed_body,
                extra_doc_rels=f'<Relationship Id="rIdImg1" Type="{p19.REL_IMAGE}" Target="media/image1.png"/>',
                extra_defaults='<Default Extension="png" ContentType="image/png"/>',
                extra_entries={"word/media/image1.png": secret_png},
            )
        )
        san_mixed = p19.sanitize_ooxml_strict(mixed_docx)
        san_mixed_entries = p19.read_zip_entries(san_mixed)
        doc_xml_str = san_mixed_entries["word/document.xml"].decode("utf-8")
        self.assertIn('l="-10000"', doc_xml_str)
        self.assertNotIn('b="50000"', doc_xml_str)
        p_mixed = p19.parse_png(san_mixed_entries["word/media/image1.png"])
        self.assertEqual((p_mixed["width"], p_mixed["height"]), (120, 60))
        self.assertEqual(p19.count_crimson_pixels_in_rows(p_mixed["rgb_rows"]), 0)

        pure_outset_body = (
            "<w:p><w:r><w:t>Pure Negative Outset</w:t></w:r></w:p>"
            + p19._docx_drawing_paragraph("rIdImg1", cx=1143000, cy=1143000, src_rect_attrs='l="-10000" t="-5000"')
            + "<w:sectPr/>"
        )
        pure_outset_docx = p19.make_deterministic_zip(
            p19._build_base_docx_entries(
                pure_outset_body,
                extra_doc_rels=f'<Relationship Id="rIdImg1" Type="{p19.REL_IMAGE}" Target="media/image1.png"/>',
                extra_defaults='<Default Extension="png" ContentType="image/png"/>',
                extra_entries={"word/media/image1.png": secret_png},
            )
        )
        san_outset = p19.sanitize_ooxml_strict(pure_outset_docx)
        san_outset_entries = p19.read_zip_entries(san_outset)
        outset_doc_xml = san_outset_entries["word/document.xml"].decode("utf-8")
        self.assertIn('l="-10000"', outset_doc_xml)
        self.assertIn('t="-5000"', outset_doc_xml)
        p_outset = p19.parse_png(san_outset_entries["word/media/image1.png"])
        self.assertEqual((p_outset["width"], p_outset["height"]), (120, 120))
        self.assertEqual(p_outset["metadata_chunks"], [])

    def test_committed_artifacts_strict_parity_clean_control_and_monotonicity(self) -> None:
        report = p19.verify_committed_artifacts()
        s = report["summary"]
        self.assertTrue(s["gate_passed"])
        self.assertEqual(s["total_scenarios"], 11)
        self.assertEqual(s["threat_scenarios"], 10)
        self.assertEqual(s["clean_control_scenarios"], 1)

        st = s["stages"]
        self.assertEqual(st["raw_ooxml"]["threat_leak_count"], 10)
        self.assertEqual(st["raw_ooxml"]["clean_control_false_positives"], 0)
        self.assertEqual(st["naive_body_xml_strip"]["threat_leak_count"], 10)
        self.assertEqual(st["naive_body_xml_strip"]["clean_control_false_positives"], 0)
        self.assertEqual(st["soffice_pdf_export"]["threat_leak_count"], 5)
        self.assertEqual(st["soffice_pdf_export"]["poppler_blind_spot_count"], 2)
        self.assertEqual(st["soffice_pdf_export"]["clean_control_false_positives"], 0)
        self.assertEqual(st["strict_opc_media_sanitizer"]["threat_leak_count"], 0)
        self.assertEqual(st["strict_opc_media_sanitizer"]["clean_control_false_positives"], 0)
        self.assertEqual(st["strict_opc_media_sanitizer"]["visible_text_preserved_count"], 11)

        # Verify monotonicity invariants across all 11 scenarios
        for sc in report["scenarios"]:
            s2 = sc["stages"]["soffice_pdf_export"]
            self.assertLessEqual(len(s2["poppler_canary_hits"]), len(s2["raw_pdf_canary_hits"]))
            self.assertTrue(set(s2["poppler_canary_hits"]).issubset(set(s2["raw_pdf_canary_hits"])))
            self.assertTrue(set(s2["pdftotext_canary_hits"]).issubset(set(s2["poppler_canary_hits"])))
            self.assertTrue(set(s2["pdfinfo_canary_hits"]).issubset(set(s2["poppler_canary_hits"])))
            if sc["is_clean_control"]:
                for st_name in p19.STAGES:
                    self.assertFalse(sc["stages"][st_name]["leak_detected"])

    def test_dynamic_markdown_generation_zero_hardcoded_prose(self) -> None:
        base_report = json.loads(p19.JSON_OUT_PATH.read_text(encoding="utf-8"))

        # 1. Calibration geometry propagation
        mut_cal = copy.deepcopy(base_report)
        mut_cal["calibration"]["cropped_png_width"] = 200
        mut_cal["calibration"]["cropped_png_height"] = 200
        mut_cal["calibration"]["expected_cropped_crimson_pixels"] = 20000
        md_cal = p19.render_markdown_report(mut_cal)
        self.assertIn("`200×200` px", md_cal)
        self.assertIn("`20,000` hidden crimson pixels", md_cal)
        self.assertNotIn("`120×120`", md_cal)

        # 2. Mutating soffice_pdf_export to zero leaks dynamically flips heading & counts
        mut_zero_pdf = copy.deepcopy(base_report)
        for sc in mut_zero_pdf["scenarios"]:
            s2 = sc["stages"]["soffice_pdf_export"]
            s2["pdftotext_canary_hits"] = []
            s2["pdfinfo_canary_hits"] = []
            s2["poppler_canary_hits"] = []
            s2["raw_pdf_canary_hits"] = []
            s2["pdf_extracted_crimson_pixels"] = 0
            s2["poppler_blind_spot"] = False
            s2["leak_detected"] = False
        mut_zero_pdf["summary"] = p19.compute_summary(mut_zero_pdf["scenarios"])
        md_zero_pdf = p19.render_markdown_report(mut_zero_pdf)
        self.assertIn("Headless LibreOffice PDF Export (`soffice_pdf_export`) Eliminates All Tested Leaks", md_zero_pdf)
        self.assertNotIn("Retains `5/10`", md_zero_pdf)

        # 3. Mutating naive_body_xml_strip to zero leaks & clean control FP flips headings dynamically
        mut_alt = copy.deepcopy(base_report)
        for sc in mut_alt["scenarios"]:
            if not sc["is_clean_control"]:
                sc["stages"]["naive_body_xml_strip"]["leak_detected"] = False
                sc["stages"]["naive_body_xml_strip"]["canary_tokens_found"] = []
                sc["stages"]["naive_body_xml_strip"]["cropped_media_hidden_pixels"] = 0
            else:
                sc["stages"]["raw_ooxml"]["leak_detected"] = True
        mut_alt["summary"] = p19.compute_summary(mut_alt["scenarios"])
        md_alt = p19.render_markdown_report(mut_alt)
        self.assertIn("Naïve Body-Only XML Sanitization Purges All Tested Threats", md_alt)
        self.assertIn("`1/1` Clean-Control False Positive(s)", md_alt)
        self.assertNotIn("Zero False Positives", md_alt)

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_report = json.loads(p19.JSON_OUT_PATH.read_text(encoding="utf-8"))

        def assert_rejected(mutated: dict, recompute: bool = True) -> None:
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "r.json"
                mp = Path(td) / "r.md"
                if recompute:
                    mutated["summary"] = p19.compute_summary(mutated["scenarios"])
                jp.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
                try:
                    mp.write_text(p19.render_markdown_report(mutated), encoding="utf-8")
                except Exception:
                    mp.write_text("placeholder\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    p19.verify_committed_artifacts(jp, mp)

        # 1. Extra root key
        m = copy.deepcopy(base_report)
        m["extra"] = 1
        assert_rejected(m, recompute=False)

        # 2. Tampered input SHA-256
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["input_sha256"] = "0" * 64
        assert_rejected(m)

        # 3. Deterministic OOXML stage drift (forging strict sanitizer leak)
        m = copy.deepcopy(base_report)
        m["scenarios"][2]["stages"]["strict_opc_media_sanitizer"]["leak_detected"] = True
        assert_rejected(m)

        # 4. Monotonicity tampering: poppler_canary_hits > raw_pdf_canary_hits
        m = copy.deepcopy(base_report)
        s2 = m["scenarios"][2]["stages"]["soffice_pdf_export"]
        s2["raw_pdf_canary_hits"] = []
        assert_rejected(m)

        # 5. Physical consistency tampering: crimson pixels > total image pixels
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["soffice_pdf_export"]["pdf_extracted_crimson_pixels"] = 999999
        assert_rejected(m)

        # 6. Cropped-media crimson pixel forgery on soffice_pdf_export
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["soffice_pdf_export"]["pdf_extracted_crimson_pixels"] = 0
        m["scenarios"][0]["stages"]["soffice_pdf_export"]["leak_detected"] = False
        m["scenarios"][0]["stages"]["soffice_pdf_export"]["poppler_blind_spot"] = False
        assert_rejected(m)

        # 7. Bool-as-int tampering
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["soffice_pdf_export"]["pdf_image_count"] = True
        assert_rejected(m, recompute=False)

        # 8. Non-canonical canary ordering
        m = copy.deepcopy(base_report)
        m["scenarios"][3]["stages"]["soffice_pdf_export"]["raw_pdf_canary_hits"] = [
            "CANARY_REDLINE_FN_9104",
            "CANARY_REDLINE_HDR_9104",
            "CANARY_REDLINE_FTR_9104",
        ]
        assert_rejected(m)

        # 9. Markdown drift rejected
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "r.json"
            mp = Path(td) / "r.md"
            jp.write_text(json.dumps(base_report, indent=2) + "\n", encoding="utf-8")
            mp.write_text(p19.render_markdown_report(base_report) + "\nDRIFT\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                p19.verify_committed_artifacts(jp, mp)

    def test_cli_check_and_mutually_exclusive_flags(self) -> None:
        self.assertEqual(p19.main(["--check"]), 0)
        self.assertEqual(p19.main(["--check", "--write"]), 2)
        self.assertEqual(p19.main(["--check", "--no-write"]), 2)
        self.assertEqual(p19.main(["--write", "--no-write"]), 2)


if __name__ == "__main__":
    unittest.main()
