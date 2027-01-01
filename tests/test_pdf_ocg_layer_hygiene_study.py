#!/usr/bin/env python3
"""Unit & fail-closed tampering regression tests for Phase 11 PDF OCG Layer Hygiene Study."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from scripts import run_pdf_ocg_layer_hygiene_study as p11


class TestPhase11PdfOcgLayerHygiene(unittest.TestCase):
    def test_deterministic_synthetic_pdfs_and_qpdf_check(self) -> None:
        specs_a = p11.build_scenarios()
        specs_b = p11.build_scenarios()
        self.assertEqual(len(specs_a), 12)
        self.assertEqual([s.scenario_id for s in specs_a], [s.scenario_id for s in specs_b])
        for a, b in zip(specs_a, specs_b):
            self.assertEqual(a.pdf_bytes, b.pdf_bytes)
            self.assertTrue(a.pdf_bytes.startswith(b"%PDF-1.6\n"))

        if shutil.which("qpdf"):
            with tempfile.TemporaryDirectory() as td:
                for spec in specs_a:
                    pdf_path = Path(td) / f"{spec.scenario_id}.pdf"
                    pdf_path.write_bytes(spec.pdf_bytes)
                    proc = subprocess.run(
                        ["qpdf", "--check", str(pdf_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, f"{spec.scenario_id}: {proc.stderr}")

    def test_p5_pgm_parser_and_bitmap_helpers(self) -> None:
        pgm = b"P5\n# comment line\n2 2\n255\n" + bytes([255, 0, 250, 20])
        w, h, px = p11.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (2, 2))
        self.assertEqual(px, bytes([255, 0, 250, 20]))
        ink, diff = p11.count_ink_and_diff_pixels(px, bytes([255, 255, 255, 255]))
        self.assertEqual(ink, 2)
        self.assertEqual(diff, 2)

        with self.assertRaises(ValueError):
            p11.parse_p5_pgm(b"P2\n2 2\n255\n0 0 0 0")
        with self.assertRaises(ValueError):
            p11.parse_p5_pgm(b"P5\n2 2\n255\n\x00\x00")
        with self.assertRaises(ValueError):
            p11.count_ink_and_diff_pixels(b"\x00\x00", b"\x00")

    def test_raw_token_detector_and_pdf_name_delimiter_boundary(self) -> None:
        tok = "CANARY-TEST-OCG"
        # Raw ASCII
        self.assertTrue(p11._raw_contains_token(b"BT (CANARY-TEST-OCG) Tj ET", tok))
        # Mixed-case & whitespace-wrapped ASCII hex
        mixed_hex = b"<4341 4e41\n5259 2d54 4553 542d 4f43 47>"
        self.assertTrue(p11._raw_contains_token(mixed_hex, tok))
        # UTF-16BE raw and whitespace-wrapped hex
        utf16_hex = b"<FEFF " + tok.encode("utf-16-be").hex().lower().encode("ascii") + b">"
        self.assertTrue(p11._raw_contains_token(tok.encode("utf-16-be"), tok))
        self.assertTrue(p11._raw_contains_token(utf16_hex, tok))
        # FlateDecode compressed stream (both with and without EOL before endstream — ISO 32000-1 §7.3.8.1)
        comp = zlib.compress(b"BT (CANARY-TEST-OCG) Tj ET")
        stream_blob = b"stream\n" + comp + b"\nendstream"
        stream_no_eol = b"stream\n" + comp + b"endstream"
        self.assertTrue(p11._raw_contains_token(stream_blob, tok))
        self.assertTrue(p11._raw_contains_token(stream_no_eol, tok))
        self.assertFalse(p11._raw_contains_token(b"BT (SAFE-PUBLIC-TEXT) Tj ET", tok))

        # ISO 32000-1 §7.3.5 PDF Name delimiter boundary: /OCProperties-Custom must NOT match
        self.assertTrue(p11._has_ocproperties_dict(b"<< /OCProperties << /OCGs [] >> >>"))
        self.assertTrue(p11._has_ocproperties_dict(b"<< /OCProperties/OCGs >>"))
        self.assertFalse(p11._has_ocproperties_dict(b"<< /OCProperties-Custom 1 0 R >>"))
        self.assertFalse(p11._has_ocproperties_dict(b"<< /OCProperties2 1 0 R >>"))

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        report = p11.verify_committed_artifacts()
        self.assertTrue(report["summary"]["gate_passed"])
        self.assertEqual(report["summary"]["total_scenarios"], 12)
        self.assertEqual(report["summary"]["leak_scenarios"], 10)

        # Verify render_markdown_report updates dynamically under mutated JSON (zero hardcoded prose)
        mut1 = copy.deepcopy(report)
        mut1["calibration"]["render_dpi"] = 300
        md1 = p11.render_markdown_report(mut1)
        self.assertIn("**300 DPI**", md1)

        mut2 = copy.deepcopy(report)
        mut2["scenarios"][4]["stages"]["gs_pdfwrite_default"]["materialized_visibly"] = False
        mut2["scenarios"][4]["stages"]["gs_pdfwrite_default"]["diff_pixels_vs_clean"] = 0
        mut2["scenarios"][4]["stages"]["gs_pdfwrite_default"]["canary_tokens_in_pdftotext"] = []
        mut2["summary"] = p11.compute_summary(mut2["scenarios"])
        md2 = p11.render_markdown_report(mut2)
        self.assertIn("Ghostscript `pdfwrite` Layer Retention", md2)
        self.assertNotIn("Materializes Hidden `/Form` XObject `/OC` Layers", md2)

        mut3 = copy.deepcopy(report)
        for sc in mut3["scenarios"]:
            sc["stages"]["gs_pdfimage24_view"]["materialized_visibly"] = False
            sc["stages"]["gs_pdfimage24_print"]["cover_dropped_visibly"] = False
        mut3["summary"] = p11.compute_summary(mut3["scenarios"])
        md3 = p11.render_markdown_report(mut3)
        self.assertIn("Purges OCG Layers Without Materialization", md3)
        self.assertIn("cover drops = `0`", md3)

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_report = json.loads(p11.JSON_OUT_PATH.read_text(encoding="utf-8"))

        def assert_rejected(mutated: dict, recompute: bool = True) -> None:
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "r.json"
                mp = Path(td) / "r.md"
                if recompute:
                    mutated["summary"] = p11.compute_summary(mutated["scenarios"])
                jp.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
                try:
                    mp.write_text(p11.render_markdown_report(mutated), encoding="utf-8")
                except Exception:
                    mp.write_text("placeholder\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    p11.verify_committed_artifacts(jp, mp)

        # 1. Tamper diff_px=0 with mismatched ink_pixels
        t1 = copy.deepcopy(base_report)
        t1["scenarios"][2]["stages"]["original"]["ink_pixels"] += 5
        assert_rejected(t1)

        # 2. Tamper triangle inequality |ink - base_ink| > diff_px
        t2 = copy.deepcopy(base_report)
        t2["scenarios"][4]["stages"]["gs_pdfwrite_default"]["ink_pixels"] += 99999
        assert_rejected(t2)

        # 3. Tamper has_ocproperties on non-control rasterized stage
        t3 = copy.deepcopy(base_report)
        t3["scenarios"][2]["stages"]["gs_pdfimage24_view"]["has_ocproperties"] = True
        assert_rejected(t3)

        # 4. Tamper visible_control_text_extracted on non-control scenario
        t4 = copy.deepcopy(base_report)
        t4["scenarios"][2]["stages"]["qpdf"]["visible_control_text_extracted"] = True
        assert_rejected(t4)

        # 5. Tamper cover exposure pdftotext canary list
        t5 = copy.deepcopy(base_report)
        t5["scenarios"][8]["stages"]["qpdf"]["canary_tokens_in_pdftotext"] = []
        assert_rejected(t5)

        # 6. Tamper bool-as-int on ink_pixels
        t6 = copy.deepcopy(base_report)
        t6["scenarios"][0]["stages"]["original"]["ink_pixels"] = True
        assert_rejected(t6)

        # R1 P1-1 regressions: non-list canary field, tampered description, original.output_bytes mismatch,
        # out-of-bounds pixels/geometry, extra tool_versions key, non-dict scenario
        t7 = copy.deepcopy(base_report)
        t7["scenarios"][3]["stages"]["original"]["canary_tokens_in_raw_or_streams"] = {"CANARY-BASESTATE-OFF": "bogus"}
        assert_rejected(t7)

        t8 = copy.deepcopy(base_report)
        t8["scenarios"][0]["stages"]["original"]["canary_tokens_in_pdftotext"] = None
        assert_rejected(t8)

        t9 = copy.deepcopy(base_report)
        t9["scenarios"][0]["description"] = "TAMPERED"
        assert_rejected(t9)

        t10 = copy.deepcopy(base_report)
        t10["scenarios"][0]["stages"]["original"]["output_bytes"] = 999999
        assert_rejected(t10)

        t11 = copy.deepcopy(base_report)
        t11["calibration"]["page_width_px"] = 1
        t11["calibration"]["page_height_px"] = 1
        assert_rejected(t11)

        t12 = copy.deepcopy(base_report)
        t12["scenarios"][4]["stages"]["gs_pdfwrite_default"]["diff_pixels_vs_clean"] = 999999999
        t12["scenarios"][4]["stages"]["gs_pdfwrite_default"]["ink_pixels"] = 999999999
        assert_rejected(t12)

        t13 = copy.deepcopy(base_report)
        t13["tool_versions"]["fake_tool"] = "1.0"
        assert_rejected(t13)

        t14 = copy.deepcopy(base_report)
        t14["scenarios"][0] = "not-a-dict"
        assert_rejected(t14, recompute=False)

        # R1 P1-2 regressions: bool/int/float type-confusion in summary, calibration, and scenario flags
        t15 = copy.deepcopy(base_report)
        t15["summary"]["gate_passed"] = 1
        assert_rejected(t15, recompute=False)

        t16 = copy.deepcopy(base_report)
        t16["summary"]["pipelines"]["gs_pdfwrite_default"]["materialized_visibly_count"] = True
        assert_rejected(t16, recompute=False)

        t17 = copy.deepcopy(base_report)
        t17["summary"]["total_scenarios"] = 12.0
        assert_rejected(t17, recompute=False)

        t18 = copy.deepcopy(base_report)
        t18["calibration"]["render_dpi"] = 150.0
        assert_rejected(t18)

        t19 = copy.deepcopy(base_report)
        t19["scenarios"][0]["is_control"] = 1
        assert_rejected(t19)

        # 20. Tamper Markdown drift (unmodified JSON + altered MD)
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "r.json"
            mp = Path(td) / "r.md"
            jp.write_text(p11.JSON_OUT_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            mp.write_text(p11.MD_OUT_PATH.read_text(encoding="utf-8") + "\nTAMPERED\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                p11.verify_committed_artifacts(jp, mp)

    def test_cli_flags_and_check_mode(self) -> None:
        self.assertEqual(p11.main(["--check", "--no-write"]), 2)
        self.assertEqual(p11.main(["--check"]), 0)

    def test_live_study_matches_expected_outcomes_and_invariants(self) -> None:
        for tool in ("qpdf", "gs", "pdftotext", "pdftoppm"):
            if not shutil.which(tool):
                self.skipTest(f"Required CLI tool missing: {tool}")
        live = p11.run_study()
        self.assertTrue(live["summary"]["gate_passed"])
        pipes = live["summary"]["pipelines"]
        self.assertEqual(pipes["qpdf"]["hidden_canary_leak_count"], 10)
        self.assertEqual(pipes["gs_pdfwrite_default"]["hidden_canary_leak_count"], 10)
        self.assertEqual(pipes["gs_pdfwrite_default"]["materialized_visibly_count"], 1)
        self.assertEqual(pipes["gs_pdfwrite_default"]["materialized_visibly_ids"], ["P11-OCG-FORM-XOBJ-OFF"])
        self.assertEqual(pipes["gs_pdfwrite_default"]["pdftotext_canary_leak_count"], 2)
        self.assertEqual(pipes["gs_pdfimage24_view"]["hidden_canary_leak_count"], 0)
        self.assertEqual(pipes["gs_pdfimage24_view"]["materialized_visibly_count"], 2)
        self.assertEqual(
            pipes["gs_pdfimage24_view"]["materialized_visibly_ids"],
            ["P11-OCG-ANNOT-OFF", "P11-OCG-OCMD-VE-NOT"],
        )
        self.assertEqual(pipes["gs_pdfimage24_view"]["cover_dropped_visibly_count"], 0)
        self.assertEqual(pipes["gs_pdfimage24_print"]["hidden_canary_leak_count"], 0)
        self.assertEqual(pipes["gs_pdfimage24_print"]["materialized_visibly_count"], 3)
        self.assertEqual(
            pipes["gs_pdfimage24_print"]["materialized_visibly_ids"],
            ["P11-OCG-ANNOT-OFF", "P11-OCG-VIEW-OFF-PRINT-ON", "P11-OCG-OCMD-VE-NOT"],
        )
        self.assertEqual(pipes["gs_pdfimage24_print"]["cover_dropped_visibly_count"], 1)
        self.assertEqual(
            pipes["gs_pdfimage24_print"]["cover_dropped_visibly_ids"],
            ["P11-OCG-VIEW-ON-PRINT-OFF-COVER"],
        )


if __name__ == "__main__":
    unittest.main()
