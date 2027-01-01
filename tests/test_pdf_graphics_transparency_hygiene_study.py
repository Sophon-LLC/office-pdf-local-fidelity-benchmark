#!/usr/bin/env python3
"""Unit & fail-closed tampering regression tests for Phase 14 PDF Graphics-State & Transparency Study."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from scripts import run_pdf_graphics_transparency_hygiene_study as p14


class TestPhase14PdfGraphicsTransparencyHygiene(unittest.TestCase):
    def test_deterministic_synthetic_pdfs_and_qpdf_check(self) -> None:
        specs_a = p14.build_scenarios()
        specs_b = p14.build_scenarios()
        self.assertEqual(len(specs_a), 14)
        self.assertEqual([s.scenario_id for s in specs_a], [s.scenario_id for s in specs_b])
        for a, b in zip(specs_a, specs_b):
            self.assertEqual(a.pdf_bytes, b.pdf_bytes)
            self.assertTrue(a.pdf_bytes.startswith(b"%PDF-1.7\n"))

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
        pgm = b"P5\n# header comment\n2 2\n255\n" + bytes([255, 0, 250, 20])
        w, h, px = p14.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (2, 2))
        ink, diff = p14.count_ink_and_diff_pixels(px, bytes([255, 255, 255, 255]))
        self.assertEqual((ink, diff), (2, 2))

        with self.assertRaises(ValueError):
            p14.parse_p5_pgm(b"P2\n2 2\n255\n0 0 0 0")
        with self.assertRaises(ValueError):
            p14.parse_p5_pgm(b"P5\n2 2\n255\n\x00")
        with self.assertRaises(ValueError):
            p14.count_ink_and_diff_pixels(b"\x00\x00", b"\x00")

    def test_raw_token_detector_encodings_and_stream_desync_resistance(self) -> None:
        tok = "CANARY-GRAPHICS-PROBE"
        self.assertTrue(p14._raw_contains_token(b"(CANARY-GRAPHICS-PROBE)", tok))
        mixed_hex = (
            b"<"
            + tok.encode("ascii").hex().lower().encode("ascii")[:8]
            + b" \n"
            + tok.encode("ascii").hex().upper().encode("ascii")[8:]
            + b">"
        )
        self.assertTrue(p14._raw_contains_token(mixed_hex, tok))
        utf16_hex = b"<FEFF " + tok.encode("utf-16-be").hex().lower().encode("ascii") + b">"
        self.assertTrue(p14._raw_contains_token(tok.encode("utf-16-be"), tok))
        self.assertTrue(p14._raw_contains_token(utf16_hex, tok))

        comp = zlib.compress(b"BT (CANARY-GRAPHICS-PROBE) Tj ET")
        decoy_prefixed = (
            b"1 0 obj (decoy stream\n in text) endobj\n"
            b"2 0 obj << /Filter /FlateDecode >> stream\n"
            + comp
            + b"endstream endobj"
        )
        self.assertTrue(p14._raw_contains_token(decoy_prefixed, tok))
        self.assertFalse(p14._raw_contains_token(b"BT (SAFE-LINE) Tj ET", tok))

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        report = p14.verify_committed_artifacts()
        self.assertTrue(report["summary"]["gate_passed"])
        self.assertEqual(report["summary"]["total_scenarios"], 14)
        self.assertEqual(report["summary"]["leak_scenarios"], 12)
        self.assertEqual(report["summary"]["original_pdftotext_blind_spot_count"], 5)

        mut1 = copy.deepcopy(report)
        mut1["calibration"]["render_dpi"] = 150
        self.assertIn("**150 DPI**", p14.render_markdown_report(mut1))

        mut2 = copy.deepcopy(report)
        for sc in mut2["scenarios"]:
            sc["stages"]["gs_pdfwrite_pdf13"]["hidden_canary_leaked"] = False
            sc["stages"]["gs_pdfwrite_pdf13"]["canary_tokens_in_raw_or_streams"] = []
            sc["stages"]["gs_pdfwrite_pdf13"]["canary_tokens_in_pdftotext"] = []
            sc["stages"]["gs_pdfwrite_pdf13"]["pdftotext_blind_spot"] = False
        mut2["summary"] = p14.compute_summary(mut2["scenarios"])
        md2 = p14.render_markdown_report(mut2)
        self.assertIn("Purges All Graphics-State Channels", md2)
        self.assertNotIn("only full rasterization", md2)

        mut3 = copy.deepcopy(mut2)
        for sc in mut3["scenarios"]:
            sc["stages"]["gs_pdfwrite_default"]["hidden_canary_leaked"] = False
            sc["stages"]["gs_pdfwrite_default"]["canary_tokens_in_raw_or_streams"] = []
            sc["stages"]["gs_pdfwrite_default"]["canary_tokens_in_pdftotext"] = []
            sc["stages"]["gs_pdfwrite_default"]["pdftotext_blind_spot"] = False
        mut3["summary"] = p14.compute_summary(mut3["scenarios"])
        md3 = p14.render_markdown_report(mut3)
        self.assertIn("Default Ghostscript `pdfwrite` Purges All Graphics-State Leaks", md3)
        self.assertNotIn("Default Ghostscript `pdfwrite` Preserves", md3)

        # Standalone compute_summary mirrors visible-control blank-page guard
        blank_vis = copy.deepcopy(report["scenarios"])
        base_qpdf_ink = report["calibration"]["clean_base_ink_pixels_by_stage"]["qpdf"]
        blank_vis[1]["stages"]["qpdf"]["ink_pixels"] = 0
        blank_vis[1]["stages"]["qpdf"]["diff_pixels_vs_clean"] = base_qpdf_ink
        self.assertFalse(p14.compute_summary(blank_vis)["pipelines"]["qpdf"]["visible_control_preserved"])

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_report = json.loads(p14.JSON_OUT_PATH.read_text(encoding="utf-8"))

        def assert_rejected(mutated: dict, recompute: bool = True) -> None:
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "r.json"
                mp = Path(td) / "r.md"
                if recompute:
                    mutated["summary"] = p14.compute_summary(mutated["scenarios"])
                jp.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
                try:
                    mp.write_text(p14.render_markdown_report(mutated), encoding="utf-8")
                except Exception:
                    mp.write_text("placeholder\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    p14.verify_committed_artifacts(jp, mp)

        # 1. diff_px=0 with mismatched ink_pixels
        t1 = copy.deepcopy(base_report)
        t1["scenarios"][2]["stages"]["original"]["ink_pixels"] += 3
        assert_rejected(t1)

        # 2. Pixel-union upper bound & blank-page visible-control tampering
        t2 = copy.deepcopy(base_report)
        t2["scenarios"][1]["stages"]["qpdf"]["diff_pixels_vs_clean"] = 50000
        assert_rejected(t2)
        t2b = copy.deepcopy(base_report)
        base_qpdf_ink = t2b["calibration"]["clean_base_ink_pixels_by_stage"]["qpdf"]
        t2b["scenarios"][1]["stages"]["qpdf"]["ink_pixels"] = 0
        t2b["scenarios"][1]["stages"]["qpdf"]["diff_pixels_vs_clean"] = base_qpdf_ink
        assert_rejected(t2b)

        # 3. Blank-page AND upper-bound materialization tampering on silently rasterized transparency stage (R1 P1)
        t3 = copy.deepcopy(base_report)
        base_pdf13_ink = t3["calibration"]["clean_base_ink_pixels_by_stage"]["gs_pdfwrite_pdf13"]
        t3["scenarios"][2]["stages"]["gs_pdfwrite_pdf13"]["ink_pixels"] = 0
        t3["scenarios"][2]["stages"]["gs_pdfwrite_pdf13"]["diff_pixels_vs_clean"] = base_pdf13_ink
        assert_rejected(t3)
        t3b = copy.deepcopy(base_report)
        t3b["scenarios"][2]["stages"]["gs_pdfwrite_pdf13"]["ink_pixels"] = 2500
        t3b["scenarios"][2]["stages"]["gs_pdfwrite_pdf13"]["diff_pixels_vs_clean"] = 2500
        assert_rejected(t3b)

        # 4. Inconsistent pdftotext_blind_spot / silent_page_rasterized / duplicate canary
        t4 = copy.deepcopy(base_report)
        t4["scenarios"][6]["stages"]["original"]["pdftotext_blind_spot"] = False
        assert_rejected(t4)
        t4b = copy.deepcopy(base_report)
        t4b["scenarios"][2]["stages"]["gs_pdfwrite_pdf13"]["silent_page_rasterized"] = False
        assert_rejected(t4b)
        t4c = copy.deepcopy(base_report)
        t4c["scenarios"][2]["stages"]["original"]["canary_tokens_in_raw_or_streams"] = [
            "CANARY-SMASK-GROUP-TEXT",
            "CANARY-SMASK-GROUP-TEXT",
        ]
        assert_rejected(t4c)

        # 5. Strict JSON type equality traps (bool/int/float confusion + extra tool key)
        t5 = copy.deepcopy(base_report)
        t5["summary"]["gate_passed"] = 1
        assert_rejected(t5, recompute=False)
        t6 = copy.deepcopy(base_report)
        t6["summary"]["total_scenarios"] = 14.0
        assert_rejected(t6, recompute=False)
        t7 = copy.deepcopy(base_report)
        t7["calibration"]["render_dpi"] = 72.0
        assert_rejected(t7)
        t8 = copy.deepcopy(base_report)
        t8["tool_versions"]["extra"] = "1.0"
        assert_rejected(t8)

        # 6. Markdown drift rejected
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "r.json"
            mp = Path(td) / "r.md"
            jp.write_text(p14.JSON_OUT_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            mp.write_text(p14.MD_OUT_PATH.read_text(encoding="utf-8") + "\nDRIFT\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                p14.verify_committed_artifacts(jp, mp)

    def test_cli_flags_and_check_mode(self) -> None:
        self.assertEqual(p14.main(["--check", "--no-write"]), 2)
        self.assertEqual(p14.main(["--check"]), 0)

    def test_live_study_matches_expected_outcomes_and_invariants(self) -> None:
        for tool in ("qpdf", "gs", "pdftotext", "pdftoppm"):
            if not shutil.which(tool):
                self.skipTest(f"Required CLI tool missing: {tool}")
        live = p14.run_study()
        self.assertTrue(live["summary"]["gate_passed"])
        pipes = live["summary"]["pipelines"]
        self.assertEqual(pipes["qpdf"]["hidden_canary_leak_count"], 12)
        self.assertEqual(pipes["qpdf"]["pdftotext_blind_spot_count"], 5)
        self.assertEqual(pipes["gs_pdfwrite_default"]["hidden_canary_leak_count"], 8)
        self.assertEqual(pipes["gs_pdfwrite_default"]["pdftotext_blind_spot_count"], 2)
        self.assertEqual(pipes["gs_pdfwrite_default"]["base_text_searchable_count"], 14)
        self.assertEqual(pipes["gs_pdfwrite_pdf13"]["hidden_canary_leak_count"], 4)
        self.assertEqual(pipes["gs_pdfwrite_pdf13"]["pdftotext_blind_spot_count"], 2)
        self.assertEqual(pipes["gs_pdfwrite_pdf13"]["silent_page_rasterized_count"], 4)
        self.assertEqual(pipes["gs_pdfwrite_pdf13"]["base_text_searchable_count"], 10)
        self.assertEqual(pipes["gs_pdfimage24"]["hidden_canary_leak_count"], 0)
        self.assertEqual(pipes["gs_pdfimage24"]["base_text_searchable_count"], 0)


if __name__ == "__main__":
    unittest.main()
