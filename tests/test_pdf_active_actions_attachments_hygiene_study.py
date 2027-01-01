#!/usr/bin/env python3
"""Unit & fail-closed tampering regression tests for Phase 13 PDF Active Actions & Attachments Hygiene Study."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from scripts import run_pdf_active_actions_attachments_hygiene_study as p13


class TestPhase13PdfActiveActionsAttachmentsHygiene(unittest.TestCase):
    def test_deterministic_synthetic_pdfs_and_qpdf_check(self) -> None:
        specs_a = p13.build_scenarios()
        specs_b = p13.build_scenarios()
        self.assertEqual(len(specs_a), 13)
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

    def test_p5_pgm_pdfdetach_and_catalog_rewrite_parsers(self) -> None:
        pgm = b"P5\n# header comment\n2 2\n255\n" + bytes([255, 0, 250, 20])
        w, h, px = p13.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (2, 2))
        ink, diff = p13.count_ink_and_diff_pixels(px, bytes([255, 255, 255, 255]))
        self.assertEqual((ink, diff), (2, 2))

        with self.assertRaises(ValueError):
            p13.parse_p5_pgm(b"P2\n2 2\n255\n0 0 0 0")
        with self.assertRaises(ValueError):
            p13.parse_p5_pgm(b"P5\n2 2\n255\n\x00")
        with self.assertRaises(ValueError):
            p13.count_ink_and_diff_pixels(b"\x00\x00", b"\x00")

        self.assertEqual(p13.parse_pdfdetach_count("0 embedded files\n"), 0)
        self.assertEqual(p13.parse_pdfdetach_count("1 embedded files\n1: secret.txt\n"), 1)
        self.assertEqual(p13.parse_pdfdetach_count("2 embedded files\n"), 2)
        with self.assertRaises(ValueError):
            p13.parse_pdfdetach_count("")
        with self.assertRaises(ValueError):
            p13.parse_pdfdetach_count("unexpected error output\n")

        rewritten = (
            b"1 0 obj\n<< /A << /JS (app.alert\\('X'\\)) /S /JavaScript >> "
            b"/Pages 2 0 R /Type /Catalog >>\nendobj\n"
        )
        rewritten_single_line = (
            b"1 0 obj << /Type /Catalog /Pages 2 0 R /A << /S /JavaScript /JS (ok) >> >> endobj\n"
        )
        rewritten_indirect = (
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /A 9 0 R >>\nendobj\n"
            b"9 0 obj\n<< /S /JavaScript /JS (indirect) >>\nendobj\n"
        )
        non_js_a_plus_names_js = (
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /A << /S /URI /URI (https://example.invalid) >> "
            b"/Names << /JavaScript << /Names [(init) << /S /JavaScript /JS (x) >>] >> >> >>\nendobj\n"
        )
        non_js_indirect_a_plus_aa = (
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /A 9 0 R "
            b"/AA << /WC << /S /JavaScript /JS (x) >> >> >>\nendobj\n"
            b"9 0 obj\n<< /S /URI /URI (https://example.invalid) >>\nendobj\n"
        )
        orig_openaction = (
            b"1 0 obj\n<< /OpenAction << /S /JavaScript /JS (x) >> "
            b"/Pages 2 0 R /Type /Catalog >>\nendobj\n"
        )
        non_catalog = (
            b"6 0 obj\n<< /Type /Annot /A << /S /JavaScript /JS (x) >> >>\nendobj\n"
        )
        self.assertTrue(p13._detect_catalog_action_rewritten_as_a(rewritten))
        self.assertTrue(p13._detect_catalog_action_rewritten_as_a(rewritten_single_line))
        self.assertTrue(p13._detect_catalog_action_rewritten_as_a(rewritten_indirect))
        self.assertFalse(p13._detect_catalog_action_rewritten_as_a(non_js_a_plus_names_js))
        self.assertFalse(p13._detect_catalog_action_rewritten_as_a(non_js_indirect_a_plus_aa))
        self.assertFalse(p13._detect_catalog_action_rewritten_as_a(orig_openaction))
        self.assertFalse(p13._detect_catalog_action_rewritten_as_a(non_catalog))

    def test_raw_token_detector_encodings_and_stream_desync_resistance(self) -> None:
        tok = "CANARY-ACTION-PROBE"
        self.assertTrue(p13._raw_contains_token(b"(CANARY-ACTION-PROBE)", tok))
        mixed_hex = (
            b"<"
            + tok.encode("ascii").hex().lower().encode("ascii")[:8]
            + b" \n"
            + tok.encode("ascii").hex().upper().encode("ascii")[8:]
            + b">"
        )
        self.assertTrue(p13._raw_contains_token(mixed_hex, tok))
        utf16_hex = b"<FEFF " + tok.encode("utf-16-be").hex().lower().encode("ascii") + b">"
        self.assertTrue(p13._raw_contains_token(tok.encode("utf-16-be"), tok))
        self.assertTrue(p13._raw_contains_token(utf16_hex, tok))

        comp = zlib.compress(b"<data>CANARY-ACTION-PROBE</data>")
        decoy_prefixed = (
            b"1 0 obj (decoy stream\n in text) endobj\n"
            b"2 0 obj << /Filter /FlateDecode >> stream\n"
            + comp
            + b"endstream endobj"
        )
        self.assertTrue(p13._raw_contains_token(decoy_prefixed, tok))
        self.assertFalse(p13._raw_contains_token(b"BT (SAFE-LINE) Tj ET", tok))

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        report = p13.verify_committed_artifacts()
        self.assertTrue(report["summary"]["gate_passed"])
        self.assertEqual(report["summary"]["total_scenarios"], 13)
        self.assertEqual(report["summary"]["leak_scenarios"], 11)
        self.assertEqual(report["summary"]["original_pdfdetach_blind_spot_count"], 1)

        mut1 = copy.deepcopy(report)
        mut1["calibration"]["render_dpi"] = 150
        self.assertIn("**150 DPI**", p13.render_markdown_report(mut1))

        mut2 = copy.deepcopy(report)
        for sc in mut2["scenarios"]:
            sc["stages"]["gs_pdfwrite_no_annots"]["hidden_canary_leaked"] = False
            sc["stages"]["gs_pdfwrite_no_annots"]["canary_tokens_in_raw_or_streams"] = []
            sc["stages"]["gs_pdfwrite_no_annots"]["catalog_action_rewritten_as_a"] = False
            sc["stages"]["gs_pdfwrite_no_annots"]["pdfdetach_embedded_file_count"] = 0
        mut2["summary"] = p13.compute_summary(mut2["scenarios"])
        md2 = p13.render_markdown_report(mut2)
        self.assertIn("Purges All Active Threats & Attachments", md2)
        self.assertNotIn("Still Leaks Catalog Actions & Embedded Files", md2)
        self.assertNotIn("only full rasterization", md2)

        mut2b = copy.deepcopy(mut2)
        for sc in mut2b["scenarios"]:
            sc["stages"]["gs_pdfwrite_default"]["hidden_canary_leaked"] = False
            sc["stages"]["gs_pdfwrite_default"]["canary_tokens_in_raw_or_streams"] = []
            sc["stages"]["gs_pdfwrite_default"]["catalog_action_rewritten_as_a"] = False
            sc["stages"]["gs_pdfwrite_default"]["pdfdetach_embedded_file_count"] = 0
        mut2b["summary"] = p13.compute_summary(mut2b["scenarios"])
        md2b = p13.render_markdown_report(mut2b)
        self.assertIn("Default Ghostscript `pdfwrite` Purges All Active Threats & Attachments", md2b)
        self.assertNotIn("Default Ghostscript `pdfwrite` Preserves", md2b)

        mut3 = copy.deepcopy(report)
        mut3["scenarios"] = [sc for sc in mut3["scenarios"] if sc["scenario_id"] != "P13-EMBED-CATALOG-AF"]
        mut3["summary"] = p13.compute_summary(mut3["scenarios"])
        md3 = p13.render_markdown_report(mut3)
        sec1 = md3[md3.index("## 1. Executive Summary") : md3.index("## 2.")]
        self.assertNotIn("\n\n- ", sec1.strip().replace("## 1. Executive Summary\n\n", "", 1))

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_report = json.loads(p13.JSON_OUT_PATH.read_text(encoding="utf-8"))

        def assert_rejected(mutated: dict, recompute: bool = True) -> None:
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "r.json"
                mp = Path(td) / "r.md"
                if recompute:
                    mutated["summary"] = p13.compute_summary(mutated["scenarios"])
                jp.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
                try:
                    mp.write_text(p13.render_markdown_report(mutated), encoding="utf-8")
                except Exception:
                    mp.write_text("placeholder\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    p13.verify_committed_artifacts(jp, mp)

        # 1. diff_px=0 with mismatched ink_pixels
        t1 = copy.deepcopy(base_report)
        t1["scenarios"][2]["stages"]["original"]["ink_pixels"] += 3
        assert_rejected(t1)

        # 2. Pixel-union upper bound diff_px > ink + base_ink
        t2 = copy.deepcopy(base_report)
        t2["scenarios"][1]["stages"]["qpdf"]["diff_pixels_vs_clean"] = 50000
        assert_rejected(t2)

        # 3. Triangle inequality |ink - base_ink| > diff_px + blank-page tampering on visible control
        t3 = copy.deepcopy(base_report)
        t3["scenarios"][1]["stages"]["qpdf"]["ink_pixels"] += 10000
        assert_rejected(t3)
        t3b = copy.deepcopy(base_report)
        base_qpdf_ink = t3b["calibration"]["clean_base_ink_pixels_by_stage"]["qpdf"]
        t3b["scenarios"][1]["stages"]["qpdf"]["ink_pixels"] = 0
        t3b["scenarios"][1]["stages"]["qpdf"]["diff_pixels_vs_clean"] = base_qpdf_ink
        assert_rejected(t3b)

        # 4. Non-list canary field & duplicate canary token
        t4 = copy.deepcopy(base_report)
        t4["scenarios"][2]["stages"]["original"]["canary_tokens_in_raw_or_streams"] = {"CANARY-OPENACTION-JS": 1}
        assert_rejected(t4)
        t4b = copy.deepcopy(base_report)
        t4b["scenarios"][2]["stages"]["original"]["canary_tokens_in_raw_or_streams"] = [
            "CANARY-OPENACTION-JS",
            "CANARY-OPENACTION-JS",
        ]
        assert_rejected(t4b)

        # 5. Tampered pdfdetach_blind_spot / negative pdfdetach_embedded_file_count / rewrite without leak
        t5 = copy.deepcopy(base_report)
        t5["scenarios"][12]["stages"]["original"]["pdfdetach_blind_spot"] = False
        assert_rejected(t5)
        t5b = copy.deepcopy(base_report)
        t5b["scenarios"][10]["stages"]["original"]["pdfdetach_embedded_file_count"] = -1
        assert_rejected(t5b)
        t5c = copy.deepcopy(base_report)
        t5c["scenarios"][2]["stages"]["gs_pdfimage24"]["catalog_action_rewritten_as_a"] = True
        assert_rejected(t5c)

        # 6. Tampered description & original.output_bytes mismatch
        t6 = copy.deepcopy(base_report)
        t6["scenarios"][0]["description"] = "TAMPERED"
        assert_rejected(t6)
        t6b = copy.deepcopy(base_report)
        t6b["scenarios"][0]["stages"]["original"]["output_bytes"] = 999999
        assert_rejected(t6b)

        # 7. Strict JSON type equality traps (bool/int/float confusion + extra tool key)
        t7 = copy.deepcopy(base_report)
        t7["summary"]["gate_passed"] = 1
        assert_rejected(t7, recompute=False)
        t8 = copy.deepcopy(base_report)
        t8["summary"]["total_scenarios"] = 13.0
        assert_rejected(t8, recompute=False)
        t9 = copy.deepcopy(base_report)
        t9["calibration"]["render_dpi"] = 72.0
        assert_rejected(t9)
        t10 = copy.deepcopy(base_report)
        t10["scenarios"][0]["is_control"] = 1
        assert_rejected(t10)
        t11 = copy.deepcopy(base_report)
        t11["tool_versions"]["extra"] = "1.0"
        assert_rejected(t11)

        # 8. Markdown drift rejected
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "r.json"
            mp = Path(td) / "r.md"
            jp.write_text(p13.JSON_OUT_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            mp.write_text(p13.MD_OUT_PATH.read_text(encoding="utf-8") + "\nDRIFT\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                p13.verify_committed_artifacts(jp, mp)

    def test_cli_flags_and_check_mode(self) -> None:
        self.assertEqual(p13.main(["--check", "--no-write"]), 2)
        self.assertEqual(p13.main(["--check"]), 0)

    def test_live_study_matches_expected_outcomes_and_invariants(self) -> None:
        for tool in ("qpdf", "gs", "pdftotext", "pdftoppm", "pdfdetach"):
            if not shutil.which(tool):
                self.skipTest(f"Required CLI tool missing: {tool}")
        live = p13.run_study()
        self.assertTrue(live["summary"]["gate_passed"])
        pipes = live["summary"]["pipelines"]
        self.assertEqual(pipes["qpdf"]["hidden_canary_leak_count"], 11)
        self.assertEqual(pipes["qpdf"]["pdfdetach_detectable_count"], 2)
        self.assertEqual(pipes["qpdf"]["pdfdetach_blind_spot_ids"], ["P13-EMBED-CATALOG-AF"])
        self.assertEqual(pipes["gs_pdfwrite_default"]["hidden_canary_leak_count"], 7)
        self.assertEqual(pipes["gs_pdfwrite_default"]["pdfdetach_detectable_count"], 2)
        self.assertEqual(pipes["gs_pdfwrite_default"]["catalog_action_rewrite_ids"], ["P13-ACTION-OPENACTION-JS"])
        self.assertEqual(pipes["gs_pdfwrite_no_annots"]["hidden_canary_leak_count"], 2)
        self.assertEqual(
            pipes["gs_pdfwrite_no_annots"]["hidden_canary_leaking_ids"],
            ["P13-ACTION-OPENACTION-JS", "P13-EMBED-NAMES-FILES"],
        )
        self.assertEqual(pipes["gs_pdfwrite_no_annots"]["base_text_searchable_count"], 13)
        self.assertEqual(pipes["gs_pdfimage24"]["hidden_canary_leak_count"], 0)
        self.assertEqual(pipes["gs_pdfimage24"]["pdfdetach_detectable_count"], 0)
        self.assertEqual(pipes["gs_pdfimage24"]["base_text_searchable_count"], 0)


if __name__ == "__main__":
    unittest.main()
