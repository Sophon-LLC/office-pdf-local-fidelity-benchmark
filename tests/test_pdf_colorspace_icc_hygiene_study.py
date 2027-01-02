#!/usr/bin/env python3
"""Unit & fail-closed tampering regression tests for Phase 17 PDF Color-Space & ICC Profile Forensics Study."""

from __future__ import annotations

import copy
import json
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from scripts import run_pdf_colorspace_icc_hygiene_study as p17


class TestPhase17PdfColorspaceIccHygiene(unittest.TestCase):
    def test_deterministic_icc_v2_binary_structure_and_qpdf_check(self) -> None:
        icc = p17.build_minimal_icc_rgb(
            desc="CANARY-ICC-CHECK-DESC",
            cprt="CANARY-ICC-CHECK-CPRT",
            dmnd="CANARY-ICC-CHECK-DMND",
            extra_tags={b"xPRV": b"text\x00\x00\x00\x00CANARY-ICC-PRIV\x00"},
        )
        # Validate ICC.1:1998-09 / ICC v2.1.0 128-byte header
        self.assertGreaterEqual(len(icc), 132)
        self.assertEqual(len(icc) % 4, 0)
        size, cmm, version, dev_cls, color_sp, pcs = struct.unpack_from(">I4sI4s4s4s", icc, 0)
        self.assertEqual(size, len(icc))
        self.assertEqual(cmm, b"SPHN")
        self.assertEqual(version, 0x02100000)
        self.assertEqual((dev_cls, color_sp, pcs), (b"mntr", b"RGB ", b"XYZ "))
        self.assertEqual(icc[36:40], b"acsp")
        self.assertEqual(icc[40:44], b"APPL")
        self.assertEqual(icc[80:84], b"SPHN")

        # Validate sorted 4-byte-aligned tag table and payload type signatures
        tag_count = struct.unpack_from(">I", icc, 128)[0]
        self.assertEqual(tag_count, 11)
        seen_sigs: list[bytes] = []
        tag_map: dict[bytes, bytes] = {}
        for idx in range(tag_count):
            sig, off, length = struct.unpack_from(">4sII", icc, 132 + idx * 12)
            seen_sigs.append(sig)
            self.assertEqual(off % 4, 0, f"Tag {sig!r} offset {off} is not 4-byte aligned")
            self.assertLessEqual(off + length, len(icc))
            tag_map[sig] = icc[off : off + length]
        self.assertEqual(seen_sigs, sorted(seen_sigs))
        self.assertEqual(tag_map[b"desc"][:4], b"desc")
        self.assertEqual(tag_map[b"cprt"][:4], b"text")
        self.assertEqual(tag_map[b"dmnd"][:4], b"desc")
        self.assertEqual(tag_map[b"wtpt"][:4], b"XYZ ")
        self.assertEqual(tag_map[b"rTRC"][:4], b"curv")
        self.assertIn(b"CANARY-ICC-CHECK-DESC", tag_map[b"desc"])
        self.assertIn(b"CANARY-ICC-CHECK-CPRT", tag_map[b"cprt"])
        self.assertIn(b"CANARY-ICC-CHECK-DMND", tag_map[b"dmnd"])
        self.assertIn(b"CANARY-ICC-PRIV", tag_map[b"xPRV"])

        with self.assertRaises(ValueError):
            p17.build_minimal_icc_rgb(extra_tags={b"BAD": b"text\x00\x00\x00\x00x\x00"})

        specs_a = p17.build_scenarios()
        specs_b = p17.build_scenarios()
        self.assertEqual(len(specs_a), 15)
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

    def test_p5_pgm_and_raw_token_parsers(self) -> None:
        pgm = b"P5\n# header comment\n2 2\n255\n" + bytes([255, 0, 250, 20])
        w, h, px = p17.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (2, 2))
        self.assertEqual(p17.count_ink_and_diff_pixels(px, bytes([255, 255, 255, 255])), (2, 2))
        with self.assertRaises(ValueError):
            p17.parse_p5_pgm(b"P2\n2 2\n255\n0 0 0 0")
        with self.assertRaises(ValueError):
            p17.parse_p5_pgm(b"P51 1 255\n\x00")
        with self.assertRaises(ValueError):
            p17.count_ink_and_diff_pixels(b"\x00\x00", b"\x00")

        tok = "CANARY-INDEXED-LUT"
        self.assertTrue(p17._raw_contains_token(b"(CANARY-INDEXED-LUT)", tok))
        self.assertTrue(p17._raw_contains_token(tok.encode("utf-16-be"), tok))
        self.assertTrue(p17._raw_contains_token(tok.encode("utf-16-le"), tok))
        hex_lut = b"<000000ffffff" + tok.encode("ascii").hex().lower().encode("ascii") + b">"
        self.assertTrue(p17._raw_contains_token(hex_lut, tok))
        # R1 P2-01: nibble-shifted hex must NOT false-positive, while UTF-16LE hex IS caught
        shifted_hex = b"<0" + tok.encode("ascii").hex().encode("ascii") + b">"
        self.assertFalse(p17._raw_contains_token(shifted_hex, tok))
        utf16le_hex = b"<" + tok.encode("utf-16-le").hex().encode("ascii") + b">"
        self.assertTrue(p17._raw_contains_token(utf16le_hex, tok))
        comp = zlib.compress(b"BT (CANARY-INDEXED-LUT) Tj ET")
        decoy = b"1 0 obj (stream\n decoy) endobj\n2 0 obj << /Filter /FlateDecode >> stream\n" + comp + b"endstream"
        self.assertTrue(p17._raw_contains_token(decoy, tok))
        self.assertFalse(p17._raw_contains_token(b"BT (SAFE-LINE) Tj ET", tok))

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        report = p17.verify_committed_artifacts()
        self.assertTrue(report["summary"]["gate_passed"])
        self.assertEqual(report["summary"]["total_scenarios"], 15)
        self.assertEqual(report["summary"]["leak_scenarios"], 13)
        self.assertEqual(report["summary"]["original_poppler_blind_spot_count"], 11)
        self.assertEqual(report["summary"]["pipelines"]["qpdf"]["hidden_canary_leak_count"], 13)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfwrite_default"]["hidden_canary_leak_count"], 8)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfwrite_srgb"]["hidden_canary_leak_count"], 4)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfwrite_srgb"]["poppler_blind_spot_count"], 3)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfimage24"]["hidden_canary_leak_count"], 0)

        # Dynamic DPI propagation
        mut1 = copy.deepcopy(report)
        mut1["calibration"]["render_dpi"] = 150
        md1 = p17.render_markdown_report(mut1)
        self.assertIn("**150 DPI**", md1)
        self.assertNotIn("72 DPI", md1)

        # Dynamic zero-leak & non-conjunctive headings under mutation
        mut_zero = copy.deepcopy(report)
        for sc in mut_zero["scenarios"]:
            for pipe in ("gs_pdfwrite_default", "gs_pdfwrite_srgb"):
                st = sc["stages"][pipe]
                st["hidden_canary_leaked"] = False
                st["canary_tokens_in_raw_or_streams"] = []
                st["canary_tokens_in_pdftotext"] = []
                st["canary_tokens_in_pdfinfo"] = []
                st["poppler_blind_spot"] = False
        mut_zero["summary"] = p17.compute_summary(mut_zero["scenarios"])
        md_zero = p17.render_markdown_report(mut_zero)
        self.assertIn("Default Ghostscript `pdfwrite` Purges All Color-Space & ICC Channels", md_zero)
        self.assertIn("Ghostscript `sRGB` Color Conversion Purges All Color-Space & ICC Channels", md_zero)
        self.assertNotIn("only full rasterization", md_zero)

        # Non-conjunctive & category-exclusivity regressions (R1 P1-01):
        # 1) Spot-only (no Indexed) on gs_pdfwrite_default must NOT emit "Spot/Indexed"
        mut_spot_only = copy.deepcopy(report)
        for idx in (12, 13):  # drop DeviceN & Indexed LUT
            st = mut_spot_only["scenarios"][idx]["stages"]["gs_pdfwrite_default"]
            st["hidden_canary_leaked"] = False
            st["canary_tokens_in_raw_or_streams"] = []
            st["poppler_blind_spot"] = False
        mut_spot_only["summary"] = p17.compute_summary(mut_spot_only["scenarios"])
        md_spot_only = p17.render_markdown_report(mut_spot_only)
        self.assertIn("Default Ghostscript `pdfwrite` Retains `6/13` Color-Space/ICC Leak(s)", md_spot_only)
        self.assertNotIn("Active ICC Binary, Spot/Indexed & White-Text", md_spot_only)

        # 2) Cat-1 + Cat-3 mixed leak on gs_pdfwrite_srgb must NOT emit "Spot/Indexed & White-Text Leaks"
        mut_srgb_mixed = copy.deepcopy(report)
        st_cat1 = mut_srgb_mixed["scenarios"][2]["stages"]["gs_pdfwrite_srgb"]
        st_cat1["hidden_canary_leaked"] = True
        st_cat1["canary_tokens_in_raw_or_streams"] = ["CANARY-UNUSED-ICC-RESOURCE"]
        st_cat1["poppler_blind_spot"] = True
        mut_srgb_mixed["summary"] = p17.compute_summary(mut_srgb_mixed["scenarios"])
        md_srgb_mixed = p17.render_markdown_report(mut_srgb_mixed)
        self.assertIn("Ghostscript `sRGB` Conversion Strips Active ICC Profiles Yet Retains `5/13` Leak(s)", md_srgb_mixed)
        self.assertNotIn("`sRGB` Conversion Strips Active ICC Profiles Yet Retains `5/13` Spot/Indexed", md_srgb_mixed)

        # 3) Indexed-only (no Spot) on gs_pdfwrite_srgb must NOT emit "Spot/Indexed"
        mut_idx_only = copy.deepcopy(report)
        for idx in (11, 12):  # drop Separation Spot & DeviceN
            st = mut_idx_only["scenarios"][idx]["stages"]["gs_pdfwrite_srgb"]
            st["hidden_canary_leaked"] = False
            st["canary_tokens_in_raw_or_streams"] = []
            st["poppler_blind_spot"] = False
        mut_idx_only["summary"] = p17.compute_summary(mut_idx_only["scenarios"])
        md_idx_only = p17.render_markdown_report(mut_idx_only)
        self.assertIn("Ghostscript `sRGB` Conversion Strips Active ICC Profiles Yet Retains `2/13` Leak(s)", md_idx_only)
        self.assertNotIn("`sRGB` Conversion Strips Active ICC Profiles Yet Retains `2/13` Spot/Indexed", md_idx_only)

        # Standalone compute_summary mirrors visible-control blank-page guard and fails closed without clean base
        blank_vis = copy.deepcopy(report["scenarios"])
        base_ink = report["calibration"]["clean_base_ink_pixels_by_stage"]["gs_pdfwrite_srgb"]
        blank_vis[1]["stages"]["gs_pdfwrite_srgb"]["ink_pixels"] = 0
        blank_vis[1]["stages"]["gs_pdfwrite_srgb"]["diff_pixels_vs_clean"] = base_ink
        self.assertFalse(p17.compute_summary(blank_vis)["pipelines"]["gs_pdfwrite_srgb"]["visible_control_preserved"])
        no_base = [sc for sc in copy.deepcopy(report["scenarios"]) if sc["scenario_id"] != "P17-CTRL-CLEAN-BASE"]
        self.assertFalse(p17.compute_summary(no_base)["pipelines"]["qpdf"]["visible_control_preserved"])

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_report = json.loads(p17.JSON_OUT_PATH.read_text(encoding="utf-8"))

        def assert_rejected(mutated: dict, recompute: bool = True) -> None:
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "r.json"
                mp = Path(td) / "r.md"
                if recompute:
                    mutated["summary"] = p17.compute_summary(mutated["scenarios"])
                jp.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
                try:
                    mp.write_text(p17.render_markdown_report(mutated), encoding="utf-8")
                except Exception:
                    mp.write_text("placeholder\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    p17.verify_committed_artifacts(jp, mp)

        # 1. Extra root key
        m = copy.deepcopy(base_report)
        m["extra"] = 1
        assert_rejected(m, recompute=False)

        # 2. Tampered input SHA-256
        m = copy.deepcopy(base_report)
        m["scenarios"][7]["input_sha256"] = "0" * 64
        assert_rejected(m)

        # 3. bool-as-int tampering in diff_pixels_vs_clean
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["qpdf"]["diff_pixels_vs_clean"] = False
        assert_rejected(m, recompute=False)

        # 4. Inconsistent poppler_blind_spot flag
        m = copy.deepcopy(base_report)
        m["scenarios"][11]["stages"]["gs_pdfwrite_srgb"]["poppler_blind_spot"] = False
        assert_rejected(m)

        # 5. Clean base ink_pixels == 0 rejected by _evaluate_scenario_gate & compute_summary
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["gs_pdfimage24"]["ink_pixels"] = 0
        ok, _ = p17._evaluate_scenario_gate(p17.build_scenarios()[0], m["scenarios"][0]["stages"])
        self.assertFalse(ok)
        self.assertFalse(p17.compute_summary(m["scenarios"])["pipelines"]["gs_pdfimage24"]["visible_control_preserved"])

        # 6. Blank visible control page (ink_pixels == 0) rejected by both standalone gate & verify_committed_artifacts (R1 P2-02)
        m = copy.deepcopy(base_report)
        base_ink = m["calibration"]["clean_base_ink_pixels_by_stage"]["gs_pdfwrite_srgb"]
        m["scenarios"][1]["stages"]["gs_pdfwrite_srgb"]["ink_pixels"] = 0
        m["scenarios"][1]["stages"]["gs_pdfwrite_srgb"]["diff_pixels_vs_clean"] = base_ink
        ok_vis, _ = p17._evaluate_scenario_gate(p17.build_scenarios()[1], m["scenarios"][1]["stages"])
        self.assertFalse(ok_vis)
        assert_rejected(m)

        # 6b. Permuted multi-canary list rejected (R1 P2-03)
        m = copy.deepcopy(base_report)
        m["scenarios"][12]["stages"]["qpdf"]["canary_tokens_in_raw_or_streams"] = [
            "CANARY_DEVN_INK2",
            "CANARY_DEVN_INK1",
        ]
        assert_rejected(m)

        # 7. Markdown drift
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "r.json"
            mp = Path(td) / "r.md"
            jp.write_text(json.dumps(base_report, indent=2) + "\n", encoding="utf-8")
            mp.write_text(p17.render_markdown_report(base_report) + "\nDRIFT\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                p17.verify_committed_artifacts(jp, mp)

    def test_cli_check_and_mutually_exclusive_flags(self) -> None:
        self.assertEqual(p17.main(["--check"]), 0)
        self.assertEqual(p17.main(["--check", "--no-write"]), 2)


if __name__ == "__main__":
    unittest.main()
