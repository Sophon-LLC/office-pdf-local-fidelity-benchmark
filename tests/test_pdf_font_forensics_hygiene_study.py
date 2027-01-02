#!/usr/bin/env python3
"""Unit & fail-closed tampering regression tests for Phase 16 PDF Embedded Font Forensics Hygiene Study."""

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

from scripts import run_pdf_font_forensics_hygiene_study as p16


class TestPhase16PdfFontForensicsHygiene(unittest.TestCase):
    def test_deterministic_ttf_sfnt_checksum_and_qpdf_check(self) -> None:
        ttf = p16.build_minimal_space_ttf(
            copyright_str="CANARY-TTF-CHECK",
            extra_tables={b"XPRV": b"CANARY-PRIVATE-TBL"},
        )
        self.assertEqual(ttf[:4], b"\x00\x01\x00\x00")
        # Full SFNT checksum must equal 0xB1B0AFBA
        padded = ttf + b"\x00" * ((4 - len(ttf) % 4) % 4)
        total = sum(struct.unpack(">I", padded[i : i + 4])[0] for i in range(0, len(padded), 4)) & 0xFFFFFFFF
        self.assertEqual(total, 0xB1B0AFBA)

        # OpenType table-level structural invariants (R1 P1-1)
        _, num_tables, _, _, _ = struct.unpack_from(">IHHHH", ttf, 0)
        table_dir: dict[bytes, tuple[int, int, int]] = {}
        seen_tags: list[bytes] = []
        for idx in range(num_tables):
            tag, csum, off, length = struct.unpack_from(">4sIII", ttf, 12 + idx * 16)
            seen_tags.append(tag)
            table_dir[tag] = (csum, off, length)
            raw_tbl = ttf[off : off + length]
            if tag == b"head":
                raw_tbl = raw_tbl[:8] + b"\x00\x00\x00\x00" + raw_tbl[12:]
            tp = raw_tbl + b"\x00" * ((4 - len(raw_tbl) % 4) % 4)
            calc = sum(struct.unpack(">I", tp[i : i + 4])[0] for i in range(0, len(tp), 4)) & 0xFFFFFFFF
            self.assertEqual(calc, csum, f"SFNT checksum mismatch for {tag!r}")
        self.assertEqual(seen_tags, sorted(seen_tags))
        self.assertEqual(table_dir[b"head"][2], 54)
        self.assertEqual(table_dir[b"hhea"][2], 36)
        self.assertEqual(table_dir[b"maxp"][2], 32)
        self.assertEqual(table_dir[b"post"][2], 32)
        self.assertEqual(table_dir[b"OS/2"][2], 86)
        hhea_off = table_dir[b"hhea"][1]
        self.assertEqual(struct.unpack_from(">H", ttf, hhea_off + 34)[0], 2)  # numberOfHMetrics
        post_off = table_dir[b"post"][1]
        self.assertEqual(struct.unpack_from(">IihhI", ttf, post_off), (0x00030000, 0, -100, 50, 0))
        cmap_off = table_dir[b"cmap"][1]
        sub_off = cmap_off + struct.unpack_from(">I", ttf, cmap_off + 8)[0]
        fmt, _, _, seg_x2, sr, es, rs = struct.unpack_from(">HHHHHHH", ttf, sub_off)
        self.assertEqual((fmt, seg_x2, sr, es, rs), (4, 4, 4, 1, 0))

        self.assertIn(b"CANARY-TTF-CHECK", ttf)
        self.assertIn(b"CANARY-PRIVATE-TBL", ttf)
        with self.assertRaises(ValueError):
            p16.build_minimal_space_ttf(extra_tables={b"BAD": b"x"})

        specs_a = p16.build_scenarios()
        specs_b = p16.build_scenarios()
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

    def test_p5_pgm_pdffonts_and_raw_token_parsers(self) -> None:
        pgm = b"P5\n# header comment\n2 2\n255\n" + bytes([255, 0, 250, 20])
        w, h, px = p16.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (2, 2))
        self.assertEqual(p16.count_ink_and_diff_pixels(px, bytes([255, 255, 255, 255])), (2, 2))
        with self.assertRaises(ValueError):
            p16.parse_p5_pgm(b"P2\n2 2\n255\n0 0 0 0")
        with self.assertRaises(ValueError):
            p16.parse_p5_pgm(b"P51 1 255\n\x00")
        with self.assertRaises(ValueError):
            p16.count_ink_and_diff_pixels(b"\x00\x00", b"\x00")

        self.assertEqual(p16._parse_pdffonts_output("name type\n---- ----\n"), 0)
        self.assertEqual(p16._parse_pdffonts_output("name type\n---- ----\nHelvetica Type 1\n"), 1)
        with self.assertRaises(RuntimeError):
            p16._parse_pdffonts_output("unexpected error output\n")

        tok = "CANARY-FONT-PROBE"
        self.assertTrue(p16._raw_contains_token(b"(CANARY-FONT-PROBE)", tok))
        self.assertTrue(p16._raw_contains_token(tok.encode("utf-16-be"), tok))
        self.assertTrue(p16._raw_contains_token(tok.encode("utf-16-le"), tok))
        utf16_hex = b"<FEFF " + tok.encode("utf-16-be").hex().lower().encode("ascii") + b">"
        self.assertTrue(p16._raw_contains_token(utf16_hex, tok))
        comp = zlib.compress(b"BT (CANARY-FONT-PROBE) Tj ET")
        decoy = b"1 0 obj (stream\n decoy) endobj\n2 0 obj << /Filter /FlateDecode >> stream\n" + comp + b"endstream"
        self.assertTrue(p16._raw_contains_token(decoy, tok))
        self.assertFalse(p16._raw_contains_token(b"BT (SAFE-LINE) Tj ET", tok))

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        report = p16.verify_committed_artifacts()
        self.assertTrue(report["summary"]["gate_passed"])
        self.assertEqual(report["summary"]["total_scenarios"], 14)
        self.assertEqual(report["summary"]["leak_scenarios"], 12)
        self.assertEqual(report["summary"]["original_poppler_blind_spot_count"], 9)
        self.assertEqual(report["summary"]["pipelines"]["qpdf"]["hidden_canary_leak_count"], 12)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfwrite_default"]["hidden_canary_leak_count"], 6)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfwrite_default"]["poppler_blind_spot_count"], 5)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfwrite_no_output_fonts"]["hidden_canary_leak_count"], 0)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfwrite_no_output_fonts"]["zero_font_docs_count"], 14)
        self.assertEqual(report["summary"]["pipelines"]["gs_pdfimage24"]["hidden_canary_leak_count"], 0)

        # Dynamic DPI propagation (no hardcoded 72 DPI)
        mut1 = copy.deepcopy(report)
        mut1["calibration"]["render_dpi"] = 150
        md1 = p16.render_markdown_report(mut1)
        self.assertIn("**150 DPI**", md1)
        self.assertIn("without 150 DPI bitmap rasterization", md1)
        self.assertNotIn("72 DPI", md1)

        # Dynamic gs_pdfwrite_default zero-leak and single-type non-conjunctive headings
        mut_zero = copy.deepcopy(report)
        for sc in mut_zero["scenarios"]:
            st = sc["stages"]["gs_pdfwrite_default"]
            st["hidden_canary_leaked"] = False
            st["canary_tokens_in_raw_or_streams"] = []
            st["canary_tokens_in_pdffonts"] = []
            st["canary_tokens_in_pdftotext"] = []
            st["poppler_blind_spot"] = False
        mut_zero["summary"] = p16.compute_summary(mut_zero["scenarios"])
        self.assertIn("Default Ghostscript `pdfwrite` Purges All Font-Layer Channels", p16.render_markdown_report(mut_zero))

        mut_ttf_only = copy.deepcopy(mut_zero)
        st_ttf = mut_ttf_only["scenarios"][8]["stages"]["gs_pdfwrite_default"]
        st_ttf["hidden_canary_leaked"] = True
        st_ttf["canary_tokens_in_raw_or_streams"] = ["CANARY-TTF-NAME-COPYRIGHT"]
        st_ttf["poppler_blind_spot"] = True
        mut_ttf_only["summary"] = p16.compute_summary(mut_ttf_only["scenarios"])
        md_ttf_only = p16.render_markdown_report(mut_ttf_only)
        self.assertIn("Retains `1/12` Font-Layer Leak(s)", md_ttf_only)
        self.assertNotIn("Embedded TrueType & CIDFont", md_ttf_only)

        # Dynamic non-matching -dNoOutputFonts vs pdfimage24 phrasing
        mut_nf_leak = copy.deepcopy(report)
        st_nf = mut_nf_leak["scenarios"][8]["stages"]["gs_pdfwrite_no_output_fonts"]
        st_nf["hidden_canary_leaked"] = True
        st_nf["canary_tokens_in_raw_or_streams"] = ["CANARY-TTF-NAME-COPYRIGHT"]
        st_nf["poppler_blind_spot"] = True
        mut_nf_leak["summary"] = p16.compute_summary(mut_nf_leak["scenarios"])
        md_nf_leak = p16.render_markdown_report(mut_nf_leak)
        self.assertIn("compared to `gs_pdfimage24`", md_nf_leak)
        self.assertNotIn("Matches Full Rasterization", md_nf_leak)

        # Standalone compute_summary mirrors visible-control blank-page guard and fails closed without clean base
        blank_vis = copy.deepcopy(report["scenarios"])
        base_ink = report["calibration"]["clean_base_ink_pixels_by_stage"]["gs_pdfwrite_no_output_fonts"]
        blank_vis[1]["stages"]["gs_pdfwrite_no_output_fonts"]["ink_pixels"] = 0
        blank_vis[1]["stages"]["gs_pdfwrite_no_output_fonts"]["diff_pixels_vs_clean"] = base_ink
        self.assertFalse(p16.compute_summary(blank_vis)["pipelines"]["gs_pdfwrite_no_output_fonts"]["visible_control_preserved"])
        no_base = [sc for sc in copy.deepcopy(report["scenarios"]) if sc["scenario_id"] != "P16-CTRL-CLEAN-BASE"]
        self.assertFalse(p16.compute_summary(no_base)["pipelines"]["qpdf"]["visible_control_preserved"])

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_report = json.loads(p16.JSON_OUT_PATH.read_text(encoding="utf-8"))

        def assert_rejected(mutated: dict, recompute: bool = True) -> None:
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "r.json"
                mp = Path(td) / "r.md"
                if recompute:
                    mutated["summary"] = p16.compute_summary(mutated["scenarios"])
                jp.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
                try:
                    mp.write_text(p16.render_markdown_report(mutated), encoding="utf-8")
                except Exception:
                    mp.write_text("placeholder\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    p16.verify_committed_artifacts(jp, mp)

        # 1. Extra root key
        m = copy.deepcopy(base_report)
        m["extra"] = 1
        assert_rejected(m, recompute=False)

        # 2. Tampered input SHA-256
        m = copy.deepcopy(base_report)
        m["scenarios"][2]["input_sha256"] = "0" * 64
        assert_rejected(m)

        # 3. bool-as-int tampering in pdffonts_count
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["qpdf"]["pdffonts_count"] = True
        assert_rejected(m, recompute=False)

        # 3b. pdffonts_count = 0 tampering on live font stage (R1 P1-2)
        m = copy.deepcopy(base_report)
        m["scenarios"][11]["stages"]["qpdf"]["pdffonts_count"] = 0
        m["scenarios"][11]["stages"]["gs_pdfwrite_default"]["pdffonts_count"] = 0
        assert_rejected(m)

        # 3c. Clean base ink_pixels == 0 rejected by both _evaluate_scenario_gate and compute_summary (R1 P2-1)
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["gs_pdfimage24"]["ink_pixels"] = 0
        ok, _ = p16._evaluate_scenario_gate(p16.build_scenarios()[0], m["scenarios"][0]["stages"])
        self.assertFalse(ok)
        self.assertFalse(p16.compute_summary(m["scenarios"])["pipelines"]["gs_pdfimage24"]["visible_control_preserved"])

        # 4. Inconsistent poppler_blind_spot flag
        m = copy.deepcopy(base_report)
        m["scenarios"][8]["stages"]["gs_pdfwrite_default"]["poppler_blind_spot"] = False
        assert_rejected(m)

        # 5. Blank visible control page (ink_pixels == 0)
        m = copy.deepcopy(base_report)
        base_ink = m["calibration"]["clean_base_ink_pixels_by_stage"]["gs_pdfwrite_no_output_fonts"]
        m["scenarios"][1]["stages"]["gs_pdfwrite_no_output_fonts"]["ink_pixels"] = 0
        m["scenarios"][1]["stages"]["gs_pdfwrite_no_output_fonts"]["diff_pixels_vs_clean"] = base_ink
        assert_rejected(m)

        # 6. Impossible diff_pixels_vs_clean > ink + base_ink
        m = copy.deepcopy(base_report)
        m["scenarios"][1]["stages"]["qpdf"]["diff_pixels_vs_clean"] = 50000
        assert_rejected(m)

        # 7. Markdown drift
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "r.json"
            mp = Path(td) / "r.md"
            jp.write_text(json.dumps(base_report, indent=2) + "\n", encoding="utf-8")
            mp.write_text(p16.render_markdown_report(base_report) + "\nDRIFT\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                p16.verify_committed_artifacts(jp, mp)

    def test_cli_check_and_mutually_exclusive_flags(self) -> None:
        self.assertEqual(p16.main(["--check"]), 0)
        self.assertEqual(p16.main(["--check", "--no-write"]), 2)


if __name__ == "__main__":
    unittest.main()
