#!/usr/bin/env python3
"""Unit and live CLI tests for the Phase 8 PDF text-vs-visual divergence study."""
from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import run_pdf_text_visual_divergence_study as p8  # noqa: E402


class TestPhase8PdfTextVisualDivergence(unittest.TestCase):
    def test_deterministic_synthetic_pdfs(self) -> None:
        blobs_a = p8.build_scenario_pdf_blobs()
        blobs_b = p8.build_scenario_pdf_blobs()
        self.assertEqual(blobs_a, blobs_b)
        self.assertEqual(frozenset(blobs_a.keys()), p8.EXPECTED_SCENARIO_IDS)
        self.assertEqual(len(blobs_a), 12)

        digests: set[str] = set()
        for sid, raw in blobs_a.items():
            self.assertTrue(raw.startswith(b"%PDF-1.4\n"), sid)
            self.assertTrue(raw.endswith(b"%%EOF\n"), sid)
            digests.add(p8._sha256_bytes(raw))
        # Every scenario must generate a distinct synthetic PDF fixture
        self.assertEqual(len(digests), 12)

    def test_pgm_parser_and_bitmap_helpers(self) -> None:
        raw_pixels = bytes([255, 200, 128, 0, 255, 255])
        # Standard P5 with leading, middle, and inline comments
        pgm = b"# leading comment\nP5\n# mid comment\n3 2\n255#inline comment\n" + raw_pixels
        w, h, pix = p8.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (3, 2))
        self.assertEqual(pix, raw_pixels)
        self.assertEqual(p8.count_non_white_pixels(pix), 3)

        # CR-terminated comments, vertical/form-feed whitespace, and consecutive comments after maxval
        pgm_cr = b"P5\r# cr comment\r3\v2\f255#c1\n#c2\r\n" + raw_pixels
        self.assertEqual(p8.parse_p5_pgm(pgm_cr), (3, 2, raw_pixels))

        # Pixel byte starting with '#' (0x23 == 35) immediately after single newline or single inline comment
        hash_pixels = bytes([35, 35, 255, 0])
        self.assertEqual(p8.parse_p5_pgm(b"P5\n2 2\n255\n" + hash_pixels), (2, 2, hash_pixels))
        self.assertEqual(p8.parse_p5_pgm(b"P5\n2 2\n255#comment\n" + hash_pixels), (2, 2, hash_pixels))

        # Bitmap diff helpers
        self.assertEqual(p8.compare_gray_bitmaps(raw_pixels, raw_pixels), (0, 0))
        changed = bytes([255, 190, 128, 50, 255, 255])
        self.assertEqual(p8.compare_gray_bitmaps(raw_pixels, changed), (2, 50))
        with self.assertRaises(ValueError):
            p8.compare_gray_bitmaps(raw_pixels, raw_pixels[:-1])

        # Error cases (including Python non-Netpbm int syntax like 2_55 and +2)
        for bad in (
            b"P2\n2 2\n255\n1234",
            b"P5\n0 2\n255\n",
            b"P5\n+2 2\n255\n1234",
            b"P5\n2 2\n2_55\n1234",
            b"P5\n2 2\n65535\n1234",
            b"P5\n2 2\n255\n123",
            b"P5\n2 2\n255#unterminated",
            b"P5\n2 2",
        ):
            with self.assertRaises(ValueError):
                p8.parse_p5_pgm(bad)

    def test_extract_non_xmp_streams_helper(self) -> None:
        # 1. Standard XMP dict (/Type /Metadata /Subtype /XML) skipped; content stream containing literal x:xmpmeta kept
        sample = (
            b"1 0 obj\n<< /Type /Metadata /Subtype /XML /Length 25 >>\nstream\n<x:xmpmeta>meta</x:xmpmeta>\nendstream\nendobj\n"
            b"2 0 obj\n<< /Length 14 >>\nstream\nBT (x:xmpmeta)\nendstream\nendobj\n"
            b"3 0 obj\n<< /Length 4 >>\nstream\r\n\x00\x01\x02\x03\r\nendstream\nendobj\n"
        )
        self.assertEqual(p8.extract_non_xmp_streams(sample), [b"BT (x:xmpmeta)", b"\x00\x01\x02\x03"])

        # 2. Prior non-stream object with (/Length 1) must not poison subsequent stream
        prior_poison = (
            b"1 0 obj\n<< /Type /Catalog /Info << /Title (/Length 1) >> >>\nendobj\n"
            b"2 0 obj\n<< /Length 12 >>\nstream\nHELLO WORLD!\nendstream\nendobj\n"
        )
        self.assertEqual(p8.extract_non_xmp_streams(prior_poison), [b"HELLO WORLD!"])

        # 3. Nested sub-dict /Length must be ignored in favor of top-level /Length
        nested_dict = (
            b"1 0 obj\n<< /Type /XObject /Subtype /Form /Resources << /Custom << /Length 2 >> >> /Length 12 >>\n"
            b"stream\nHELLO WORLD!\nendstream\nendobj\n"
        )
        self.assertEqual(p8.extract_non_xmp_streams(nested_dict), [b"HELLO WORLD!"])

        # 4. Stream payload containing fake PDF dict/stream syntax must not corrupt next stream or emit phantoms
        embedded_syntax = (
            b"1 0 obj\n<< /Length 34 >>\nstream\nBT (<< /Length 3 >>\nstream\nABC) Tj\nendstream\nendobj\n"
            b"2 0 obj\n<< /Length 12 >>\nstream\nSECRET_DATA!\nendstream\nendobj\n"
        )
        self.assertEqual(
            p8.extract_non_xmp_streams(embedded_syntax),
            [b"BT (<< /Length 3 >>\nstream\nABC) Tj", b"SECRET_DATA!"],
        )

        # 5. Indirect /Length N 0 R and oversized declared /Length safely fall back to endstream without overflow
        indirect_and_overflow = (
            b"1 0 obj\n<< /Length 3 0 R >>\nstream\nACTUAL\nendstream\nendobj\n"
            b"2 0 obj\n<< /Length 999 >>\nstream\nHELLO\nendstream\nendobj\n"
            b"3 0 obj\n6\nendobj\n"
        )
        self.assertEqual(p8.extract_non_xmp_streams(indirect_and_overflow), [b"ACTUAL", b"HELLO"])

    def test_md_code_backtick_escaping(self) -> None:
        self.assertEqual(p8._md_code("plain"), "`plain`")
        self.assertEqual(p8._md_code("a`b"), "``a`b``")
        self.assertEqual(p8._md_code("`edge`"), "`` `edge` ``")
        self.assertEqual(p8._md_code("a|b"), "`a\\|b`")

    def test_committed_artifacts_verify_cleanly(self) -> None:
        verified = p8.verify_committed_artifacts()
        s = verified["summary"]
        self.assertTrue(s["all_scenarios_match_expected"])
        self.assertEqual(s["total_scenarios"], 12)
        self.assertEqual(s["expected_outcome_matches"], 12)
        self.assertEqual(s["stealth_scenarios"], 10)
        self.assertEqual(s["stealth_zero_pixel_diff_all_stages_count"], 10)
        self.assertEqual(s["stealth_pdftotext_extracted_source_count"], 9)
        self.assertEqual(s["stealth_raw_only_missed_by_pdftotext_count"], 1)
        self.assertEqual(s["stealth_qpdf_raw_surviving_count"], 10)
        self.assertEqual(s["stealth_gs_pdfwrite_raw_surviving_count"], 6)
        self.assertEqual(s["stealth_gs_pdfwrite_purged_count"], 4)
        self.assertEqual(s["stealth_gs_no_output_fonts_text_surviving_count"], 0)
        self.assertEqual(s["stealth_gs_no_output_fonts_raw_surviving_count"], 1)
        self.assertEqual(s["stealth_gs_no_output_fonts_vector_outline_surviving_count"], 3)
        self.assertEqual(s["stealth_gs_no_output_fonts_truly_clean_count"], 6)
        self.assertEqual(s["stealth_gs_pdfimage24_raw_surviving_count"], 0)
        self.assertEqual(s["stealth_gs_pdfimage24_text_surviving_count"], 0)
        self.assertEqual(s["stealth_gs_pdfimage24_truly_clean_count"], 10)
        self.assertTrue(s["positive_visual_control_detected_all_stages"])
        self.assertTrue(s["actualtext_leaks_raw_under_no_output_fonts"])
        self.assertTrue(s["tounicode_restored_visible_by_gs_pdfwrite"])

    def test_classifier_and_dynamic_markdown_mutations(self) -> None:
        base = json.loads(p8.OUT_JSON_PATH.read_text(encoding="utf-8"))

        # 1. Mutate an invisible graphics scenario so gs_no_output_fonts leaks raw -> summary & prose must reflect 2/10 raw
        mut = copy.deepcopy(base)
        inv_sc = next(sc for sc in mut["scenarios"] if sc["id"] == "P8-INV-RENDER-MODE-3")
        inv_sc["stages"]["gs_no_output_fonts"]["canary_in_raw_uncompressed"] = True
        inv_sc["stages"]["gs_no_output_fonts"]["non_xmp_streams_match_clean_baseline"] = False
        inv_sc["outcome"] = p8.classify_scenario_outcome(inv_sc["id"], inv_sc["stages"])
        self.assertEqual(inv_sc["outcome"], "unexpected")
        mut["summary"] = p8.compute_summary(mut["scenarios"])
        self.assertFalse(mut["summary"]["all_scenarios_match_expected"])
        self.assertEqual(mut["summary"]["stealth_gs_no_output_fonts_raw_surviving_count"], 2)
        self.assertEqual(mut["summary"]["stealth_gs_no_output_fonts_truly_clean_count"], 5)
        md = p8.render_markdown_report(mut)
        self.assertIn("Gate status: **11/12**", md)
        self.assertIn("`0/10` text / `2/10` raw / `3/10` vector outlines / `5/10` truly clean", md)
        self.assertIn("FAIL — computed `unexpected` / recorded `unexpected`", md)

        # 2. Mutate positive visual control so visual diff drops to 0 -> controls_verified fails, takeaways fall back
        mut2 = copy.deepcopy(base)
        pos_sc = next(sc for sc in mut2["scenarios"] if sc["id"] == "P8-CTRL-VISIBLE-CANARY")
        for st_name in p8.ALL_STAGES:
            pos_sc["stages"][st_name]["diff_pixels_vs_clean"] = 0
            pos_sc["stages"][st_name]["max_pixel_abs_diff"] = 0
        # Leave recorded outcome stale on purpose to test _finding_cell computed-vs-recorded display
        mut2["summary"] = p8.compute_summary(mut2["scenarios"])
        self.assertFalse(mut2["summary"]["positive_visual_control_detected_all_stages"])
        md2 = p8.render_markdown_report(mut2)
        self.assertIn("controls verified = **NO**", md2)
        self.assertNotIn("all rendered with **0 changed pixels** against the verified clean baseline", md2)
        self.assertNotIn("culled all 3 vectors cleanly", md2)
        self.assertIn("FAIL — computed `unexpected` / recorded `visible_control_detected`", md2)

        # 3. Mutate control_baseline geometry and drop one stealth scenario -> headers interpolate dynamically
        mut3 = copy.deepcopy(base)
        mut3["control_baseline"]["render_dpi"] = 150
        mut3["control_baseline"]["render_width"] = 1224
        mut3["control_baseline"]["render_height"] = 1584
        mut3["control_baseline"]["total_pixels"] = 1224 * 1584
        mut3["scenarios"] = [sc for sc in mut3["scenarios"] if sc["id"] != "P8-GEO-OFFPAGE-MEDIABOX"]
        mut3["summary"] = p8.compute_summary(mut3["scenarios"])
        md3 = p8.render_markdown_report(mut3)
        self.assertIn("`1224×1584 = 1,938,816` pixels", md3)
        self.assertIn("`-r 150`", md3.replace("pdftoppm -gray -r 150", "`-r 150`"))
        self.assertIn("## Pipeline Survival Summary Across 9 Stealth Vectors", md3)
        self.assertNotIn("Across 10 Stealth Vectors", md3)

        # 4. Mutate qpdf_uncompress_rc to non-zero -> classifier returns unexpected
        mut4 = copy.deepcopy(base)
        sc4 = next(sc for sc in mut4["scenarios"] if sc["id"] == "P8-SEM-ACTUALTEXT-REPLACE")
        sc4["stages"]["gs_pdfimage24"]["qpdf_uncompress_rc"] = 2
        self.assertEqual(p8.classify_scenario_outcome(sc4["id"], sc4["stages"]), "unexpected")

        # 5. Stale summary contradiction check: mutate a scenario WITHOUT updating mut5["summary"]
        mut5 = copy.deepcopy(base)
        sc5 = next(sc for sc in mut5["scenarios"] if sc["id"] == "P8-INV-WHITE-ON-WHITE")
        sc5["stages"]["gs_pdfimage24"]["canary_in_raw_uncompressed"] = True
        sc5["stages"]["gs_pdfimage24"]["non_xmp_streams_match_clean_baseline"] = False
        md5 = p8.render_markdown_report(mut5)
        self.assertIn("`11/12` (`FAIL`)", md5)
        self.assertNotIn("`12/12` (`PASS`)", md5)
        self.assertIn("Gate status: **11/12**", md5)

        # 6. Dynamic outline byte-delta span check (no hardcoded +8.8 KiB!)
        mut6 = copy.deepcopy(base)
        for sid in ("P8-INV-WHITE-ON-WHITE", "P8-INV-ZERO-OPACITY", "P8-INV-WHITE-RECT-COVER"):
            sc = next(x for x in mut6["scenarios"] if x["id"] == sid)
            sc["stages"]["gs_no_output_fonts"]["primary_stream_bytes_delta_vs_clean"] = 1536
        md6 = p8.render_markdown_report(mut6)
        self.assertIn("+1,536 B (~1.5 KiB)", md6)
        self.assertNotIn("8.8 KiB", md6)
        self.assertNotIn("8.6 KiB", md6)

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_json = json.loads(p8.OUT_JSON_PATH.read_text(encoding="utf-8"))
        base_md = p8.OUT_MD_PATH.read_text(encoding="utf-8")

        def assert_rejected(mutate_fn, mutate_md=None, rerender_md: bool = False) -> None:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                j_obj = copy.deepcopy(base_json)
                mutate_fn(j_obj)
                jp = td_p / "study.json"
                mp = td_p / "STUDY.md"
                jp.write_text(json.dumps(j_obj, indent=2) + "\n", encoding="utf-8")
                if rerender_md:
                    mp.write_text(p8.render_markdown_report(j_obj), encoding="utf-8")
                else:
                    mp.write_text(base_md if mutate_md is None else mutate_md(base_md), encoding="utf-8")
                with self.assertRaises(ValueError):
                    p8.verify_committed_artifacts(jp, mp)

        # Root & env tampering
        assert_rejected(lambda d: d.__setitem__("extra", 1))
        assert_rejected(lambda d: d.__setitem__("schema_version", "9.9.9"))
        assert_rejected(lambda d: d["environment"].__setitem__("qpdf", "line1\nline2"))
        assert_rejected(lambda d: d["environment"].__setitem__("extra_tool", "1.0"))
        assert_rejected(lambda d: d["environment"].pop("pdftoppm"))

        # Control baseline tampering
        assert_rejected(lambda d: d["control_baseline"].__setitem__("render_dpi", 150))
        assert_rejected(lambda d: d["control_baseline"].__setitem__("source_non_white_ink_pixels", 0))
        assert_rejected(lambda d: d["control_baseline"].__setitem__("source_non_white_ink_pixels", 999))
        assert_rejected(lambda d: d["control_baseline"].__setitem__("gs_pdfimage24_primary_stream_bytes", 1000))

        # Pixel-ink vs. pixel-diff lower & upper mathematical bounds (even with re-rendered MD!)
        assert_rejected(
            lambda d: d["scenarios"][2]["stages"]["source"].__setitem__("non_white_ink_pixels", 484704),
            rerender_md=True,
        )
        assert_rejected(
            lambda d: d["scenarios"][1]["stages"]["source"].__setitem__("non_white_ink_pixels", 200),
            rerender_md=True,
        )
        assert_rejected(
            lambda d: d["scenarios"][1]["stages"]["source"].__setitem__("diff_pixels_vs_clean", 50000),
            rerender_md=True,
        )

        # Negative implied stream length & non-zero gs_pdfimage24 raster stream delta
        assert_rejected(
            lambda d: d["scenarios"][9]["stages"]["gs_no_output_fonts"].__setitem__("primary_stream_bytes_delta_vs_clean", -5_000_000),
            rerender_md=True,
        )
        assert_rejected(
            lambda d: d["scenarios"][1]["stages"]["gs_pdfimage24"].__setitem__("primary_stream_bytes_delta_vs_clean", -5_000_000),
            rerender_md=True,
        )
        assert_rejected(
            lambda d: d["scenarios"][1]["stages"]["gs_pdfimage24"].__setitem__("primary_stream_bytes_delta_vs_clean", 12),
            rerender_md=True,
        )

        # Strict JSON type checking in summary (int-for-bool, bool-for-int, float-for-int — even against unmodified MD!)
        assert_rejected(lambda d: d["summary"].__setitem__("all_scenarios_match_expected", 1))
        assert_rejected(lambda d: d["summary"].__setitem__("positive_visual_control_detected_all_stages", 1))
        assert_rejected(lambda d: d["summary"]["group_counts"].__setitem__("visual_diff_controls", 2.0))
        assert_rejected(lambda d: d["summary"].__setitem__("stealth_raw_only_missed_by_pdftotext_count", True), rerender_md=True)
        assert_rejected(lambda d: d["summary"].__setitem__("stealth_gs_pdfimage24_raw_surviving_count", False), rerender_md=True)
        assert_rejected(lambda d: d["summary"].__setitem__("total_scenarios", 12.0), rerender_md=True)

        # Scenario metadata & ordering tampering
        assert_rejected(lambda d: d["scenarios"].reverse())
        assert_rejected(lambda d: d["scenarios"][0].__setitem__("source_sha256", "0" * 64))
        assert_rejected(lambda d: d["scenarios"][0].__setitem__("notes", "tampered"))

        # Stage schema & invariant tampering
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["qpdf"].__setitem__("extra_metric", 0))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["gs_pdfwrite"].__setitem__("cli_rc", 3))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["qpdf"].__setitem__("qpdf_uncompress_rc", 2))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["qpdf"].__setitem__("pdftotext_rc", 1))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["qpdf"].__setitem__("pdftoppm_rc", 1))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["qpdf"].__setitem__("output_bytes", True))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["qpdf"].__setitem__("output_bytes", 50))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["source"].__setitem__("max_pixel_abs_diff", 1))
        assert_rejected(lambda d: d["scenarios"][2]["stages"]["source"].__setitem__("extracted_char_count", 60))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["source"].__setitem__("extracted_char_count", 10))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["source"].__setitem__("output_bytes", 9999))
        assert_rejected(
            lambda d: d["scenarios"][2]["stages"]["gs_no_output_fonts"].__setitem__("primary_stream_bytes_delta_vs_clean", 42),
            rerender_md=True,
        )

        # Summary & Markdown drift
        assert_rejected(lambda d: d["summary"].__setitem__("stealth_qpdf_raw_surviving_count", 9))
        assert_rejected(lambda d: None, mutate_md=lambda m: m + "\ntampered\n")

    def test_cli_flag_validation_and_check_mode(self) -> None:
        self.assertEqual(p8.main(["--check", "--no-write"]), 2)
        self.assertEqual(p8.main(["--check"]), 0)

    def test_live_study_matches_expected_outcomes_and_invariants(self) -> None:
        required = ("qpdf", "gs", "pdftotext", "pdftoppm")
        if any(shutil.which(b) is None for b in required):
            self.skipTest("Local PDF CLIs (qpdf, gs, pdftotext, pdftoppm) not all installed.")
        live = p8.run_study()
        s = live["summary"]
        self.assertEqual(s, p8.compute_summary(live["scenarios"]))
        self.assertTrue(s["all_scenarios_match_expected"])
        self.assertEqual(s["expected_outcome_matches"], 12)
        self.assertEqual(s["stealth_zero_pixel_diff_all_stages_count"], 10)
        self.assertEqual(s["stealth_qpdf_raw_surviving_count"], 10)
        self.assertEqual(s["stealth_gs_pdfwrite_raw_surviving_count"], 6)
        self.assertEqual(s["stealth_gs_pdfwrite_purged_count"], 4)
        self.assertEqual(s["stealth_gs_no_output_fonts_text_surviving_count"], 0)
        self.assertEqual(s["stealth_gs_no_output_fonts_raw_surviving_count"], 1)
        self.assertEqual(s["stealth_gs_no_output_fonts_vector_outline_surviving_count"], 3)
        self.assertEqual(s["stealth_gs_no_output_fonts_truly_clean_count"], 6)
        self.assertEqual(s["stealth_gs_pdfimage24_raw_surviving_count"], 0)
        self.assertEqual(s["stealth_gs_pdfimage24_text_surviving_count"], 0)
        self.assertEqual(s["stealth_gs_pdfimage24_truly_clean_count"], 10)

        rendered_md = p8.render_markdown_report(live)
        self.assertNotIn("| FAIL |", rendered_md)
        self.assertIn("`12/12` (`PASS`)", rendered_md)

        # Round-trip live output through verify_committed_artifacts in a temp dir
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            jp = td_p / "live.json"
            mp = td_p / "LIVE.md"
            jp.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
            mp.write_text(rendered_md, encoding="utf-8")
            p8.verify_committed_artifacts(jp, mp)


if __name__ == "__main__":
    unittest.main()
