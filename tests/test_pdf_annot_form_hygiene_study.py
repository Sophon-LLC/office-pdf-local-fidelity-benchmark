#!/usr/bin/env python3
"""Unit and live CLI tests for the Phase 10 PDF annotation & AcroForm hygiene study."""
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

import run_pdf_annot_form_hygiene_study as p10  # noqa: E402


class TestPhase10PdfAnnotFormHygiene(unittest.TestCase):
    def test_deterministic_synthetic_pdfs(self) -> None:
        blobs_a = p10.build_scenario_pdf_blobs()
        blobs_b = p10.build_scenario_pdf_blobs()
        self.assertEqual(blobs_a, blobs_b)
        self.assertEqual(frozenset(blobs_a.keys()), p10.EXPECTED_SCENARIO_IDS)
        self.assertEqual(len(blobs_a), 12)

        digests: set[str] = set()
        for sid, raw in blobs_a.items():
            self.assertTrue(raw.startswith(b"%PDF-1.4\n"), sid)
            self.assertTrue(raw.endswith(b"%%EOF\n"), sid)
            digests.add(p10._sha256_bytes(raw))
        self.assertEqual(len(digests), 12)

    def test_p5_pgm_parser_and_bitmap_helpers(self) -> None:
        raw_pixels = bytes([255, 200, 128, 0, 255, 255])
        pgm = b"# lead\nP5\n# mid\n3 2\n255#inline\n" + raw_pixels
        w, h, pix = p10.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (3, 2))
        self.assertEqual(pix, raw_pixels)
        self.assertEqual(p10.count_non_white_gray_pixels(pix), 3)

        # CR comments + pixel starting with '#' (0x23 == 35)
        hash_px = bytes([35, 35, 255, 0])
        self.assertEqual(p10.parse_p5_pgm(b"P5\r#c1\r2\v2\f255#c2\n#c3\r\n" + hash_px), (2, 2, hash_px))
        self.assertEqual(p10.parse_p5_pgm(b"P5\n2 2\n255\n" + hash_px), (2, 2, hash_px))

        self.assertEqual(p10.compare_gray_bitmaps(raw_pixels, raw_pixels), (0, 0))
        self.assertEqual(p10.compare_gray_bitmaps(raw_pixels, bytes([255, 190, 128, 50, 255, 255])), (2, 50))
        with self.assertRaises(ValueError):
            p10.compare_gray_bitmaps(raw_pixels, raw_pixels[:-1])

        for bad in (
            b"P6\n2 2\n255\n1234",
            b"P5\n0 2\n255\n",
            b"P5\n+2 2\n255\n1234",
            b"P5\n2 2\n2_55\n1234",
            b"P5\n2 2\n65535\n1234",
            b"P5\n2 2\n255\n123",
            b"P5\n2 2\n255#unterminated",
            b"P5\n2 2",
        ):
            with self.assertRaises(ValueError):
                p10.parse_p5_pgm(bad)

    def test_raw_token_detector_encodings(self) -> None:
        tok = "SYNTH-P10-TEST"
        self.assertTrue(p10._raw_contains_token(b"prefix SYNTH-P10-TEST suffix", tok))
        self.assertTrue(p10._raw_contains_token(b"prefix " + tok.encode("utf-16-be") + b" suffix", tok))
        hex_upper = "".join(f"{ord(c):02X}" for c in tok).encode("ascii")
        self.assertTrue(p10._raw_contains_token(b"<" + hex_upper + b">", tok))
        self.assertTrue(p10._raw_contains_token(b"<" + hex_upper.lower() + b">", tok))
        hex_u16 = "".join(f"{ord(c):04X}" for c in tok).encode("ascii")
        self.assertTrue(p10._raw_contains_token(b"<FEFF" + hex_u16 + b">", tok))
        self.assertTrue(p10._raw_contains_token(b"<feff" + hex_u16.lower() + b">", tok))
        self.assertFalse(p10._raw_contains_token(b"clean document bytes", tok))

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        p10.verify_committed_artifacts(p10.OUT_JSON_PATH, p10.OUT_MD_PATH)
        base = json.loads(p10.OUT_JSON_PATH.read_text(encoding="utf-8"))

        # Stale summary + stale cached stage booleans contradiction test:
        # Mutate ONLY raw hidden_canaries_in_raw on gs_pdfimage24 without updating cached booleans or summary
        mut = copy.deepcopy(base)
        sc = next(x for x in mut["scenarios"] if x["id"] == "P10-FLAG-HIDDEN-F2")
        sc["stages"]["gs_pdfimage24"]["hidden_canaries_in_raw"] = ["SYNTH-P10-F2-CONTENTS-9907"]
        md = p10.render_markdown_report(mut)
        self.assertIn("**11/12** (`FAIL`)", md)
        self.assertNotIn("**12/12** (`PASS`)", md)
        self.assertIn("| `FAIL` |", md)
        self.assertIn("| `gs_pdfimage24` | `gs -sDEVICE=pdfimage24 -r72` | `1/10` | `0/10` | `1` | `1` | `0/12` |", md)
        self.assertIn("LEAK(txt:0,raw:1) | `FAIL` |", md)

        # Mutate P10-FLAG-NOVIEW-PRINT-F36 so gs_pdfimage24 does NOT materialize,
        # P10-FLAG-SCREEN-ONLY-F0 so gs_pdfimage24 keeps visible pixels,
        # and P10-ANNOT-UNAPPLIED-REDACT so gs_pdfwrite_no_annots has 0 leaks -> prose must stay 100% consistent (R1 P1-2)
        mut2 = copy.deepcopy(base)
        f36 = next(x for x in mut2["scenarios"] if x["id"] == "P10-FLAG-NOVIEW-PRINT-F36")
        f36["stages"]["gs_pdfimage24"]["diff_pixels_vs_clean"] = 0
        f36["stages"]["gs_pdfimage24"]["max_pixel_abs_diff"] = 0
        f0 = next(x for x in mut2["scenarios"] if x["id"] == "P10-FLAG-SCREEN-ONLY-F0")
        f0["stages"]["gs_pdfimage24"]["diff_pixels_vs_clean"] = 824
        f0["stages"]["gs_pdfimage24"]["max_pixel_abs_diff"] = 255
        rd = next(x for x in mut2["scenarios"] if x["id"] == "P10-ANNOT-UNAPPLIED-REDACT")
        rd["stages"]["gs_pdfwrite_no_annots"]["hidden_canaries_in_pdftotext"] = []
        rd["stages"]["gs_pdfwrite_no_annots"]["hidden_canaries_in_raw"] = []
        md2 = p10.render_markdown_report(mut2)
        self.assertIn("visual materialization anomalies = **`0`**.", md2)
        self.assertNotIn("burned-in ink pixels", md2)
        self.assertIn("No visible annotations were dropped by `gs_pdfimage24` (`0`).", md2)
        self.assertNotIn("exposing unapplied `/Redact`", md2)

        # Black box intact under gs_pdfwrite_no_annots (diff_px unchanged) must not claim box was stripped
        mut3 = copy.deepcopy(base)
        rd3 = next(x for x in mut3["scenarios"] if x["id"] == "P10-ANNOT-UNAPPLIED-REDACT")
        rd3["stages"]["gs_pdfwrite_no_annots"]["diff_pixels_vs_clean"] = rd3["stages"]["source"]["diff_pixels_vs_clean"]
        md3 = p10.render_markdown_report(mut3)
        self.assertNotIn("strips the black box off unapplied `/Redact`", md3)
        self.assertNotIn("exposing unapplied `/Redact`", md3)

        # Zero gs_pdfwrite_default leaks must not list hardcoded leaking vectors
        mut4 = copy.deepcopy(base)
        for sc4 in mut4["scenarios"]:
            sc4["stages"]["gs_pdfwrite_default"]["hidden_canaries_in_pdftotext"] = []
            sc4["stages"]["gs_pdfwrite_default"]["hidden_canaries_in_raw"] = []
            sc4["stages"]["gs_pdfwrite_default"]["has_annots_dict"] = False
        md4 = p10.render_markdown_report(mut4)
        self.assertIn("retains hidden canary leaks on **`0/10`** leak scenarios.", md4)
        self.assertNotIn("`P10-FLAG-HIDDEN-F2`", md4.split("## 2.")[0])

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_json = json.loads(p10.OUT_JSON_PATH.read_text(encoding="utf-8"))
        base_md = p10.OUT_MD_PATH.read_text(encoding="utf-8")

        def assert_rejected(mutate_fn, mutate_md=None, rerender_md: bool = False) -> None:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                j_obj = copy.deepcopy(base_json)
                mutate_fn(j_obj)
                jp = td_p / "study.json"
                mp = td_p / "STUDY.md"
                jp.write_text(json.dumps(j_obj, indent=2) + "\n", encoding="utf-8")
                if rerender_md:
                    mp.write_text(p10.render_markdown_report(j_obj), encoding="utf-8")
                else:
                    mp.write_text(base_md if mutate_md is None else mutate_md(base_md), encoding="utf-8")
                with self.assertRaises(ValueError):
                    p10.verify_committed_artifacts(jp, mp)

        # Root, env, calibration & strict JSON types
        assert_rejected(lambda d: d.__setitem__("extra", 1))
        assert_rejected(lambda d: d.__setitem__("schema_version", "9.9.9"))
        assert_rejected(lambda d: d["environment"].__setitem__("qpdf", "qpdf `12`"))
        assert_rejected(lambda d: d["environment"].pop("pdftotext"))
        assert_rejected(lambda d: d["calibration"].__setitem__("render_dpi", 150))
        assert_rejected(lambda d: d["summary"].__setitem__("all_scenarios_match_expected", 1))
        assert_rejected(lambda d: d["summary"].__setitem__("total_scenarios", 12.0))
        assert_rejected(lambda d: d["summary"].__setitem__("gs_pdfimage24_hidden_canary_leaks", False))
        assert_rejected(lambda d: d["summary"]["group_counts"].__setitem__("controls", 2.0))

        # Scenario ordering, SHA-256, stage bounds & consistency
        assert_rejected(lambda d: d["scenarios"].reverse())
        assert_rejected(lambda d: d["scenarios"][0].__setitem__("source_sha256", "0" * 64))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["source"].__setitem__("output_bytes", 9999))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["qpdf"].__setitem__("cli_rc", 1))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["qpdf"].__setitem__("max_pixel_abs_diff", 1))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["qpdf"].__setitem__("visible_annot_text_extracted", True))
        assert_rejected(lambda d: d["scenarios"][5]["stages"]["qpdf"].__setitem__("has_acroform_dict", True), rerender_md=True)
        assert_rejected(lambda d: d["scenarios"][5]["stages"]["qpdf"].__setitem__("hidden_canaries_in_raw", ["BOGUS"]))
        assert_rejected(lambda d: d["scenarios"][5]["stages"]["qpdf"].__setitem__("any_hidden_canary_leak", False))

        # R1 P1-1 tampering regressions (all must fail even with recomputed summary & re-rendered Markdown!)
        def assert_rejected_with_recomputed_summary(mutate_fn) -> None:
            def full_mut(d):
                mutate_fn(d)
                d["summary"] = p10.compute_summary(d["scenarios"])
            assert_rejected(full_mut, rerender_md=True)

        # 1. Forging qpdf / gs_pdfwrite_default / source has_annots_dict = False
        assert_rejected_with_recomputed_summary(
            lambda d: d["scenarios"][2]["stages"]["qpdf"].__setitem__("has_annots_dict", False)
        )
        assert_rejected_with_recomputed_summary(
            lambda d: d["scenarios"][7]["stages"]["gs_pdfwrite_default"].__setitem__("has_annots_dict", False)
        )
        assert_rejected_with_recomputed_summary(
            lambda d: d["scenarios"][1]["stages"]["source"].__setitem__("has_annots_dict", False)
        )
        # 2. Forging visible_annot_text_extracted = True on raster gs_pdfimage24 or stripped gs_pdfwrite_no_annots
        assert_rejected_with_recomputed_summary(
            lambda d: d["scenarios"][2]["stages"]["gs_pdfimage24"].__setitem__("visible_annot_text_extracted", True)
        )
        assert_rejected_with_recomputed_summary(
            lambda d: d["scenarios"][8]["stages"]["gs_pdfwrite_no_annots"].__setitem__("visible_annot_text_extracted", True)
        )
        # 3. 0-diff bitmap ink mismatch vs. P10-CTRL-CLEAN-BASE
        assert_rejected_with_recomputed_summary(
            lambda d: d["scenarios"][5]["stages"]["source"].__setitem__("non_white_ink_pixels", 400000)
        )

        # Markdown drift
        assert_rejected(lambda d: None, mutate_md=lambda m: m + "\ntampered\n")

    def test_cli_flags_and_check_mode(self) -> None:
        self.assertEqual(p10.main(["--check", "--no-write"]), 2)
        self.assertEqual(p10.main(["--check"]), 0)

    def test_live_study_matches_expected_outcomes_and_invariants(self) -> None:
        required = ("qpdf", "gs", "pdftoppm", "pdftotext")
        if any(shutil.which(b) is None for b in required):
            self.skipTest("Local PDF CLIs (qpdf, gs, pdftoppm, pdftotext) not all installed.")
        live = p10.run_study()
        s = live["summary"]
        self.assertEqual(s, p10.compute_summary(live["scenarios"]))
        self.assertTrue(s["all_scenarios_match_expected"])
        self.assertEqual(s["expected_outcome_matches"], 12)
        self.assertTrue(s["clean_base_verified"])
        self.assertTrue(s["visible_annot_control_verified"])
        self.assertEqual(s["qpdf_hidden_canary_leaks"], 10)
        self.assertEqual(s["gs_pdfwrite_default_hidden_canary_leaks"], 8)
        self.assertEqual(s["gs_pdfwrite_no_annots_hidden_canary_leaks"], 1)
        self.assertEqual(s["gs_pdfimage24_hidden_canary_leaks"], 0)
        self.assertEqual(s["gs_pdfwrite_default_annots_surviving_count"], 7)
        self.assertEqual(s["gs_pdfwrite_no_annots_annots_surviving_count"], 0)
        self.assertEqual(s["gs_pdfimage24_annots_surviving_count"], 0)
        self.assertEqual(s["gs_pdfimage24_visual_materialization_count"], 1)
        self.assertEqual(s["gs_pdfwrite_no_annots_visible_dropped_count"], 4)
        self.assertEqual(s["gs_pdfimage24_visible_dropped_count"], 1)
        self.assertEqual(s["base_text_preserved_qpdf_count"], 12)
        self.assertEqual(s["base_text_preserved_gs_pdfwrite_default_count"], 12)
        self.assertEqual(s["base_text_preserved_gs_pdfwrite_no_annots_count"], 12)
        self.assertEqual(s["base_text_preserved_gs_pdfimage24_count"], 0)

        rendered_md = p10.render_markdown_report(live)
        self.assertNotIn("| `FAIL` |", rendered_md)
        self.assertIn("**12/12** (`PASS`)", rendered_md)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            jp = td_p / "live.json"
            mp = td_p / "LIVE.md"
            jp.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
            mp.write_text(rendered_md, encoding="utf-8")
            p10.verify_committed_artifacts(jp, mp)


if __name__ == "__main__":
    unittest.main()
