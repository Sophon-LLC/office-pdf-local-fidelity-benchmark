#!/usr/bin/env python3
"""Unit and live CLI tests for the Phase 9 PDF embedded-image forensics study."""
from __future__ import annotations

import copy
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import run_pdf_image_forensics_study as p9  # noqa: E402


class TestPhase9PdfImageForensics(unittest.TestCase):
    def test_deterministic_synthetic_pdfs(self) -> None:
        blobs_a = p9.build_scenario_pdf_blobs()
        blobs_b = p9.build_scenario_pdf_blobs()
        self.assertEqual(blobs_a, blobs_b)
        self.assertEqual(frozenset(blobs_a.keys()), p9.EXPECTED_SCENARIO_IDS)
        self.assertEqual(len(blobs_a), 14)

        digests: set[str] = set()
        for sid, raw in blobs_a.items():
            self.assertTrue(raw.startswith(b"%PDF-1.4\n"), sid)
            self.assertTrue(raw.endswith(b"%%EOF\n"), sid)
            digests.add(p9._sha256_bytes(raw))
        # Every scenario must produce a distinct synthetic PDF fixture
        self.assertEqual(len(digests), 14)

    def test_pure_python_jpeg_encoder_and_marker_parser(self) -> None:
        jpg_a = p9.encode_block_constant_baseline_jpeg(
            64, 64, lambda _bx, by: (240, 240, 240) if by < 4 else (220, 40, 40)
        )
        jpg_b = p9.encode_block_constant_baseline_jpeg(
            64, 64, lambda _bx, by: (240, 240, 240) if by < 4 else (220, 40, 40)
        )
        self.assertEqual(jpg_a, jpg_b)
        self.assertTrue(jpg_a.startswith(b"\xff\xd8"))
        self.assertTrue(jpg_a.endswith(b"\xff\xd9"))
        self.assertEqual(p9.scan_jpeg_metadata_canaries(jpg_a), {"com": False, "xmp": False, "exif": False})

        tainted = p9.inject_jpeg_metadata_segments(
            jpg_a, p9.CANARY_JPEG_COM, p9.CANARY_JPEG_XMP, p9.CANARY_JPEG_EXIF
        )
        markers = p9.parse_jpeg_markers(tainted)
        marker_ids = [m for m, _ in markers]
        self.assertIn(0xE0, marker_ids)  # APP0 JFIF
        self.assertIn(0xFE, marker_ids)  # COM
        self.assertEqual(marker_ids.count(0xE1), 2)  # APP1 XMP + APP1 EXIF
        self.assertIn(0xC0, marker_ids)  # SOF0
        self.assertIn(0xDA, marker_ids)  # SOS
        self.assertEqual(p9.scan_jpeg_metadata_canaries(tainted), {"com": True, "xmp": True, "exif": True})

        # Invalid dimension / malformed JPEG rejections
        with self.assertRaises(ValueError):
            p9.encode_block_constant_baseline_jpeg(10, 16, lambda _x, _y: (0, 0, 0))
        for bad_jpg in (
            b"not-a-jpeg",
            b"\xff\xd8\x00\x01",
            b"\xff\xd8\xff",
            b"\xff\xd8\xff\xfe\x00",
            b"\xff\xd8\xff\xfe\x00\x01",
            b"\xff\xd8\xff\xfe\x00\x50short",
        ):
            with self.assertRaises(ValueError):
                p9.parse_jpeg_markers(bad_jpg)
            self.assertEqual(p9.scan_jpeg_metadata_canaries(bad_jpg), {"com": False, "xmp": False, "exif": False})

    def test_p6_ppm_parser_and_rgb_counters(self) -> None:
        # 2x2 pixels: white, crimson, slate-blue, hash-starting dark pixel (35 == ord('#'))
        raw_pixels = bytes([255, 255, 255, 220, 40, 40, 48, 96, 168, 35, 35, 35])
        ppm = b"# leading comment\nP6\n# mid comment\n2 2\n255#inline comment\n" + raw_pixels
        w, h, pix = p9.parse_p6_ppm(ppm)
        self.assertEqual((w, h), (2, 2))
        self.assertEqual(pix, raw_pixels)
        self.assertEqual(p9.count_crimson_pixels(pix), 1)
        self.assertEqual(p9.count_non_white_pixels(pix), 3)

        # CR-terminated comments, vertical/form-feed whitespace, consecutive comments, and '#' pixel byte
        hash_first = bytes([35, 10, 10, 220, 40, 40])
        ppm_cr = b"P6\r# cr comment\r2\v1\f255#c1\n#c2\r\n" + hash_first
        self.assertEqual(p9.parse_p6_ppm(ppm_cr), (2, 1, hash_first))
        self.assertEqual(p9.parse_p6_ppm(b"P6\n2 1\n255\n" + hash_first), (2, 1, hash_first))

        # Reject malformed Netpbm inputs (including Python-only int literals like +2 and 2_55)
        for bad in (
            b"P5\n2 1\n255\n" + hash_first,
            b"P6\n0 1\n255\n",
            b"P6\n+2 1\n255\n" + hash_first,
            b"P6\n2 1\n2_55\n" + hash_first,
            b"P6\n2 1\n65535\n" + hash_first,
            b"P6\n2 1\n255\n12345",
            b"P6\n2 1\n255#unterminated",
            b"P6\n2 1",
        ):
            with self.assertRaises(ValueError):
                p9.parse_p6_ppm(bad)

        with self.assertRaises(ValueError):
            p9.count_crimson_pixels(b"\x00\x01")
        with self.assertRaises(ValueError):
            p9.count_non_white_pixels(b"\x00\x01")

    def test_extract_pdf_streams_parser(self) -> None:
        # 1. Name values without spaces (/Subtype/Image) and with spaces (/ColorSpace /DeviceRGB)
        sample = (
            b"1 0 obj\n<< /Type/XObject/Subtype/Image /Width 1 /Height 1 /ColorSpace /DeviceRGB "
            b"/BitsPerComponent 8 /Length 3 >>\nstream\n\xdc\x28\x28\nendstream\nendobj\n"
            b"2 0 obj\n<< /Type /Metadata /Subtype /XML /Length 13 >>\nstream\n<x>CANARY</x>\nendstream\nendobj\n"
        )
        streams = p9.extract_pdf_streams(sample)
        self.assertEqual(len(streams), 2)
        d1, p1 = streams[0]
        self.assertEqual(d1[b"/Subtype"], b"/Image")
        self.assertEqual(d1[b"/ColorSpace"], b"/DeviceRGB")
        self.assertEqual(d1[b"/Width"], b"1")
        self.assertEqual(p1, bytes((220, 40, 40)))
        self.assertEqual(p9.count_crimson_pixels(p1), 1)
        d2, p2 = streams[1]
        self.assertEqual(d2[b"/Type"], b"/Metadata")
        self.assertEqual(p2, b"<x>CANARY</x>")

        # 2. Nested sub-dict /Length and embedded fake PDF syntax inside stream must not corrupt subsequent objects
        tricky = (
            b"1 0 obj\n<< /Type /Catalog /Info << /Title (/Length 1) >> >>\nendobj\n"
            b"2 0 obj\n<< /Resources << /Inner << /Length 2 >> >> /Length 37 >>\nstream\n"
            b"99 0 obj\n<< /Subtype /Image >>\nstream\nendstream\nendobj\n"
            b"3 0 obj\n<< /Subtype /Image /Length 3 >>\nstream\nABC\nendstream\nendobj\n"
        )
        streams_t = p9.extract_pdf_streams(tricky)
        self.assertEqual(len(streams_t), 2)
        self.assertEqual(streams_t[1][0][b"/Subtype"], b"/Image")
        self.assertEqual(streams_t[1][1], b"ABC")

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        p9.verify_committed_artifacts(p9.OUT_JSON_PATH, p9.OUT_MD_PATH)
        base = json.loads(p9.OUT_JSON_PATH.read_text(encoding="utf-8"))

        # Stale summary / stale outcome_matches_expected contradiction test:
        # Mutate a scenario's gs_pdfimage24 stage WITHOUT updating summary or outcome_matches_expected
        mut = copy.deepcopy(base)
        sc = next(x for x in mut["scenarios"] if x["id"] == "P9-PIX-CLIP-PATH-FLATE")
        sc["stages"]["gs_pdfimage24"]["pdfimages_crimson_pixels"] = 2048
        sc["stages"]["gs_pdfimage24"]["any_hidden_pixel_present"] = True
        sc["stages"]["gs_pdfimage24"]["any_leak_present"] = True
        md = p9.render_markdown_report(mut)
        self.assertIn("**13/14** (`FAIL`)", md)
        self.assertNotIn("**14/14** (`PASS`)", md)
        self.assertIn("| `FAIL` |", md)
        self.assertIn("| `gs_pdfimage24` | `gs -sDEVICE=pdfimage24 -dUseCropBox -r72` | `1/12` | `1/10` | `0/2` | `0/14` |", md)

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_json = json.loads(p9.OUT_JSON_PATH.read_text(encoding="utf-8"))
        base_md = p9.OUT_MD_PATH.read_text(encoding="utf-8")

        def assert_rejected(mutate_fn, mutate_md=None, rerender_md: bool = False) -> None:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                j_obj = copy.deepcopy(base_json)
                mutate_fn(j_obj)
                jp = td_p / "study.json"
                mp = td_p / "STUDY.md"
                jp.write_text(json.dumps(j_obj, indent=2) + "\n", encoding="utf-8")
                if rerender_md:
                    mp.write_text(p9.render_markdown_report(j_obj), encoding="utf-8")
                else:
                    mp.write_text(base_md if mutate_md is None else mutate_md(base_md), encoding="utf-8")
                with self.assertRaises(ValueError):
                    p9.verify_committed_artifacts(jp, mp)

        # Root, env & calibration tampering
        assert_rejected(lambda d: d.__setitem__("extra", 1))
        assert_rejected(lambda d: d.__setitem__("schema_version", "9.9.9"))
        assert_rejected(lambda d: d["environment"].__setitem__("qpdf", "a\nb"))
        assert_rejected(lambda d: d["environment"].pop("pdfimages"))
        assert_rejected(lambda d: d["calibration"].__setitem__("render_dpi", 150))
        assert_rejected(lambda d: d["calibration"].__setitem__("hidden_crimson_pixel_count", 2048.0))

        # Strict JSON type checking (bool-for-int, int-for-bool, float-for-int)
        assert_rejected(lambda d: d["summary"].__setitem__("all_scenarios_match_expected", 1))
        assert_rejected(lambda d: d["summary"].__setitem__("clean_control_zero_false_positives", 1))
        assert_rejected(lambda d: d["summary"].__setitem__("total_scenarios", 14.0))
        assert_rejected(lambda d: d["summary"].__setitem__("leak_gs_pdfimage24_surviving_count", False))
        assert_rejected(lambda d: d["summary"]["group_counts"].__setitem__("controls", 2.0))

        # Scenario ordering, SHA-256, and stage invariant tampering
        assert_rejected(lambda d: d["scenarios"].reverse())
        assert_rejected(lambda d: d["scenarios"][0].__setitem__("source_sha256", "0" * 64))
        assert_rejected(lambda d: d["scenarios"][0].__setitem__("notes", "tampered"))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["source"].__setitem__("output_bytes", 9999))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["qpdf"].__setitem__("cli_rc", 1))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["qpdf"].__setitem__("extra_key", 0))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["qpdf"].__setitem__("output_bytes", True))
        assert_rejected(lambda d: d["scenarios"][0]["stages"]["qpdf"].__setitem__("non_white_render_pixels", 9999999))
        assert_rejected(
            lambda d: (
                d["scenarios"][4]["stages"]["source"].__setitem__("pdfimages_count", 0),
                d["scenarios"][4]["stages"]["source"].__setitem__("pdfimages_crimson_pixels", 2048),
            )
        )
        assert_rejected(
            lambda d: d["scenarios"][4]["stages"]["qpdf"].__setitem__("any_leak_present", False)
        )

        # Markdown drift
        assert_rejected(lambda d: None, mutate_md=lambda m: m + "\ntampered\n")

    def test_cli_flags_and_check_mode(self) -> None:
        self.assertEqual(p9.main(["--check", "--no-write"]), 2)
        self.assertEqual(p9.main(["--check"]), 0)

    def test_live_study_matches_expected_outcomes_and_invariants(self) -> None:
        required = ("qpdf", "gs", "pdfimages", "pdftoppm", "pdftotext")
        if any(shutil.which(b) is None for b in required):
            self.skipTest("Local PDF CLIs (qpdf, gs, pdfimages, pdftoppm, pdftotext) not all installed.")
        live = p9.run_study()
        s = live["summary"]
        self.assertEqual(s, p9.compute_summary(live["scenarios"]))
        self.assertTrue(s["all_scenarios_match_expected"])
        self.assertEqual(s["expected_outcome_matches"], 14)
        self.assertTrue(s["clean_control_zero_false_positives"])
        self.assertTrue(s["positive_visual_control_detected_all_stages"])
        self.assertEqual(s["leak_scenarios_zero_visible_crimson_all_stages"], 12)
        self.assertEqual(s["leak_qpdf_surviving_count"], 12)
        self.assertEqual(s["leak_gs_pdfwrite_default_surviving_count"], 10)
        self.assertEqual(s["leak_gs_pdfwrite_reencode_jpeg_surviving_count"], 9)
        self.assertEqual(s["leak_gs_pdfimage24_surviving_count"], 0)
        self.assertEqual(s["jpeg_meta_qpdf_leaking_count"], 2)
        self.assertEqual(s["jpeg_meta_gs_pdfwrite_default_leaking_count"], 2)
        self.assertEqual(s["jpeg_meta_gs_pdfwrite_reencode_jpeg_leaking_count"], 0)
        self.assertEqual(s["jpeg_meta_gs_pdfimage24_leaking_count"], 0)
        self.assertEqual(s["hidden_pixel_qpdf_surviving_count"], 10)
        self.assertEqual(s["hidden_pixel_gs_pdfwrite_default_surviving_count"], 9)
        self.assertEqual(s["hidden_pixel_gs_pdfwrite_reencode_jpeg_surviving_count"], 9)
        self.assertEqual(s["hidden_pixel_gs_pdfimage24_surviving_count"], 0)
        self.assertEqual(s["pdfimages_blindspot_source_missed_by_pdfimages_count"], 2)
        self.assertEqual(s["pdfimages_blindspot_gs_pdfwrite_still_surviving_count"], 1)
        self.assertEqual(s["vector_text_preserved_qpdf_count"], 14)
        self.assertEqual(s["vector_text_preserved_gs_pdfwrite_default_count"], 14)
        self.assertEqual(s["vector_text_preserved_gs_pdfwrite_reencode_jpeg_count"], 14)
        self.assertEqual(s["vector_text_preserved_gs_pdfimage24_count"], 0)

        rendered_md = p9.render_markdown_report(live)
        self.assertNotIn("| `FAIL` |", rendered_md)
        self.assertIn("**14/14** (`PASS`)", rendered_md)

        # Round-trip live artifacts through strict verify_committed_artifacts in a temp dir
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            jp = td_p / "live.json"
            mp = td_p / "LIVE.md"
            jp.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
            mp.write_text(rendered_md, encoding="utf-8")
            p9.verify_committed_artifacts(jp, mp)


if __name__ == "__main__":
    unittest.main()
