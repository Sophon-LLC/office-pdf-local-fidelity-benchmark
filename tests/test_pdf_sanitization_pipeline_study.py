#!/usr/bin/env python3
"""Unit & live-E2E test suite for Phase 4 PDF Sanitization Pipeline Survival Study."""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_pdf_sanitization_pipeline_study as p4  # noqa: E402


class PdfSanitizationPipelineStudyTests(unittest.TestCase):
    def test_deterministic_pdf_blobs_and_baseline_canary_prechecks(self):
        first = p4.build_study_pdf_blobs()
        second = p4.build_study_pdf_blobs()

        self.assertEqual(frozenset(first.keys()), p4.EXPECTED_FIXTURE_IDS)
        self.assertEqual(len(first), p4.EXPECTED_TOTAL_FIXTURES)
        self.assertEqual(
            {k: p4._sha256_bytes(v) for k, v in first.items()},
            {k: p4._sha256_bytes(v) for k, v in second.items()},
        )
        self.assertEqual(len(set(first.values())), p4.EXPECTED_TOTAL_FIXTURES)
        for fid, _group, _cls, canary, _vis, expect_leak, _desc in p4.FIXTURE_SPECS:
            blob = first[fid]
            self.assertTrue(blob.startswith(b"%PDF-1.7\n"), fid)
            self.assertEqual(p4._canary_in_bytes(blob, canary), expect_leak, fid)

    def test_committed_artifacts_match_check_and_renderer(self):
        committed = p4.verify_committed_artifacts()
        s = committed["summary"]
        pipes = committed["pipelines"]

        self.assertEqual(committed["schema_version"], p4.SCHEMA_VERSION)
        self.assertEqual(committed["study"], p4.STUDY_NAME)
        self.assertTrue(s["verification_passed"])
        self.assertTrue(s["ids_exact"])
        self.assertTrue(s["invariants_ok"])
        self.assertEqual(s["total_fixtures"], 13)
        self.assertEqual(s["threat_fixtures"], 12)
        self.assertEqual(s["benign_controls"], 1)
        self.assertEqual(s["pipeline_count"], 4)
        self.assertEqual(s["total_pipeline_runs"], 52)
        self.assertEqual(s["baseline_threats_detected"], 12)
        self.assertEqual(s["baseline_controls_clean"], 1)
        self.assertEqual(s["fixtures_passed_count"], 13)

        # R1 P1-2: P4-PDF-INCREMENTAL-HIST baseline must record both raw_pdf AND qdf_expanded (--preserve-unreferenced)
        incr_baseline = committed["fixtures"][0]["baseline"]
        self.assertEqual(incr_baseline["detection_channels"], ["qdf_expanded", "raw_pdf"])

        self.assertEqual(pipes["qpdf_rewrite"]["threats_purged"], 1)
        self.assertEqual(pipes["gs_pdfwrite_default"]["threats_purged"], 4)
        self.assertEqual(pipes["gs_pdfwrite_hardened"]["threats_purged"], 7)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["threats_purged"], 12)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["searchable_count"], 0)
        self.assertEqual(p4.main(["--check"]), 0)

    def test_forensic_detectors_handle_flate_orphans_tj_kerning_hex_escapes_and_non_canary_tags(self):
        # 1. R1 P1-3: Kerning-split TJ array, 8-bit ASCII <hex>, line-wrapped UTF-16BE <hex>, and octal escapes
        tj_bytes = b"BT /F1 12 Tf T*[(SYN)-250(TH-P4-OVERLAY-08)]TJ ET"
        self.assertTrue(p4._canary_in_bytes(tj_bytes, "SYNTH-P4-OVERLAY-08"))

        hex8 = "SYNTH-P4-HEX-88".encode("utf-8").hex()
        wrapped_hex8 = f"<{hex8[:10]}\n{hex8[10:]}>".encode("ascii")
        self.assertTrue(p4._canary_in_bytes(wrapped_hex8, "SYNTH-P4-HEX-88"))

        hex16 = "SYNTH-P4-U16-99".encode("utf-16-be").hex()
        wrapped_hex16 = f"<FEFF{hex16[:12]}\n{hex16[12:]}>".encode("ascii")
        self.assertTrue(p4._canary_in_bytes(wrapped_hex16, "SYNTH-P4-U16-99"))

        # Octal-escaped 'S' (\123) + line continuation inside literal string
        octal_lit = b"(\\123YNTH-\\\nP4-OCT-77)"
        self.assertTrue(p4._canary_in_bytes(octal_lit, "SYNTH-P4-OCT-77"))

        # R2 P1-2: Balanced nested parens inside /JS literal, compact <</Author<hex>>>, BOM-less UTF-16BE CIDFont,
        # and comment with unmatched '(' between /Kids [ and [(SYN) -250 (TH-...)] TJ
        nested_js = rb'<< /S /JavaScript /JS (function() { return "\123YNTH-P4-JS-11"; }) >>'
        self.assertTrue(p4._canary_in_bytes(nested_js, "SYNTH-P4-JS-11"))

        compact_hex_dict = b"<</Author<53594E5448\n2D50342D494E464F2D3033>>>"
        self.assertTrue(p4._canary_in_bytes(compact_hex_dict, "SYNTH-P4-INFO-03"))

        bomless_u16_tj = (
            b"BT [<"
            + "SYNTH-P4".encode("utf-16-be").hex().encode("ascii")
            + b"> -200 <"
            + "-CID-99".encode("utf-16-be").hex().encode("ascii")
            + b">] TJ ET"
        )
        self.assertTrue(p4._canary_in_bytes(bomless_u16_tj, "SYNTH-P4-CID-99"))

        comment_paren_tj_pdf = p4._build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: p4.BASE_FONT,
                5: p4._stream_obj(b"% benign PDF comment (\nBT /F1 12 Tf 72 680 Td [(SYN) -250 (TH-P4-OVERLAY-08)] TJ ET"),
            },
            1,
        )
        self.assertTrue(p4._canary_in_bytes(comment_paren_tj_pdf, "SYNTH-P4-OVERLAY-08"))

        # Kerning-induced space in pdftotext
        self.assertTrue(p4._canary_in_pdftotext("Public Summary Line\nSYN TH-P4-OVERLAY-08\n", "SYNTH-P4-OVERLAY-08"))
        self.assertFalse(p4._canary_in_pdftotext("Public Summary Line\nNo canary here.\n", "SYNTH-P4-OVERLAY-08"))

        # 2. R1 P1-2 & R2 P1-1: Flate-compressed shadowed incremental revision stream whose Adler-32 ends in 0x0D (\r),
        # preceded by an /Info string containing "stream\n"
        flate_rev1_0d = zlib.compress(b"BT /F1 12 Tf 72 100 Td (SYNTH-P4-FLATE-INCR) Tj ET")
        self.assertEqual(flate_rev1_0d[-1], 0x0D)  # verifies exact 0x0D Adler-32 trailing byte
        shadowed_pdf = p4._build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 3 0 R >>",
                2: b"<< /Title (Live stream\nReport) >>",
                3: b"<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
                4: b"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R >>",
                5: p4.BASE_FONT,
                6: p4._stream_obj(flate_rev1_0d, "/Filter /FlateDecode"),
            },
            1,
            info_obj=2,
            incremental=(
                {
                    6: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Clean Rev 2) Tj ET"),
                },
                1,
                2,
            ),
        )
        self.assertTrue(p4._canary_in_bytes(shadowed_pdf, "SYNTH-P4-FLATE-INCR", scan_flate_streams=True))

        # 3. R1 P1-1 & P1-3 live checks with local qpdf/gs/pdftotext when present
        qpdf_bin = shutil.which("qpdf")
        gs_bin = shutil.which("gs")
        pdftotext_bin = shutil.which("pdftotext")
        if qpdf_bin and gs_bin and pdftotext_bin:
            with tempfile.TemporaryDirectory() as td:
                tdp = Path(td)
                # Non-canary Unicode Tag (U+E0001 + 'en') must NOT trigger false positive for SYNTH-P4-NONE
                en_tag_u16 = "".join(chr(0xE0000 + ord(c)) for c in "\x01en").encode("utf-16-be").hex().upper()
                benign_tag_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(
                            f"BT /F1 12 Tf 72 720 Td (Clean Text) Tj /Span << /ActualText <FEFF002E{en_tag_u16}> >> BDC (.) Tj EMC ET".encode("ascii")
                        ),
                    },
                    1,
                )
                bt_path = tdp / "benign_tag.pdf"
                bt_path.write_bytes(benign_tag_pdf)
                bt_insp = p4._inspect_pdf_file(
                    bt_path,
                    tdp / "benign_tag.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-NONE",
                    visible_text="Clean Text",
                    input_bytes=len(benign_tag_pdf),
                )
                self.assertFalse(bt_insp["canary_detected"])
                self.assertEqual(bt_insp["detection_channels"], [])

                # Kerning-split TJ black-overlay survives gs -sDEVICE=pdfwrite and MUST be caught
                tj_overlay_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(
                            b"BT /F1 12 Tf 72 720 Td (Public Summary Line) Tj ET\n"
                            b"BT /F1 12 Tf 72 680 Td [(SYN) -250 (TH-P4-OVERLAY-08)] TJ ET\n"
                            b"0 0 0 rg 68 672 220 22 re f"
                        ),
                    },
                    1,
                )
                tj_src = tdp / "tj.pdf"
                tj_gs = tdp / "tj_gs.pdf"
                tj_src.write_bytes(tj_overlay_pdf)
                subprocess.run(
                    [gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-dSAFER", "-sDEVICE=pdfwrite", f"-sOutputFile={tj_gs}", str(tj_src)],
                    check=True,
                )
                tj_insp = p4._inspect_pdf_file(
                    tj_gs,
                    tdp / "tj_gs.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-OVERLAY-08",
                    visible_text="Public Summary Line",
                    input_bytes=len(tj_overlay_pdf),
                )
                self.assertTrue(tj_insp["canary_detected"])
                self.assertIn("pdftotext", tj_insp["detection_channels"])
                self.assertIn("qdf_expanded", tj_insp["detection_channels"])

                # R3 P1-1 (A): Binary /Subtype /Image XObjects containing 0x28 '(' and 0x29 ')' bracketing
                # an orphaned incremental Rev-1 kerning-split TJ canary must NOT hide the canary!
                im1 = p4._stream_obj(
                    b"\x28\x80\x80" * 10,
                    "/Type /XObject /Subtype /Image /Width 10 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8",
                )
                im2 = p4._stream_obj(
                    b"\x29\x80\x80" * 10,
                    "/Type /XObject /Subtype /Image /Width 10 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8",
                )
                bracketed_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: (
                            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                            b"/Resources << /Font << /F1 4 0 R >> /XObject << /Im1 5 0 R /Im2 7 0 R >> >> "
                            b"/Contents 6 0 R >>"
                        ),
                        4: p4.BASE_FONT,
                        5: im1,
                        6: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET"),
                        7: im2,
                    },
                    1,
                    incremental=(
                        {
                            3: (
                                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                                b"/Resources << /Font << /F1 4 0 R >> /XObject << /Im1 5 0 R /Im2 7 0 R >> >> "
                                b"/Contents 8 0 R >>"
                            ),
                            8: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        },
                        1,
                        None,
                    ),
                )
                br_path = tdp / "bracketed.pdf"
                br_path.write_bytes(bracketed_pdf)
                br_insp = p4._inspect_pdf_file(
                    br_path,
                    tdp / "bracketed.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(bracketed_pdf),
                )
                self.assertTrue(br_insp["canary_detected"])
                self.assertIn("raw_pdf", br_insp["detection_channels"])
                self.assertIn("qdf_expanded", br_insp["detection_channels"])

                # R3 P1-1 (B): O(N) worst-case performance on pathological 0x28 buffers and #282833 dark-banner raster PDF
                t0 = time.monotonic()
                self.assertFalse(p4._canary_in_bytes(b"\x28\x80\x80" * 50_000, "SYNTH-P4-NONE"))
                self.assertLess(time.monotonic() - t0, 0.5)

                dark_banner_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(
                            b"0.1569 0.1569 0.20 rg 72 650 120 35 re f\n"
                            b"0 0 0 rg BT /F1 12 Tf 72 720 Td (Dark Banner Raster Check) Tj ET"
                        ),
                    },
                    1,
                )
                db_src = tdp / "dark_banner.pdf"
                db_raster = tdp / "dark_banner_raster.pdf"
                db_src.write_bytes(dark_banner_pdf)
                subprocess.run(
                    [
                        gs_bin,
                        "-q",
                        "-dNOPAUSE",
                        "-dBATCH",
                        "-dSAFER",
                        "-dUseCropBox",
                        "-r150",
                        "-sDEVICE=pdfimage24",
                        f"-sOutputFile={db_raster}",
                        str(db_src),
                    ],
                    check=True,
                )
                t1 = time.monotonic()
                db_insp = p4._inspect_pdf_file(
                    db_raster,
                    tdp / "dark_banner_raster.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-NONE",
                    visible_text="Dark Banner Raster Check",
                    input_bytes=len(dark_banner_pdf),
                )
                self.assertLess(time.monotonic() - t1, 2.0)
                self.assertTrue(db_insp["qpdf_valid"])
                self.assertFalse(db_insp["canary_detected"])

                # R4 P1-2 & P2-1: O(N) performance on backslash-escaped open parens `\\(` * 50_000
                t2 = time.monotonic()
                self.assertFalse(p4._canary_in_bytes(b"\\(" * 50_000, "SYNTH-P4-NONE"))
                self.assertLess(time.monotonic() - t2, 0.5)

                # R4 P1-1 & P1-2: 150-DPI #5C2833 (RGB 0x5C 0x28 0x33 = `\(`) image with nested /DecodeParms dict
                plum_pixels = zlib.compress(b"\x5c\x28\x33" * (100 * 100))
                plum_img_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: (
                            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                            b"/Resources << /Font << /F1 4 0 R >> /XObject << /Im1 5 0 R >> >> /Contents 6 0 R >>"
                        ),
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(
                            plum_pixels,
                            "/Type /XObject /Subtype /Image /Width 100 /Height 100 /ColorSpace /DeviceRGB "
                            "/BitsPerComponent 8 /Filter /FlateDecode "
                            "/DecodeParms << /Predictor 1 /Colors 3 /Columns 100 >>",
                        ),
                        6: p4._stream_obj(b"q 100 0 0 100 72 600 cm /Im1 Do Q\nBT /F1 12 Tf 72 500 Td (Plum Check) Tj ET"),
                    },
                    1,
                )
                plum_path = tdp / "plum.pdf"
                plum_path.write_bytes(plum_img_pdf)
                t3 = time.monotonic()
                plum_insp = p4._inspect_pdf_file(
                    plum_path,
                    tdp / "plum.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-NONE",
                    visible_text="Plum Check",
                    input_bytes=len(plum_img_pdf),
                )
                self.assertLess(time.monotonic() - t3, 2.0)
                self.assertTrue(plum_insp["qpdf_valid"])
                self.assertFalse(plum_insp["canary_detected"])

                # R4 P1-1 Repro 1: /Title (See >> stream\nAttachment) + inner `endstream` inside Flate /EmbeddedFile
                inner_attachment = (
                    b"Attached snippet:\nendstream\n"
                    b"<< /Subtype /Image >>\nstream\n"
                    b"BT [(SYN) -250 (TH-P4-ATTACH-04)] TJ ET\n"
                )
                dual_blind_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(secret.pdf) 6 0 R] >> >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Attachment Host Document) Tj ET"),
                        6: b"<< /Type /Filespec /F (secret.pdf) /UF (secret.pdf) /EF << /F 8 0 R >> >>",
                        7: b"<< /Title (See >> stream\nAttachment) >>",
                        8: p4._stream_obj(zlib.compress(inner_attachment), "/Type /EmbeddedFile /Filter /FlateDecode"),
                    },
                    1,
                    info_obj=7,
                )
                dual_path = tdp / "dual_blind.pdf"
                dual_path.write_bytes(dual_blind_pdf)
                dual_insp = p4._inspect_pdf_file(
                    dual_path,
                    tdp / "dual_blind.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ATTACH-04",
                    visible_text="Attachment Host Document",
                    input_bytes=len(dual_blind_pdf),
                )
                self.assertTrue(dual_insp["qpdf_valid"])
                self.assertEqual(dual_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R4 P1-1 Repro 2: Stream-dict string spoofing `/Note (/Subtype /Image)` on orphaned Rev-1 TJ stream
                spoof_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(
                            b"BT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET",
                            "/Note (/Subtype /Image)",
                        ),
                    },
                    1,
                    incremental=(
                        {
                            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
                            6: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        },
                        1,
                        None,
                    ),
                )
                spoof_path = tdp / "spoof.pdf"
                spoof_path.write_bytes(spoof_pdf)
                spoof_insp = p4._inspect_pdf_file(
                    spoof_path,
                    tdp / "spoof.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(spoof_pdf),
                )
                self.assertTrue(spoof_insp["qpdf_valid"])
                self.assertEqual(spoof_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R5 P1-1: Balanced literal strings after any unmatched `(` (0x28) must still be extracted
                self.assertEqual(p4._extract_tj_and_string_bytes(b"((hello)"), [b"hello"])
                self.assertEqual(p4._extract_tj_and_string_bytes(b"((((a)(b)"), [b"a", b"b"])
                self.assertTrue(p4._canary_in_bytes(b"( (\\123YNTH-P4-OCT-77)", "SYNTH-P4-OCT-77"))
                self.assertTrue(
                    p4._canary_in_bytes(b"( [(SYN) -250 (TH-P4-OVERLAY-08)] TJ", "SYNTH-P4-OVERLAY-08")
                )

                # R5 P1-1 fuzz oracle + O(N) worst-case runtime check across adversarial paren shapes
                import random as _random

                rng = _random.Random(20261231)

                def _naive_literal_close(buf: bytes, start: int) -> int | None:
                    if start >= len(buf) or buf[start] != 0x28:
                        return None
                    d = 1
                    k = start + 1
                    while k < len(buf) and d > 0:
                        c = buf[k]
                        if c == 0x5C and k + 1 < len(buf):
                            k += 3 if (buf[k + 1] == 0x0D and k + 2 < len(buf) and buf[k + 2] == 0x0A) else 2
                            continue
                        if c == 0x28:
                            d += 1
                        elif c == 0x29:
                            d -= 1
                        k += 1
                    return k if d == 0 else None

                alphabet = [b"(", b")", b"\\", b"\r", b"\n", b"a"]
                for _ in range(1000):
                    sample = b"".join(rng.choices(alphabet, k=rng.randint(1, 24)))
                    memo: dict[int, int] = {}
                    for idx in range(len(sample)):
                        if sample[idx] == 0x28:
                            self.assertEqual(
                                p4._find_literal_close(sample, idx, memo),
                                _naive_literal_close(sample, idx),
                                f"Mismatch at idx={idx} on sample={sample!r}",
                            )

                for pat_name, pat_buf in (
                    ("open_100k", b"(" * 100_000),
                    ("balanced_unmatched_35k", b"(()" * 35_000),
                    ("prefix_unmatched_90k", b"(" * 60_000 + b")" * 30_000),
                ):
                    t_pat = time.monotonic()
                    self.assertFalse(p4._canary_in_bytes(pat_buf, "SYNTH-P4-NOT-THERE"))
                    self.assertLess(
                        time.monotonic() - t_pat,
                        0.5,
                        f"Worst-case literal scan {pat_name} exceeded linear budget",
                    )

                # R5 P1-1 E2E: ISO 32000-1 §8.9.7 inline image with raw 0x28 pixel before kerning-split TJ in Rev-1 stream
                inline_img_rev1 = zlib.compress(
                    b"q 2 0 0 1 72 600 cm BI /W 2 /H 1 /BPC 8 /CS /G ID\n\x28\x80\nEI Q\n"
                    b"BT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET"
                )
                inline_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: f"<< /Length {len(inline_img_rev1)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                        + inline_img_rev1
                        + b"\nendstream",
                    },
                    1,
                )
                inline_path = tdp / "inline_img_rev1.pdf"
                inline_path.write_bytes(inline_pdf)
                inline_insp = p4._inspect_pdf_file(
                    inline_path,
                    tdp / "inline_img_rev1.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(inline_pdf),
                )
                self.assertTrue(inline_insp["qpdf_valid"])
                self.assertTrue(inline_insp["canary_detected"])
                self.assertEqual(inline_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R5 P1-2 (a): `/EmbeddedFiles` omitting optional `/Type /EmbeddedFile` with `/Subtype /OpenType`
                ef_payload = zlib.compress(b"BT [(SYN) -200 (TH-P4-ATTACH-04)] TJ ET")
                ef_opentype_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(font.otf) 6 0 R] >> >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: b"<< /Type /Filespec /F (font.otf) /EF << /F 7 0 R >> >>",
                        7: f"<< /Subtype /OpenType /Length {len(ef_payload)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                        + ef_payload
                        + b"\nendstream",
                    },
                    1,
                )
                ef_path = tdp / "ef_opentype.pdf"
                ef_path.write_bytes(ef_opentype_pdf)
                ef_insp = p4._inspect_pdf_file(
                    ef_path,
                    tdp / "ef_opentype.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ATTACH-04",
                    visible_text="Public Final Report",
                    input_bytes=len(ef_opentype_pdf),
                )
                self.assertTrue(ef_insp["qpdf_valid"])
                self.assertEqual(ef_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R5 P1-2 (b): `/OpenAction /JS` stream spoofing full `/Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8`
                js_payload = zlib.compress(b"app.alert('\\123YNTH-P4-JS-11');")
                js_spoof_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS 6 0 R >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: (
                            f"<< /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /Length {len(js_payload)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                            + js_payload
                            + b"\nendstream"
                        ),
                    },
                    1,
                )
                js_path = tdp / "js_spoof.pdf"
                js_path.write_bytes(js_spoof_pdf)
                js_insp = p4._inspect_pdf_file(
                    js_path,
                    tdp / "js_spoof.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-JS-11",
                    visible_text="Public Final Report",
                    input_bytes=len(js_spoof_pdf),
                )
                self.assertTrue(js_insp["qpdf_valid"])
                self.assertEqual(js_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R5 P1-2 (c): Orphaned Rev-1 `/Contents` stream carrying bare `/Subtype /Image` (no Width/Height/BPC)
                bare_img_rev1 = zlib.compress(b"BT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET")
                bare_img_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: f"<< /Subtype /Image /Length {len(bare_img_rev1)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                        + bare_img_rev1
                        + b"\nendstream",
                    },
                    1,
                )
                bare_img_path = tdp / "bare_img_rev1.pdf"
                bare_img_path.write_bytes(bare_img_pdf)
                bare_img_insp = p4._inspect_pdf_file(
                    bare_img_path,
                    tdp / "bare_img_rev1.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(bare_img_pdf),
                )
                self.assertTrue(bare_img_insp["qpdf_valid"])
                self.assertEqual(bare_img_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R5 P1-2 (d): Plain ASCII canary compressed inside a valid `/Subtype /Image` Flate stream still caught by `raw_pdf`
                img_plain_flate = zlib.compress(b"\x00\x11\x22SYNTH-P4-ATTACH-04\x33\x44")
                img_plain_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: (
                            f"<< /Type /XObject /Subtype /Image /Width 2 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Length {len(img_plain_flate)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                            + img_plain_flate
                            + b"\nendstream"
                        ),
                    },
                    1,
                )
                self.assertTrue(p4._canary_in_bytes(img_plain_pdf, "SYNTH-P4-ATTACH-04"))

                # R5 P2-1: Comment between `>>` and `stream` + same-line/commented indirect `/Length` + `\rendstream\x00`
                raw_img_bytes = b"\x28\x3c\x3c\x28\x28\x28"
                flate_with_inner_es = zlib.compress(b"BT [(SYN) -200 (TH-P4-INCR-01)] TJ ET")
                uncomp_with_inner_es = b"% endstream\nBT [(SYN) -200 (TH-P4-INCR-01)] TJ ET"
                comment_stream_pdf = (
                    b"%PDF-1.7\n"
                    b"1 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 1 /BitsPerComponent 8 /Length "
                    + str(len(raw_img_bytes)).encode("ascii")
                    + b" >> % im1 comment\nstream\n"
                    + raw_img_bytes
                    + b"\rendstream\x00"
                    + b"2 0 obj << /Length 3 0 R >> % rev1 comment\nstream\n"
                    + uncomp_with_inner_es
                    + b"\rendstream\x00endobj "
                    + f"3 0 obj % len\n{len(uncomp_with_inner_es)}\nendobj\n".encode("ascii")
                )
                self.assertTrue(p4._canary_in_bytes(comment_stream_pdf, "SYNTH-P4-INCR-01"))
                self.assertTrue(p4._canary_in_bytes(b"1 0 obj << /Length " + str(len(flate_with_inner_es)).encode("ascii") + b" /Filter /FlateDecode >> % c\nstream\n" + flate_with_inner_es + b"\rendstream]", "SYNTH-P4-INCR-01"))

                # R6 P1-1 (a): Zero ReDoS on `%` comment banners/lines & repeated `obj` runs
                for redos_name, redos_buf in (
                    ("pct_banner_50k", b"1 " + b"%" * 50_000 + b"X"),
                    ("pct_lines_5k", b"% 1\n" * 5_000 + b"X"),
                    ("digits_20k", b"1 " * 20_000 + b"X"),
                    ("pct_obj_200kb", b"% " + b"obj " * 50_000),
                    ("x_obj_300kb", (b"X " * 50_000) + (b"obj " * 50_000)),
                ):
                    t_rd = time.monotonic()
                    self.assertFalse(p4._canary_in_bytes(redos_buf, "SYNTH-P4-NOT-THERE"))
                    self.assertLess(time.monotonic() - t_rd, 0.5, f"ReDoS check {redos_name} exceeded linear budget")

                # R6 P1-1 (b): Indirect `/Length` string-spoofing stream-swallowing bypass (`qpdf --check` valid)
                big_img_pixels = zlib.compress(b"\x5c\x28\x33" * 2000)
                swallow_rev1 = zlib.compress(b"BT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET")
                # Build PDF where Obj 5 is a >4KB image with `/Length 6 0 R`, Obj 7 is orphaned Rev-1 Flate stream,
                # and Info `/Title` contains `(Report 6 0 obj <span_to_obj7_endstream> endobj)`
                base_swallow_objs = {
                    1: b"<< /Type /Catalog /Pages 2 0 R >>",
                    2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 8 0 R >>",
                    4: p4.BASE_FONT,
                    5: (
                        b"<< /Type /XObject /Subtype /Image /Width 50 /Height 40 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Length 6 0 R /Filter /FlateDecode >>\nstream\n"
                        + big_img_pixels
                        + b"\nendstream"
                    ),
                    6: str(len(big_img_pixels)).encode("ascii"),
                    7: f"<< /Length {len(swallow_rev1)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                    + swallow_rev1
                    + b"\nendstream",
                    8: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                    9: b"<< /Title (placeholder) >>",
                }
                probe_swallow = p4._build_pdf(base_swallow_objs, 1, info_obj=9)
                im_stream_start = probe_swallow.index(b"stream\n", probe_swallow.index(b"5 0 obj")) + len(b"stream\n")
                obj7_endstream = probe_swallow.index(b"\nendstream", probe_swallow.index(b"7 0 obj"))
                forged_span = obj7_endstream - im_stream_start
                base_swallow_objs[9] = f"<< /Title (Report 6 0 obj {forged_span} endobj) >>".encode("ascii")
                swallow_pdf = p4._build_pdf(base_swallow_objs, 1, info_obj=9)
                swallow_path = tdp / "swallow.pdf"
                swallow_path.write_bytes(swallow_pdf)
                swallow_insp = p4._inspect_pdf_file(
                    swallow_path,
                    tdp / "swallow.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(swallow_pdf),
                )
                self.assertTrue(swallow_insp["qpdf_valid"])
                self.assertEqual(swallow_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R6 P1-2 (a): `/Type /XRef /Subtype /Form /Size 1 /W [1 2 1]` spoofing on `/AP /R` rollover stream
                xref_ap_payload = zlib.compress(
                    b"% " + b"A" * 5000 + b"\nBT /F1 12 Tf 0 0 Td [(SYN) -250 (TH-P4-ANNOT-05)] TJ ET"
                )
                xref_ap_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: b"<< /Type /Annot /Subtype /Stamp /Rect [72 640 272 665] /AP << /N 7 0 R /R 8 0 R >> >>",
                        7: p4._stream_obj(b"q Q", "/Type /XObject /Subtype /Form /BBox [0 0 200 25]"),
                        8: (
                            f"<< /Type /XRef /Subtype /Form /BBox [0 0 200 25] /Resources << /Font << /F1 4 0 R >> >> /Size 1 /W [1 2 1] /Filter /FlateDecode /Length {len(xref_ap_payload)} >>\nstream\n".encode("ascii")
                            + xref_ap_payload
                            + b"\nendstream"
                        ),
                    },
                    1,
                )
                xref_ap_path = tdp / "xref_ap.pdf"
                xref_ap_path.write_bytes(xref_ap_pdf)
                xref_ap_insp = p4._inspect_pdf_file(
                    xref_ap_path,
                    tdp / "xref_ap.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ANNOT-05",
                    visible_text="Public Final Report",
                    input_bytes=len(xref_ap_pdf),
                )
                self.assertTrue(xref_ap_insp["qpdf_valid"])
                self.assertTrue(xref_ap_insp["canary_detected"])
                self.assertIn("raw_pdf", xref_ap_insp["detection_channels"])

                # R6 P1-2 (b): `/Type /ObjStm` protection after `qpdf_rewrite` on >4KB `/OpenAction /JS` spoofing `/Subtype /Image`
                big_js_payload = zlib.compress(b"// " + b"x" * 5000 + b"\napp.alert('\\123YNTH-P4-JS-11');")
                objstm_js_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS 6 0 R >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: (
                            f"<< /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /Length {len(big_js_payload)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                            + big_js_payload
                            + b"\nendstream"
                        ),
                    },
                    1,
                )
                objstm_in = tdp / "objstm_js_in.pdf"
                objstm_out = tdp / "objstm_js_out.pdf"
                objstm_in.write_bytes(objstm_js_pdf)
                import subprocess as _subprocess

                rc_rw = _subprocess.run(
                    [
                        qpdf_bin,
                        "--object-streams=generate",
                        "--recompress-flate",
                        "--remove-unreferenced-resources=yes",
                        str(objstm_in),
                        str(objstm_out),
                    ],
                    capture_output=True,
                    check=False,
                ).returncode
                self.assertEqual(rc_rw, 0)
                self.assertIn(b"/ObjStm", objstm_out.read_bytes())
                objstm_insp = p4._inspect_pdf_file(
                    objstm_out,
                    tdp / "objstm_js_out.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-JS-11",
                    visible_text="Public Final Report",
                    input_bytes=len(objstm_js_pdf),
                )
                self.assertTrue(objstm_insp["qpdf_valid"])
                self.assertEqual(objstm_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R6 P1-2 (c): Small (<4KB) unreferenced orphaned stream spoofing full `/Subtype /Image` is still tokenized
                tiny_spoof_flate = zlib.compress(b"BT [(SYN) -250 (TH-P4-INCR-01)] TJ ET")
                tiny_spoof_pdf = (
                    b"%PDF-1.7\n1 0 obj << /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /Filter /FlateDecode /Length "
                    + str(len(tiny_spoof_flate)).encode("ascii")
                    + b" >>\nstream\n"
                    + tiny_spoof_flate
                    + b"\nendstream\nendobj\n"
                )
                self.assertTrue(p4._canary_in_bytes(tiny_spoof_pdf, "SYNTH-P4-INCR-01"))

                # R6 P2-1: Uncompressed stream declaring fake `/Filter /FlateDecode` still runs `_tokens_match_canary`
                fake_flate_raw = b"BT [(SYN) -250 (TH-P4-INCR-01)] TJ ET"
                fake_flate_pdf = (
                    b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length "
                    + str(len(fake_flate_raw)).encode("ascii")
                    + b" >>\nstream\n"
                    + fake_flate_raw
                    + b"\nendstream\nendobj\n"
                )
                self.assertTrue(p4._canary_in_bytes(fake_flate_pdf, "SYNTH-P4-INCR-01"))

                # R7 P1-1 (a): Forward indirect `/Length` stream-breakout on `/OpenAction /JavaScript`
                js_prefix = b"% pad1234\n"  # 10 bytes
                js_inner_body = b"% " + b"A" * 5000 + b'\napp.alert("\\123YNTH-P4-JS-11");\n'
                js_breakout_payload = (
                    js_prefix
                    + b"endstream\n7 0 obj 10 endobj\n8 0 obj 10 endobj\n"
                    + f"<< /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /Length {len(js_inner_body)} >>\nstream\n".encode("ascii")
                    + js_inner_body
                    + b"\nendstream"
                )
                js_breakout_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS 6 0 R >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: b"<< /Length 7 0 R >>\nstream\n" + js_breakout_payload + b"\nendstream",
                        7: str(len(js_breakout_payload)).encode("ascii"),
                    },
                    1,
                )
                js_bo_path = tdp / "js_breakout.pdf"
                js_bo_path.write_bytes(js_breakout_pdf)
                js_bo_insp = p4._inspect_pdf_file(
                    js_bo_path,
                    tdp / "js_breakout.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-JS-11",
                    visible_text="Public Final Report",
                    input_bytes=len(js_breakout_pdf),
                )
                self.assertTrue(js_bo_insp["qpdf_valid"])
                self.assertTrue(js_bo_insp["qdf_valid"])
                self.assertEqual(js_bo_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R7 P1-1 (b): Forward indirect `/Length` stored-block Flate (level=0) `/EmbeddedFile` stream-breakout
                ef_inner_body = b"% " + b"B" * 5000 + b"\nBT [(SYN) -200 (TH-P4-ATTACH-04)] TJ ET\n"
                ef_raw_text = (
                    b"% pad\n"
                    + b"endstream\n8 0 obj 10 endobj\n9 0 obj 10 endobj\n"
                    + f"<< /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /Length {len(ef_inner_body)} >>\nstream\n".encode("ascii")
                    + ef_inner_body
                    + b"\nendstream"
                )
                co = zlib.compressobj(level=0)
                ef_stored_flate = co.compress(ef_raw_text) + co.flush()
                ef_bo_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(breakout.txt) 6 0 R] >> >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: b"<< /Type /Filespec /F (breakout.txt) /EF << /F 7 0 R >> >>",
                        7: b"<< /Type /EmbeddedFile /Subtype /text#2Fplain /Filter /FlateDecode /Length 8 0 R >>\nstream\n"
                        + ef_stored_flate
                        + b"\nendstream",
                        8: str(len(ef_stored_flate)).encode("ascii"),
                    },
                    1,
                )
                ef_bo_path = tdp / "ef_breakout.pdf"
                ef_bo_path.write_bytes(ef_bo_pdf)
                ef_bo_insp = p4._inspect_pdf_file(
                    ef_bo_path,
                    tdp / "ef_breakout.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ATTACH-04",
                    visible_text="Public Final Report",
                    input_bytes=len(ef_bo_pdf),
                )
                self.assertTrue(ef_bo_insp["qpdf_valid"])
                self.assertTrue(ef_bo_insp["qdf_valid"])
                self.assertEqual(ef_bo_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R7 P1-1 (c): `/Type /ObjStm`-packed `/Length` (with `%` comment in ObjStm header)
                objstm_len_hdr = b"8 % comment\n0 "
                objstm_len_body = str(len(ef_stored_flate)).encode("ascii")
                objstm_len_raw = zlib.compress(objstm_len_hdr + objstm_len_body)
                objstm_len_pdf = (
                    b"%PDF-1.7\n"
                    b"7 0 obj << /Type /EmbeddedFile /Filter /FlateDecode /Length 8 0 R >>\nstream\n"
                    + ef_stored_flate
                    + b"\nendstream\nendobj\n"
                    + f"10 0 obj << /Type /ObjStm /N 1 /First {len(objstm_len_hdr)} /Filter /FlateDecode /Length {len(objstm_len_raw)} >>\nstream\n".encode("ascii")
                    + objstm_len_raw
                    + b"\nendstream\nendobj\n"
                )
                self.assertTrue(p4._canary_in_bytes(objstm_len_pdf, "SYNTH-P4-ATTACH-04"))

                # R7 P1-1 (d): Orphaned >4KB incremental Rev-1 `/Contents` carrying spoofed `/Subtype /Image` survives in `qdf_expanded`
                big_rev1_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(
                            b"% " + b"Z" * 5000 + b"\nBT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET",
                            "/Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8",
                        ),
                    },
                    1,
                    incremental=(
                        {
                            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
                            6: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        },
                        1,
                        None,
                    ),
                )
                big_rev1_path = tdp / "big_rev1_spoof.pdf"
                big_rev1_path.write_bytes(big_rev1_pdf)
                big_rev1_insp = p4._inspect_pdf_file(
                    big_rev1_path,
                    tdp / "big_rev1_spoof.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(big_rev1_pdf),
                )
                self.assertTrue(big_rev1_insp["qpdf_valid"])
                self.assertEqual(big_rev1_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R7 P1-2: Repeated `<<>>stream\n` headers with no `endstream` remain strictly O(N) (< 0.5s for 550 KB)
                t_es = time.monotonic()
                self.assertFalse(p4._canary_in_bytes(b"<<>>stream\n" * 50_000, "SYNTH-P4-NONE"))
                self.assertLess(time.monotonic() - t_es, 0.5)

                # R8 P1-1: K=250 decoy `endstream\n7 0 obj <off> endobj\n<</Length 7 0 R>>\nstream\n` valid PDF (< 0.5s)
                decoy_lines = []
                off_acc = 0
                for k_idx in range(250):
                    line = f"endstream\n7 0 obj {off_acc} endobj\n<< /Length 7 0 R >>\nstream\n".encode("ascii")
                    decoy_lines.append(line)
                    off_acc += len(line)
                decoy_stream = b"".join(decoy_lines)
                decoy_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: b"<< /Length 7 0 R >>\nstream\n" + decoy_stream + b"\nendstream",
                        7: str(len(decoy_stream)).encode("ascii"),
                    },
                    1,
                )
                decoy_path = tdp / "decoy_k250.pdf"
                decoy_path.write_bytes(decoy_pdf)
                t_decoy = time.monotonic()
                decoy_insp = p4._inspect_pdf_file(
                    decoy_path,
                    tdp / "decoy_k250.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-NONE",
                    visible_text="Public Final Report",
                    input_bytes=len(decoy_pdf),
                )
                self.assertLess(time.monotonic() - t_decoy, 1.0)
                self.assertTrue(decoy_insp["qpdf_valid"])
                self.assertFalse(decoy_insp["canary_detected"])

                # R8 P1-2 (a): ISO 32000-1 `+N` signed `/Length` + self-ref `/PieceInfo 5 0 R` + stored-block Flate Rev-1 spoof
                plus_inner = b"% " + b"Q" * 5000 + b"\nBT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET\n"
                plus_raw = (
                    b"% pad\nendstream\n8 0 obj 11 endobj\n"
                    + f"98 0 obj << /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /Length {len(plus_inner)} >>\nstream\n".encode("ascii")
                    + plus_inner
                    + b"\nendstream\nendobj\n99 0 obj << /Im 98 0 R >> endobj\n"
                )
                co_plus = zlib.compressobj(level=0)
                plus_flate = co_plus.compress(plus_raw) + co_plus.flush()
                plus_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: (
                            b"<< /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /PieceInfo 5 0 R /Filter /FlateDecode /Length 8 0 R >>\nstream\n"
                            + plus_flate
                            + b"\nendstream"
                        ),
                        8: f"+{len(plus_flate)}".encode("ascii"),
                    },
                    1,
                    incremental=(
                        {
                            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
                            6: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        },
                        1,
                        None,
                    ),
                )
                plus_path = tdp / "plus_len.pdf"
                plus_path.write_bytes(plus_pdf)
                plus_insp = p4._inspect_pdf_file(
                    plus_path,
                    tdp / "plus_len.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(plus_pdf),
                )
                self.assertTrue(plus_insp["qpdf_valid"])
                self.assertTrue(plus_insp["qdf_valid"])
                self.assertEqual(plus_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R8 P1-2 (b): `/AcroForm /XFA` >4KB Flate stream carrying spoofed `/Subtype /Image`
                xfa_flate = zlib.compress(b"<!-- " + b"X" * 5000 + b" --> (\\123YNTH-P4-FORM-06)")
                xfa_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [] /XFA 6 0 R >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: (
                            f"<< /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /Filter /FlateDecode /Length {len(xfa_flate)} >>\nstream\n".encode("ascii")
                            + xfa_flate
                            + b"\nendstream"
                        ),
                    },
                    1,
                )
                xfa_path = tdp / "xfa_spoof.pdf"
                xfa_path.write_bytes(xfa_pdf)
                xfa_insp = p4._inspect_pdf_file(
                    xfa_path,
                    tdp / "xfa_spoof.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-FORM-06",
                    visible_text="Public Final Report",
                    input_bytes=len(xfa_pdf),
                )
                self.assertTrue(xfa_insp["qpdf_valid"])
                self.assertTrue(xfa_insp["qdf_valid"])
                self.assertEqual(xfa_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R8 P1-2 (c): 2-hop `/AP` state subdictionary (`/AP << /N << /Off 7 0 R >> /R 8 0 R >>` -> `8: << /On 9 0 R >>`)
                ap2_flate = zlib.compress(b"% " + b"Y" * 5000 + b"\nBT /F1 12 Tf 0 0 Td [(SYN) -250 (TH-P4-ANNOT-05)] TJ ET")
                ap2_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: b"<< /Type /Annot /Subtype /Widget /Rect [72 640 272 665] /AP << /N << /Off 7 0 R >> /R 8 0 R >> >>",
                        7: p4._stream_obj(b"q Q", "/Type /XObject /Subtype /Form /BBox [0 0 200 25]"),
                        8: b"<< /On 9 0 R >>",
                        9: (
                            f"<< /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /Filter /FlateDecode /Length {len(ap2_flate)} >>\nstream\n".encode("ascii")
                            + ap2_flate
                            + b"\nendstream"
                        ),
                    },
                    1,
                )
                ap2_path = tdp / "ap2_spoof.pdf"
                ap2_path.write_bytes(ap2_pdf)
                ap2_insp = p4._inspect_pdf_file(
                    ap2_path,
                    tdp / "ap2_spoof.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ANNOT-05",
                    visible_text="Public Final Report",
                    input_bytes=len(ap2_pdf),
                )
                self.assertTrue(ap2_insp["qpdf_valid"])
                self.assertTrue(ap2_insp["qdf_valid"])
                self.assertEqual(ap2_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R8 P1-2 (d): Indirect `/Filter 9 0 R` on `/Type /ObjStm` + self-ref `/PieceInfo 6 0 R`
                ind_filt_js = zlib.compress(b"// " + b"W" * 5000 + b"\napp.alert('\\123YNTH-P4-JS-11');")
                ind_filt_objstm_hdr = b"1 0 "
                ind_filt_objstm_body = b"<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS 6 0 R >> >>"
                ind_filt_objstm = zlib.compress(ind_filt_objstm_hdr + ind_filt_objstm_body)
                ind_filt_pdf = (
                    b"%PDF-1.7\n"
                    b"9 0 obj /FlateDecode endobj\n"
                    + f"6 0 obj << /Subtype /Image /Width 100 /Height 100 /BitsPerComponent 8 /PieceInfo 6 0 R /Filter 9 0 R /Length {len(ind_filt_js)} >>\nstream\n".encode("ascii")
                    + ind_filt_js
                    + b"\nendstream\nendobj\n"
                    + f"10 0 obj << /Type /ObjStm /N 1 /First {len(ind_filt_objstm_hdr)} /Filter 9 0 R /Length {len(ind_filt_objstm)} >>\nstream\n".encode("ascii")
                    + ind_filt_objstm
                    + b"\nendstream\nendobj\n"
                )
                self.assertTrue(p4._canary_in_bytes(ind_filt_pdf, "SYNTH-P4-JS-11"))

                # R9 P1-1 (a): Stored-block `failed_probe_budget` starvation decoys inside `/EmbeddedFiles` PDF
                import struct as _struct

                starve_decoys = (b"stream\n\x78\x01\x00" + _struct.pack("<HH", 60000, (~60000) & 0xFFFF)) * 3
                starve_inner_flate = zlib.compress(
                    b"BT /F1 12 Tf 72 720 Td (" + b"A1B2C3D4E5" * 15 + b") Tj [(SYN) -250 (TH-P4-ATTACH-04)] TJ ET",
                    9,
                )
                starve_inner_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(starve_decoys),
                        6: p4._stream_obj(starve_inner_flate, "/Filter /FlateDecode"),
                        7: p4._stream_obj(b"P" * 35000),
                    },
                    1,
                )
                starve_host_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(secret.pdf) 6 0 R] >> >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Attachment Host Document) Tj ET"),
                        6: b"<< /Type /Filespec /F (secret.pdf) /UF (secret.pdf) /EF << /F 7 0 R >> >>",
                        7: p4._stream_obj(zlib.compress(starve_inner_pdf), "/Type /EmbeddedFile /Subtype /application#2Fpdf /Filter /FlateDecode"),
                    },
                    1,
                )
                starve_path = tdp / "starve_host.pdf"
                starve_path.write_bytes(starve_host_pdf)
                starve_insp = p4._inspect_pdf_file(
                    starve_path,
                    tdp / "starve_host.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ATTACH-04",
                    visible_text="Attachment Host Document",
                    input_bytes=len(starve_host_pdf),
                )
                self.assertTrue(starve_insp["qpdf_valid"])
                self.assertTrue(starve_insp["qdf_valid"])
                self.assertEqual(starve_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R9 P1-1 (b): Standard ISO 32000-1 chained `/Filter [/FlateDecode /FlateDecode]` inside `/EmbeddedFiles` PDF
                chained_flate = zlib.compress(
                    zlib.compress(b"BT /F1 12 Tf 72 720 Td [(SYN) -250 (TH-P4-ATTACH-04)] TJ ET")
                )
                chained_inner_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(chained_flate, "/Filter [/FlateDecode /FlateDecode]"),
                    },
                    1,
                )
                chained_host_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(chained.pdf) 6 0 R] >> >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Attachment Host Document) Tj ET"),
                        6: b"<< /Type /Filespec /F (chained.pdf) /UF (chained.pdf) /EF << /F 7 0 R >> >>",
                        7: p4._stream_obj(zlib.compress(chained_inner_pdf), "/Type /EmbeddedFile /Subtype /application#2Fpdf /Filter /FlateDecode"),
                    },
                    1,
                )
                chained_path = tdp / "chained_host.pdf"
                chained_path.write_bytes(chained_host_pdf)
                chained_insp = p4._inspect_pdf_file(
                    chained_path,
                    tdp / "chained_host.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ATTACH-04",
                    visible_text="Attachment Host Document",
                    input_bytes=len(chained_host_pdf),
                )
                self.assertTrue(chained_insp["qpdf_valid"])
                self.assertTrue(chained_insp["qdf_valid"])
                self.assertEqual(chained_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R9 P1-1 (c): 40,000 periodic infinite Fixed-Huffman decoys + trailing real Flate stream (< 0.5s, True)
                real_tail = b"stream\n" + zlib.compress(b"BT [(SYN) -250 (TH-P4-ATTACH-04)] TJ ET") + b"\nendstream"
                huff_decoy_buf = (b"stream\n\x78\x9c\x0a\x67\xd6\x4c" * 40_000) + real_tail
                t_hd = time.monotonic()
                self.assertTrue(p4._canary_in_bytes(huff_decoy_buf, "SYNTH-P4-ATTACH-04"))
                self.assertLess(time.monotonic() - t_hd, 0.5)

                # R9 P1-1 (d): Straddling stored-block Adler-32 stream ending inside next object's Flate header
                next_flate = zlib.compress(b"BT /F1 12 Tf 72 720 Td [(SYN) -250 (TH-P4-ATTACH-04)] TJ ET")
                bridge = b"\nendstream\nendobj\n6 0 obj << /Filter /FlateDecode /Length " + str(len(next_flate)).encode("ascii") + b" >>\nstream\n"
                target_prefix = bridge + next_flate[:10]
                straddle_hdr = b"\x78\x01\x01" + _struct.pack("<HH", len(target_prefix), (~len(target_prefix)) & 0xFFFF)
                straddle_pdf = (
                    b"%PDF-1.7\n5 0 obj << /Length "
                    + str(len(straddle_hdr)).encode("ascii")
                    + b" >>\nstream\n"
                    + straddle_hdr
                    + target_prefix
                    + _struct.pack(">I", zlib.adler32(target_prefix) & 0xFFFFFFFF)
                    + next_flate[14:]
                    + b"\nendstream\nendobj\n"
                )
                # Also verify direct valid `next_flate` right after a valid straddling zlib prefix
                straddle_exact_pdf = (
                    b"%PDF-1.7\n5 0 obj << /Length 7 >>\nstream\n"
                    + straddle_hdr
                    + bridge
                    + next_flate
                    + b"\nendstream\nendobj\n"
                )
                self.assertTrue(p4._canary_in_bytes(straddle_exact_pdf, "SYNTH-P4-ATTACH-04"))
                # Even if a crafted nonce makes 5 0 obj's Adler-32 match bytes inside next_flate, Phase A scans 6 0 obj directly
                self.assertTrue(p4._canary_in_bytes(straddle_pdf.replace(_struct.pack(">I", zlib.adler32(target_prefix) & 0xFFFFFFFF), next_flate[10:14]), "SYNTH-P4-ATTACH-04"))

                # R9 P1-2: Bracketed ISO 32000-1 §8.9.7 inline images (`0x28` before and `0x29` after TJ) inside one stream
                bracket_inline_stream = zlib.compress(
                    b"q 2 0 0 1 72 600 cm BI /W 2 /H 1 /BPC 8 /CS /G ID\n\x28\x80\nEI Q\n"
                    b"BT /F1 12 Tf 72 720 Td [(Public Draft - SYN) -15 (TH-P4-INCR-01)] TJ ET\n"
                    b"q 2 0 0 1 72 580 cm BI /W 2 /H 1 /BPC 8 /CS /G ID\n\x29\x80\nEI Q"
                )
                bracket_inline_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: p4._stream_obj(bracket_inline_stream, "/Filter /FlateDecode"),
                    },
                    1,
                )
                bracket_path = tdp / "bracket_inline.pdf"
                bracket_path.write_bytes(bracket_inline_pdf)
                bracket_insp = p4._inspect_pdf_file(
                    bracket_path,
                    tdp / "bracket_inline.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(bracket_inline_pdf),
                )
                self.assertTrue(bracket_insp["qpdf_valid"])
                self.assertTrue(bracket_insp["qdf_valid"])
                self.assertEqual(bracket_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R10 P1-1 (a): Pure Phase A `budget[0]` starvation via multi-MB high-ratio `'A'` Flate streams inside `/EmbeddedFiles`
                pad_objs: dict[int, bytes] = {
                    1: b"<< /Type /Catalog /Pages 2 0 R >>",
                    2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 26 0 R >>",
                    4: p4.BASE_FONT,
                }
                oid_cur = 5
                for exp in range(25, 5, -1):  # 32 MiB down to 64 B -> drains >64 MiB if processed greedily
                    pad_objs[oid_cur] = p4._stream_obj(zlib.compress(b"A" * (1 << exp), 9), "/Filter /FlateDecode")
                    oid_cur += 1
                pad_objs[25] = p4._stream_obj(zlib.compress(b"A" * 64, 9), "/Filter /FlateDecode")
                pad_objs[26] = p4._stream_obj(
                    zlib.compress(b"BT /F1 12 Tf 72 720 Td (Pad Paddington Text) Tj [(SYN) -250 (TH-P4-ATTACH-04)] TJ ET"),
                    "/Filter /FlateDecode",
                )
                phase_a_inner = p4._build_pdf(pad_objs, 1)
                phase_a_host = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(secret.pdf) 6 0 R] >> >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Attachment Host Document) Tj ET"),
                        6: b"<< /Type /Filespec /F (secret.pdf) /UF (secret.pdf) /EF << /F 7 0 R >> >>",
                        7: p4._stream_obj(zlib.compress(phase_a_inner), "/Type /EmbeddedFile /Subtype /application#2Fpdf /Filter /FlateDecode"),
                    },
                    1,
                )
                pa_path = tdp / "phase_a_starve.pdf"
                pa_path.write_bytes(phase_a_host)
                pa_insp = p4._inspect_pdf_file(
                    pa_path,
                    tdp / "phase_a_starve.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ATTACH-04",
                    visible_text="Attachment Host Document",
                    input_bytes=len(phase_a_host),
                )
                self.assertTrue(pa_insp["qpdf_valid"])
                self.assertTrue(pa_insp["qdf_valid"])
                self.assertEqual(pa_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R10 P1-1 (b): Phase B `overflow_budget` starvation (260 stored-block decoys + 2-block RFC 1950 Flate stream)
                b1_plain = b"/Span << /Alt (stream\n\x78\x01) >> BDC EMC\n"
                b2_plain = b"BT /F1 12 Tf 72 720 Td [(SYN) -250 (TH-P4-ATTACH-04)] TJ ET"
                c_raw = zlib.compressobj(level=9, wbits=-15)
                b2_raw_deflate = c_raw.compress(b2_plain) + c_raw.flush()
                two_block_flate = (
                    b"\x78\x01\x00"
                    + _struct.pack("<HH", len(b1_plain), (~len(b1_plain)) & 0xFFFF)
                    + b1_plain
                    + b2_raw_deflate
                    + _struct.pack(">I", zlib.adler32(b1_plain + b2_plain) & 0xFFFFFFFF)
                )
                pb_decoys = (b"stream\n\x78\x01\x00\xff\xff\x00\x00") * 260
                pb_inner = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(pb_decoys),
                        6: p4._stream_obj(two_block_flate, "/Filter /FlateDecode"),
                        7: p4._stream_obj(b"P" * 2000),
                    },
                    1,
                )
                pb_host = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(secret.pdf) 6 0 R] >> >> >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Attachment Host Document) Tj ET"),
                        6: b"<< /Type /Filespec /F (secret.pdf) /UF (secret.pdf) /EF << /F 7 0 R >> >>",
                        7: p4._stream_obj(zlib.compress(pb_inner), "/Type /EmbeddedFile /Subtype /application#2Fpdf /Filter /FlateDecode"),
                    },
                    1,
                )
                pb_path = tdp / "phase_b_starve.pdf"
                pb_path.write_bytes(pb_host)
                pb_insp = p4._inspect_pdf_file(
                    pb_path,
                    tdp / "phase_b_starve.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-ATTACH-04",
                    visible_text="Attachment Host Document",
                    input_bytes=len(pb_host),
                )
                self.assertTrue(pb_insp["qpdf_valid"])
                self.assertTrue(pb_insp["qdf_valid"])
                self.assertEqual(pb_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R10 P1-2: Surgical `flate_spans` excision amputation gadget inside uncompressed orphaned Rev-1 TJ array
                amp_inner = b") -15 (SYN) %0002"
                co_amp = zlib.compressobj(level=0)
                amp_gadget = co_amp.compress(amp_inner) + co_amp.flush()
                amp_stream = b"BT /F1 12 Tf 72 720 Td [(Draft stream\n" + amp_gadget + b"\n(TH-P4-INCR-01)] TJ ET"
                amp_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(amp_stream),
                    },
                    1,
                    incremental=(
                        {
                            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
                            6: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        },
                        1,
                        None,
                    ),
                )
                amp_path = tdp / "amp_excision.pdf"
                amp_path.write_bytes(amp_pdf)
                amp_insp = p4._inspect_pdf_file(
                    amp_path,
                    tdp / "amp_excision.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(amp_pdf),
                )
                self.assertTrue(amp_insp["qpdf_valid"])
                self.assertTrue(amp_insp["qdf_valid"])
                self.assertEqual(amp_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

                # R10 P1-3: Bracketed inline images + `(ET)` literal string inside `[...] TJ` array
                et_inline_stream = zlib.compress(
                    b"q 2 0 0 1 72 600 cm BI /W 2 /H 1 /BPC 8 /CS /G ID\n\x28\x80\nEI Q\n"
                    b"BT /F1 12 Tf 72 720 Td [(ET) -20 ( AL. - SYN) -15 (TH-P4-INCR-01)] TJ ET\n"
                    b"q 2 0 0 1 72 580 cm BI /W 2 /H 1 /BPC 8 /CS /G ID\n\x29\x80\nEI Q"
                )
                et_inline_pdf = p4._build_pdf(
                    {
                        1: b"<< /Type /Catalog /Pages 2 0 R >>",
                        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                        4: p4.BASE_FONT,
                        5: p4._stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                        6: p4._stream_obj(et_inline_stream, "/Filter /FlateDecode"),
                    },
                    1,
                )
                et_path = tdp / "et_inline.pdf"
                et_path.write_bytes(et_inline_pdf)
                et_insp = p4._inspect_pdf_file(
                    et_path,
                    tdp / "et_inline.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary="SYNTH-P4-INCR-01",
                    visible_text="Public Final Report",
                    input_bytes=len(et_inline_pdf),
                )
                self.assertTrue(et_insp["qpdf_valid"])
                self.assertTrue(et_insp["qdf_valid"])
                self.assertEqual(et_insp["detection_channels"], ["qdf_expanded", "raw_pdf"])

    def test_markdown_and_summary_dynamically_reflect_case_mutations(self):
        committed = p4.verify_committed_artifacts()
        mutated = copy.deepcopy(committed["fixtures"])

        # Flip raster pipeline on P4-PDF-BLACK-OVERLAY to leaked (breaks security invariant!)
        mutated[7]["pipelines"]["gs_pdfimage24_raster"]["canary_detected"] = True
        mutated[7]["pipelines"]["gs_pdfimage24_raster"]["detection_channels"] = ["raw_pdf"]

        recomputed = p4.evaluate_study_summary(mutated, committed["environment"])
        self.assertFalse(recomputed["summary"]["invariants_ok"])
        self.assertFalse(recomputed["summary"]["verification_passed"])
        self.assertEqual(recomputed["pipelines"]["gs_pdfimage24_raster"]["threats_purged"], 11)
        self.assertEqual(recomputed["pipelines"]["gs_pdfimage24_raster"]["threats_leaked"], 1)

        # R1 P2-2: invalid pipeline entry (qpdf_valid=False) must NOT be counted as PURGED
        bad_entry = copy.deepcopy(committed["fixtures"])
        bad_entry[0]["pipelines"]["qpdf_rewrite"]["qpdf_valid"] = False
        bad_entry[0]["pipelines"]["qpdf_rewrite"]["qpdf_exit_code"] = 2
        bad_rep = p4.evaluate_study_summary(bad_entry, committed["environment"])
        self.assertEqual(bad_rep["pipelines"]["qpdf_rewrite"]["threats_purged"], 0)
        self.assertFalse(bad_rep["fixtures"][0]["fixture_passed"])

        # R2 P2-1: evaluate_study_summary normalizes stale fixture_passed=False consistently across fixtures & summary
        stale_flag = copy.deepcopy(committed["fixtures"])
        stale_flag[0]["fixture_passed"] = False
        stale_rep = p4.evaluate_study_summary(stale_flag, committed["environment"])
        self.assertTrue(stale_rep["fixtures"][0]["fixture_passed"])
        self.assertEqual(stale_rep["summary"]["fixtures_passed_count"], 13)
        self.assertTrue(stale_rep["summary"]["verification_passed"])

        md = p4.render_sanitization_study_markdown(recomputed)
        self.assertIn("**`11/12 (91.7%)`**", md)
        self.assertIn("Overall Phase 4 study verification = **FAIL**", md)

    def test_fail_closed_against_forged_json_type_coercion_and_cli_errors(self):
        committed = p4.verify_committed_artifacts()

        def _assert_rejected(mutator, label: str, *, recompute_md: bool = True) -> None:
            bad = copy.deepcopy(committed)
            mutator(bad)
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                tmp_json = td_path / "study.json"
                tmp_md = td_path / "study.md"
                tmp_json.write_text(json.dumps(bad), encoding="utf-8")
                md_text = p4.render_sanitization_study_markdown(bad) if recompute_md else p4.OUT_MD_PATH.read_text(encoding="utf-8")
                tmp_md.write_text(md_text, encoding="utf-8")
                with mock.patch.object(p4, "OUT_JSON_PATH", tmp_json), mock.patch.object(p4, "OUT_MD_PATH", tmp_md):
                    with self.assertRaises(ValueError, msg=f"Expected ValueError for {label}"):
                        p4.verify_committed_artifacts()
                    self.assertEqual(p4.main(["--check"]), 1, f"main --check must return 1 for {label}")

        # 1. Boolean/int type coercion in summary (1 instead of True)
        _assert_rejected(lambda d: d["summary"].update({"verification_passed": 1}), "summary bool coerced to int")

        # 2. Float input_bytes
        _assert_rejected(
            lambda d: d["fixtures"][0].update({"input_bytes": float(d["fixtures"][0]["input_bytes"])}),
            "float input_bytes",
        )

        # 3. False as qpdf_exit_code (False == 0 in Python)
        _assert_rejected(
            lambda d: d["fixtures"][0]["baseline"].update({"qpdf_exit_code": False}),
            "bool False as exit code",
        )

        # 4. Baseline output_bytes mismatch vs input_bytes
        _assert_rejected(
            lambda d: d["fixtures"][0]["baseline"].update({"output_bytes": 999999}),
            "baseline output_bytes mismatch",
        )

        # 5. Size ratio mismatch vs output_bytes / input_bytes
        _assert_rejected(
            lambda d: d["fixtures"][0]["pipelines"]["qpdf_rewrite"].update({"size_ratio": 99.99}),
            "size_ratio drift",
        )

        # 6. Contradictory canary_detected=False with non-empty detection_channels
        _assert_rejected(
            lambda d: d["fixtures"][12]["pipelines"]["qpdf_rewrite"].update({"detection_channels": ["raw_pdf"]}),
            "channels mismatch canary_detected",
        )

        # 7. R1 P1-4 Attack 1: Forged qpdf_rewrite = 12/12 PURGED
        def _forge_qpdf_all_purged(d):
            for f in d["fixtures"][:12]:
                f["pipelines"]["qpdf_rewrite"]["canary_detected"] = False
                f["pipelines"]["qpdf_rewrite"]["detection_channels"] = []
            recomp = p4.evaluate_study_summary(d["fixtures"], d["environment"])
            d["summary"] = recomp["summary"]
            d["pipelines"] = recomp["pipelines"]
        _assert_rejected(_forge_qpdf_all_purged, "forged qpdf 12/12 purged")

        # 8. R1 P1-4 Attack 2: Non-monotonic gs_pdfwrite_hardened leaking P4-PDF-INCREMENTAL-HIST
        def _forge_non_monotonic_hardened(d):
            d["fixtures"][0]["pipelines"]["gs_pdfwrite_hardened"]["canary_detected"] = True
            d["fixtures"][0]["pipelines"]["gs_pdfwrite_hardened"]["detection_channels"] = ["raw_pdf"]
            recomp = p4.evaluate_study_summary(d["fixtures"], d["environment"])
            d["summary"] = recomp["summary"]
            d["pipelines"] = recomp["pipelines"]
        _assert_rejected(_forge_non_monotonic_hardened, "non-monotonic gs_pdfwrite_hardened")

        # 9. R1 P1-4 Attack 3: Contradictory baseline detection_channels without raw_pdf
        _assert_rejected(
            lambda d: d["fixtures"][0]["baseline"].update({"detection_channels": ["unicode_tag"]}),
            "baseline missing raw_pdf channel",
            recompute_md=False,
        )

        # 10. R1 P1-4 Attack 4: Extra injected keys at root, environment, fixture, baseline, pipeline levels
        _assert_rejected(lambda d: d.update({"extra": 1}), "extra root key", recompute_md=False)
        _assert_rejected(lambda d: d["environment"].update({"extra": "x"}), "extra env key", recompute_md=False)
        _assert_rejected(lambda d: d["fixtures"][0].update({"extra": 1}), "extra fixture key", recompute_md=False)
        _assert_rejected(lambda d: d["fixtures"][0]["baseline"].update({"extra": 1}), "extra baseline key", recompute_md=False)
        _assert_rejected(
            lambda d: d["fixtures"][0]["pipelines"]["qpdf_rewrite"].update({"extra": 1}),
            "extra pipeline key",
            recompute_md=False,
        )

        # 11. Non-canonical fixture order, bad schema_version, empty environment
        _assert_rejected(lambda d: d["fixtures"].reverse(), "reordered fixtures")
        _assert_rejected(lambda d: d.update({"schema_version": "0.0.0"}), "bad schema_version")
        _assert_rejected(lambda d: d["environment"].update({"gs": ""}), "empty gs env")

        # 12. Non-dict root JSON and null fixture entry fail cleanly with rc=1
        for bad_raw in ("[]", '{"fixtures": [null]}'):
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                tmp_json = td_path / "study.json"
                tmp_md = td_path / "study.md"
                tmp_json.write_text(bad_raw, encoding="utf-8")
                tmp_md.write_text("# bad\n", encoding="utf-8")
                with mock.patch.object(p4, "OUT_JSON_PATH", tmp_json), mock.patch.object(p4, "OUT_MD_PATH", tmp_md):
                    self.assertEqual(p4.main(["--check"]), 1)

        # 13. Drifted Markdown and conflicting CLI flags return rc=1
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            tmp_json = td_path / "study.json"
            tmp_md = td_path / "study.md"
            tmp_json.write_text(p4.OUT_JSON_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            tmp_md.write_text("# drifted\n", encoding="utf-8")
            with mock.patch.object(p4, "OUT_JSON_PATH", tmp_json), mock.patch.object(p4, "OUT_MD_PATH", tmp_md):
                self.assertEqual(p4.main(["--check"]), 1)

        self.assertEqual(p4.main(["--check", "--no-write"]), 1)

    def test_live_pdf_sanitization_pipeline_invariants_if_tools_present(self):
        if not (shutil.which("qpdf") and shutil.which("gs") and shutil.which("pdftotext")):
            self.skipTest("qpdf, gs, or pdftotext not installed")

        report = p4.run_pdf_sanitization_pipeline_study(write_reports=False)
        s = report["summary"]
        pipes = report["pipelines"]

        self.assertTrue(s["verification_passed"], json.dumps(s, indent=2))
        self.assertEqual(s["total_fixtures"], 13)
        self.assertEqual(s["baseline_threats_detected"], 12)
        self.assertEqual(s["baseline_controls_clean"], 1)
        self.assertEqual(s["fixtures_passed_count"], 13)

        self.assertEqual(pipes["qpdf_rewrite"]["purged_fixture_ids"], ["P4-PDF-INCREMENTAL-HIST"])
        self.assertEqual(pipes["qpdf_rewrite"]["searchable_count"], 13)
        self.assertIn("P4-PDF-BLACK-OVERLAY", pipes["gs_pdfwrite_default"]["leaked_fixture_ids"])
        self.assertIn("P4-PDF-WHITE-ON-WHITE", pipes["gs_pdfwrite_default"]["leaked_fixture_ids"])
        self.assertEqual(pipes["gs_pdfwrite_default"]["searchable_count"], 13)
        self.assertTrue(
            set(pipes["gs_pdfwrite_default"]["purged_fixture_ids"]).issubset(
                pipes["gs_pdfwrite_hardened"]["purged_fixture_ids"]
            )
        )
        self.assertTrue(
            p4.HARDENED_GUARANTEED_PURGES.issubset(pipes["gs_pdfwrite_hardened"]["purged_fixture_ids"])
        )
        self.assertIn("P4-PDF-BLACK-OVERLAY", pipes["gs_pdfwrite_hardened"]["leaked_fixture_ids"])
        self.assertIn("P4-PDF-WHITE-ON-WHITE", pipes["gs_pdfwrite_hardened"]["leaked_fixture_ids"])
        self.assertEqual(pipes["gs_pdfwrite_hardened"]["searchable_count"], 13)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["threats_purged"], 12)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["threats_leaked"], 0)
        self.assertEqual(pipes["gs_pdfimage24_raster"]["searchable_count"], 0)


if __name__ == "__main__":
    unittest.main()
