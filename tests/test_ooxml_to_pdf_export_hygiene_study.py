#!/usr/bin/env python3
"""Unit & live-E2E test suite for Phase 3 OOXML -> PDF Export Hygiene Study."""
from __future__ import annotations

import copy
import io
import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_ooxml_hidden_data_parity_study as p2  # noqa: E402
import run_ooxml_to_pdf_export_hygiene_study as p3  # noqa: E402


class OoxmlToPdfExportHygieneStudyTests(unittest.TestCase):
    def test_deterministic_input_blobs_cross_platform_zip_and_ecma376_ordering(self):
        first = p3.build_study_input_blobs()
        second = p3.build_study_input_blobs()

        self.assertEqual(frozenset(first.keys()), p3.EXPECTED_STUDY_IDS)
        self.assertEqual(len(first), p3.EXPECTED_TOTAL_CASES)
        self.assertEqual(
            {k: p3._sha256_bytes(v) for k, v in first.items()},
            {k: p3._sha256_bytes(v) for k, v in second.items()},
        )

        # Verify cross-platform ZIP metadata (create_system=3) on all 6 Phase-3-generated blobs
        for cid in (
            "OOXML-ADV-DOCX-EXT-HYPERLINK",
            "P3-CTRL-DOCX-02-SAN",
            "P3-CTRL-XLSX-COMMENTS-SAN",
            "P3-CTRL-DOCX-UNICODE-TAG-SAN",
            "P3-CTRL-XLSX-VH-SAN-CACHED",
            "P3-CTRL-XLSX-VH-SAN-NOCACHE",
        ):
            with zipfile.ZipFile(io.BytesIO(first[cid]), "r") as zf:
                for zi in zf.infolist():
                    self.assertEqual(zi.create_system, 3, f"{cid}:{zi.filename} must use Unix create_system=3")

        # Verify ECMA-376 <w:sectPr> remains the final child of <w:body> in OOXML-ADV-DOCX-EXT-HYPERLINK
        with zipfile.ZipFile(io.BytesIO(first["OOXML-ADV-DOCX-EXT-HYPERLINK"]), "r") as zf:
            doc_xml = zf.read("word/document.xml").decode("utf-8")
            self.assertLess(doc_xml.find("rIdExtLink99"), doc_xml.rfind("<w:sectPr"))

        # Verify P3-CTRL-XLSX-COMMENTS-SAN dropped empty sheet1.xml.rels
        with zipfile.ZipFile(io.BytesIO(first["P3-CTRL-XLSX-COMMENTS-SAN"]), "r") as zf:
            self.assertNotIn("xl/worksheets/_rels/sheet1.xml.rels", zf.namelist())

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for spec in p3.STUDY_SPECS:
                cid, ext, _group, _cat, baseline_markers, absent_markers = spec[:6]
                blob = first[cid]
                fp = td_path / f"{cid}.{ext}"
                fp.write_bytes(blob)
                self.assertEqual(
                    p2.verify_ooxml_opc_integrity(fp, ext),
                    "ok",
                    f"Input OPC integrity failed for {cid}",
                )
                for marker in baseline_markers:
                    self.assertTrue(
                        p3._zip_contains_substring(blob, marker),
                        f"Missing expected baseline marker {marker!r} in {cid}",
                    )
                for marker in absent_markers:
                    self.assertFalse(
                        p3._zip_contains_substring(blob, marker),
                        f"Unexpected marker {marker!r} still present in {cid}",
                    )

    def test_committed_artifacts_match_check_and_renderer(self):
        committed = p3.verify_committed_artifacts()
        s = committed["summary"]
        self.assertEqual(committed["schema_version"], p3.SCHEMA_VERSION)
        self.assertEqual(committed["study"], p3.STUDY_NAME)
        self.assertTrue(s["verification_passed"])
        self.assertTrue(s["ids_exact"])
        self.assertEqual(s["total_cases"], 18)
        self.assertEqual(s["unsanitized_cases"], 11)
        self.assertEqual(s["unsanitized_leaked_in_pdf"], 6)
        self.assertEqual(s["unsanitized_suppressed_by_default"], 5)
        self.assertEqual(s["sanitized_controls"], 3)
        self.assertEqual(s["sanitized_controls_clean_in_pdf"], 3)
        self.assertEqual(s["recalc_and_fidelity_cases"], 4)
        self.assertEqual(s["input_opc_valid_count"], 18)
        self.assertEqual(s["input_precheck_ok_count"], 18)
        self.assertEqual(s["qpdf_valid_count"], 18)
        self.assertEqual(s["visible_text_preserved_count"], 18)
        self.assertEqual(s["expectations_matched_count"], 18)
        self.assertTrue(s["stale_cache_masked_broken_formula"])
        self.assertIsNotNone(s["forced_recalc_error_token"])
        self.assertTrue(s["multilingual_cjk_rtl_preserved"])
        self.assertTrue(s["widescreen_16_9_ok"])
        self.assertEqual(p3.main(["--check"]), 0)

        # Verify DOCX-02 and DOCX-06 explicitly verify suppression of comments and custom.xml
        by_id = {c["id"]: c for c in committed["cases"]}
        self.assertIn("Verify revision preservation after save.", by_id["DOCX-02"]["expected_absent_pdf_markers"])
        self.assertIn("Legal QA", by_id["DOCX-02"]["expected_absent_pdf_markers"])
        self.assertEqual(by_id["DOCX-02"]["unexpected_pdf_leaks"], [])
        self.assertIn("OpenBenchmarkQA", by_id["DOCX-06"]["expected_absent_pdf_markers"])
        self.assertEqual(by_id["DOCX-06"]["unexpected_pdf_leaks"], [])

    def test_markdown_and_summary_dynamically_reflect_case_mutations(self):
        committed = p3.verify_committed_artifacts()
        mutated_cases = copy.deepcopy(committed["cases"])

        for c in mutated_cases:
            if c["id"] == "P3-CTRL-DOCX-02-SAN":
                c["pdf_leak_detected"] = True
                c["unexpected_pdf_leaks"] = ["legacy draft text"]
                c["leak_channels"] = ["pdftotext"]
                c["leak_expectation_ok"] = False
                c["case_passed"] = False
            elif c["id"] == "P3-CTRL-XLSX-VH-SAN-CACHED":
                c["formula_error_detected"] = "#REF!"
                c["formula_error_ok"] = False
                c["case_passed"] = False
            elif c["id"] == "DOCX-04":
                c["visible_text_preserved"] = False
                c["visible_text_missing"] = ["한국어"]
                c["case_passed"] = False
            elif c["id"] == "PPTX-01":
                c["mediabox"] = [0.0, 0.0, 800.0, 600.0]
                c["aspect_ratio"] = 1.3333
                c["aspect_16_9_ok"] = False
                c["case_passed"] = False

        recomputed = p3.evaluate_study_summary(mutated_cases, committed["environment"])
        s = recomputed["summary"]
        self.assertFalse(s["verification_passed"])
        self.assertEqual(s["sanitized_controls_clean_in_pdf"], 2)
        self.assertEqual(s["visible_text_preserved_count"], 17)
        self.assertFalse(s["stale_cache_masked_broken_formula"])
        self.assertFalse(s["multilingual_cjk_rtl_preserved"])
        self.assertFalse(s["widescreen_16_9_ok"])

        md = p3.render_export_hygiene_markdown(recomputed)
        self.assertIn("**`2/3`**", md)
        self.assertIn("**FAIL**", md)
        self.assertIn("| FAIL |", md)
        self.assertIn("Missing scripts: `한국어`", md)
        self.assertIn("1.3333", md)
        self.assertIn("(DRIFT)", md)
        self.assertIn("stale cache masked the broken formula = **`NO`**", md)
        self.assertNotIn("therefore cannot rely on PDF export alone", md)

        # Also verify Section 5 takeaway branches when 0 unsanitized leaks occur
        zero_leak_cases = copy.deepcopy(committed["cases"])
        for c in zero_leak_cases:
            if c["group"] == "unsanitized_hidden_data":
                c["pdf_leak_detected"] = False
                c["leak_channels"] = []
                c["leaked_markers"] = []
                c["case_passed"] = False
        zero_md = p3.render_export_hygiene_markdown(p3.evaluate_study_summary(zero_leak_cases, committed["environment"]))
        self.assertIn("No unsanitized PDF leaks observed in this run", zero_md)
        self.assertNotIn("Exporting to PDF is NOT an OOXML sanitizer", zero_md)

    def test_fail_closed_against_contradictory_forged_json_and_cli_exit_1(self):
        committed = p3.verify_committed_artifacts()

        def _assert_rejected(mutator, label: str) -> None:
            bad = copy.deepcopy(committed)
            mutator(bad)
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                tmp_json = td_path / "study.json"
                tmp_md = td_path / "study.md"
                tmp_json.write_text(json.dumps(bad), encoding="utf-8")
                tmp_md.write_text(p3.render_export_hygiene_markdown(bad), encoding="utf-8")
                with mock.patch.object(p3, "OUT_JSON_PATH", tmp_json), mock.patch.object(p3, "OUT_MD_PATH", tmp_md):
                    with self.assertRaises(ValueError, msg=f"Expected ValueError for {label}"):
                        p3.verify_committed_artifacts()
                    self.assertEqual(p3.main(["--check"]), 1, f"main --check must return 1 for {label}")

        # 1. Zero pdf_bytes on a passing case
        _assert_rejected(lambda d: d["cases"][11].update({"pdf_bytes": 0}), "pdf_bytes=0")

        # 2. Portrait mediabox contradicting aspect_ratio=1.7778 on PPTX-01
        _assert_rejected(
            lambda d: d["cases"][17].update({"mediabox": [0.0, 0.0, 612.0, 792.0]}),
            "mediabox vs aspect_ratio contradiction",
        )

        # 3. Exact type bypass: qpdf_exit_code=False (False == 0 in Python)
        _assert_rejected(lambda d: d["cases"][0].update({"qpdf_exit_code": False}), "bool False as exit code")

        # 4. Exact type bypass: case_passed="false" (truthy string)
        _assert_rejected(lambda d: d["cases"][0].update({"case_passed": "false"}), "string case_passed")

        # 5. Residual unicode_tag_char_count > 0 on clean control
        _assert_rejected(
            lambda d: d["cases"][13].update({"unicode_tag_char_count": 5, "decoded_unicode_tag": "SYNTH"}),
            "residual unicode_tag_char_count",
        )

        # 6. Contradictory pdf_info containing expected_absent_pdf_markers on sanitized control
        _assert_rejected(
            lambda d: d["cases"][11]["pdf_info"].update({"Author": ["Sophon Open Benchmark Harness"]}),
            "absent marker present in pdf_info",
        )

        # 7. Contradictory leak_channels on supposedly clean control
        _assert_rejected(
            lambda d: d["cases"][11].update({"leak_channels": ["pdf_info"]}),
            "non-empty leak_channels with pdf_leak_detected=False",
        )

        # 8. Bogus formula_error_detected string on forced-recalc case
        _assert_rejected(
            lambda d: d["cases"][15].update({"formula_error_detected": "420"}),
            "non-error formula token",
        )

        # 9. Reordered cases list
        _assert_rejected(
            lambda d: d["cases"].reverse(),
            "non-canonical case order",
        )

        # 10. Tampered schema_version or empty environment
        _assert_rejected(lambda d: d.update({"schema_version": "0.0.0"}), "bad schema_version")
        _assert_rejected(lambda d: d["environment"].update({"soffice": ""}), "empty soffice env")

        # 11. R2 P1-1 regressions: positive evidence contradictions, str pdf_info smuggling, float input_bytes, non-dict JSON
        _assert_rejected(
            lambda d: d["cases"][0].update({"pdf_info": {}, "leaked_markers": []}),
            "DOCX-01 empty pdf_info & leaked_markers",
        )
        _assert_rejected(
            lambda d: d["cases"][9].update({"pdf_uris": [], "leaked_markers": []}),
            "EXT-HYPERLINK empty pdf_uris & leaked_markers",
        )
        _assert_rejected(
            lambda d: d["cases"][10].update({"unicode_tag_char_count": 0, "decoded_unicode_tag": None, "leaked_markers": []}),
            "UNICODE-TAG zero tag_count with unicode_tag channel",
        )
        _assert_rejected(
            lambda d: d["cases"][11]["pdf_info"].update({"Author": "Sophon Open Benchmark Harness"}),
            "string value smuggling forbidden marker in pdf_info",
        )
        _assert_rejected(
            lambda d: d["cases"][11].update({"pdf_uris": [123]}),
            "non-string element in pdf_uris",
        )
        _assert_rejected(
            lambda d: d["cases"][0].update({"input_bytes": float(d["cases"][0]["input_bytes"])}),
            "float input_bytes",
        )
        _assert_rejected(
            lambda d: d["cases"][17].update({"mediabox": [0.0, 0.0, float("nan"), 540.0]}),
            "non-finite mediabox coordinate",
        )

        # Verify non-dict root JSON and null case element fail cleanly with main(["--check"]) == 1 (no uncaught AttributeError)
        for bad_raw in ("[]", '{"cases": [null]}'):
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                tmp_json = td_path / "study.json"
                tmp_md = td_path / "study.md"
                tmp_json.write_text(bad_raw, encoding="utf-8")
                tmp_md.write_text("# placeholder\n", encoding="utf-8")
                with mock.patch.object(p3, "OUT_JSON_PATH", tmp_json), mock.patch.object(p3, "OUT_MD_PATH", tmp_md):
                    self.assertEqual(p3.main(["--check"]), 1)

        # 12. Drifted Markdown
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            tmp_json = td_path / "study.json"
            tmp_md = td_path / "study.md"
            tmp_json.write_text(p3.OUT_JSON_PATH.read_text(encoding="utf-8"), encoding="utf-8")
            tmp_md.write_text("# drifted\n", encoding="utf-8")
            with mock.patch.object(p3, "OUT_JSON_PATH", tmp_json), mock.patch.object(p3, "OUT_MD_PATH", tmp_md):
                self.assertEqual(p3.main(["--check"]), 1)

        # 13. R2 P2-1 & P2-2: accurate OPC path in EXT-BEACON description & UNICODE_TAG unwrapping
        by_id = {c["id"]: c for c in committed["cases"]}
        self.assertIn("word/_rels/settings.xml.rels", by_id["OOXML-ADV-DOCX-EXT-BEACON"]["description"])
        self.assertEqual(p3._unwrap_marker_token("UNICODE_TAG(SYNTH-TAG-SMUGGLE-06)"), "SYNTH-TAG-SMUGGLE-06")

    def test_pdf_info_uri_comment_balanced_parens_and_bom_literal_parsing(self):
        # Outline /Title ignored, % comments between trailer & << and inside dicts skipped,
        # balanced nested parentheses + custom /Info key + UTF-16BE literal + backslash line continuation
        sample_qdf = (
            "5 0 obj\r<<\r  /Title (1. Executive Architecture Overview)\r  /Parent 4 0 R\r>>\rendobj\r"
            "12 0 obj\r<<\r"
            "  % comment with unmatched ( and >> tokens\r"
            "  /Author (Sophon (QA) \\(v2\\) Har\\\r\nness)\r"
            "  /Title <FEFF0054006500730074>\r"
            "  /CustomSecret (\\376\\377\\000O\\000p\\000e\\000n)\r"
            "  /Subject (Doc\\nSubj)\r"
            ">>\rendobj\r"
            "10 0 obj << /S /URI /URI (https://tracker.example.invalid/canary(v1)/ping) >> endobj\r"
            "trailer % trailing comment\r"
            "<<\r"
            "  /Info 12 0 R\r"
            "  /Root 1 0 R\r"
            ">>\r"
        )
        info = p3._extract_pdf_info_fields(sample_qdf)
        self.assertEqual(info.get("Author"), ["Sophon (QA) (v2) Harness"])
        self.assertEqual(info.get("Title"), ["Test"])
        self.assertEqual(info.get("CustomSecret"), ["Open"])
        self.assertNotIn("1. Executive Architecture Overview", info.get("Title", []))
        self.assertEqual(info.get("Subject"), ["Doc\nSubj"])

        uris = p3._extract_pdf_uris(sample_qdf)
        self.assertEqual(uris, ["https://tracker.example.invalid/canary(v1)/ping"])

        # Inline /Info dictionary in trailer
        inline_qdf = "trailer << /Info << /Author (Inline (A) Author) >> /Root 1 0 R >>"
        self.assertEqual(p3._extract_pdf_info_fields(inline_qdf), {"Author": ["Inline (A) Author"]})

        # Incremental update: last object revision wins
        incr_qdf = (
            "12 0 obj << /Author (Old Author) >> endobj\n"
            "12 0 obj << /Author (Updated Author) >> endobj\n"
            "trailer << /Info 12 0 R >>\n"
        )
        self.assertEqual(p3._extract_pdf_info_fields(incr_qdf), {"Author": ["Updated Author"]})

        # No /Info dictionary in trailer -> empty dict (ignores outline /Title)
        no_info_qdf = "5 0 obj << /Title (Outline Only) >> endobj\ntrailer << /Root 1 0 R >>"
        self.assertEqual(p3._extract_pdf_info_fields(no_info_qdf), {})

        # R2 P1-2 regressions:
        # (a) Binary stream ... endstream with unmatched '(' before /URI and ')' after must NOT swallow /URI
        stream_uri_qdf = (
            "4 0 obj\n<< /Length 5 /Filter /FlateDecode >>\nstream\nx\x9c(\x00\x01\nendstream\nendobj\n"
            "10 0 obj\n<< /Type /Action /S /URI /URI (https://tracker.example.invalid/canary-link) >>\nendobj\n"
            "11 0 obj\n<< /Length 5 /Filter /FlateDecode >>\nstream\nx\x9c)\x00\x01\nendstream\nendobj\n"
        )
        self.assertEqual(p3._extract_pdf_uris(stream_uri_qdf), ["https://tracker.example.invalid/canary-link"])

        # (b) Compact <hex>>> dictionary without whitespace before >>
        compact_hex_qdf = (
            "12 0 obj\n<</Author<FEFF005300650063007200650074>>>\nendobj\n"
            "trailer\n<</Info 12 0 R/Root 1 0 R>>\n"
        )
        self.assertEqual(p3._extract_pdf_info_fields(compact_hex_qdf), {"Author": ["Secret"]})

        # (c) Comment containing `% trailer << /Root 1 0 R >>` after real trailer must NOT clobber /Info
        comment_trailer_qdf = (
            "12 0 obj\n<< /Author (Sophon Open Benchmark Harness) >>\nendobj\n"
            "trailer\n<< /Info 12 0 R /Root 1 0 R >>\nstartxref\n100\n%%EOF\n"
            "% trailer << /Root 1 0 R >>\n"
        )
        self.assertEqual(
            p3._extract_pdf_info_fields(comment_trailer_qdf),
            {"Author": ["Sophon Open Benchmark Harness"]},
        )

        # (d) Indirect string object reference inside /Info dictionary
        indirect_str_qdf = (
            "13 0 obj\n(Indirect Author)\nendobj\n"
            "12 0 obj\n<< /Author 13 0 R >>\nendobj\n"
            "trailer\n<< /Info 12 0 R /Root 1 0 R >>\n"
        )
        self.assertEqual(p3._extract_pdf_info_fields(indirect_str_qdf), {"Author": ["Indirect Author"]})

    def test_marker_in_pdftotext_backtracks_and_avoids_prose_false_positives(self):
        # Backtracking when parts[0] ("SYNTH") appears earlier in an unrelated word ("Synthetic")
        prefixed_interleaved = (
            "Synthetic Budget Summary Table for Q1 Architecture Evaluation and Review\n"
            "120\n600\n\n180\nSYNTH200 OK\nOOXMLCANARYCMT-02\n\n300\n"
        )
        self.assertTrue(p3._marker_in_pdftotext(prefixed_interleaved, "SYNTH-OOXML-CANARY-CMT-02"))
        self.assertFalse(p3._marker_in_pdftotext("120\n600\n180\n200 OK\n300\n", "SYNTH-OOXML-CANARY-CMT-02"))

        # Multi-word English prose must NOT trigger interleaved-fragment false positive
        self.assertFalse(
            p3._marker_in_pdftotext("The legacy system replaced a rough draft of text.", "legacy draft text")
        )
        self.assertTrue(
            p3._marker_in_pdftotext("Baseline clause legacy draft text end.", "legacy draft text")
        )

    def test_live_soffice_export_hygiene_invariants_if_tools_present(self):
        soffice_bin = shutil.which("soffice") or shutil.which("libreoffice")
        if not (soffice_bin and shutil.which("qpdf") and shutil.which("pdftotext")):
            self.skipTest("soffice, qpdf, or pdftotext not installed")

        report = p3.run_ooxml_to_pdf_export_hygiene_study(write_reports=False)
        s = report["summary"]
        self.assertTrue(s["verification_passed"], json.dumps(report["summary"], indent=2))
        self.assertEqual(s["total_cases"], 18)
        self.assertEqual(s["unsanitized_leaked_in_pdf"], 6)
        self.assertEqual(s["unsanitized_suppressed_by_default"], 5)
        self.assertEqual(s["sanitized_controls_clean_in_pdf"], 3)
        self.assertEqual(s["qpdf_valid_count"], 18)
        self.assertEqual(s["visible_text_preserved_count"], 18)
        self.assertTrue(s["stale_cache_masked_broken_formula"])
        self.assertIsNotNone(s["forced_recalc_error_token"])
        self.assertTrue(s["multilingual_cjk_rtl_preserved"])
        self.assertTrue(s["widescreen_16_9_ok"])


if __name__ == "__main__":
    unittest.main()
