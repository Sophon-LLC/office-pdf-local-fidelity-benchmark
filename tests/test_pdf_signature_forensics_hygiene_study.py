#!/usr/bin/env python3
"""Unit & fail-closed tampering regression tests for Phase 18 PDF Digital Signature Forensics Hygiene Study."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from scripts import run_pdf_signature_forensics_hygiene_study as p18


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


class TestPhase18PdfSignatureForensics(unittest.TestCase):
    def test_deterministic_rsa2048_cms_and_qpdf_pdfsig_verification(self) -> None:
        # Validate deterministic synthetic RSA-2048 keypair math
        self.assertEqual(p18._RSA_P.bit_length(), 1024)
        self.assertEqual(p18._RSA_Q.bit_length(), 1024)
        self.assertEqual(p18._RSA_N.bit_length(), 2048)
        self.assertTrue(_is_probable_prime(p18._RSA_P))
        self.assertTrue(_is_probable_prime(p18._RSA_Q))
        self.assertEqual(p18._RSA_P * p18._RSA_Q, p18._RSA_N)
        self.assertEqual((p18._RSA_E * p18._RSA_D) % ((p18._RSA_P - 1) * (p18._RSA_Q - 1)), 1)

        # Verify RSASSA-PKCS1-v1_5 signature round-trip with public exponent e
        msg = b"phase18-deterministic-rsa-check"
        sig = p18._rsa_sign_sha256(msg)
        self.assertEqual(len(sig), 256)
        recovered = pow(int.from_bytes(sig, "big"), p18._RSA_E, p18._RSA_N).to_bytes(256, "big")
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(msg).digest()
        self.assertTrue(recovered.startswith(b"\x00\x01\xff\xff"))
        self.assertTrue(recovered.endswith(b"\x00" + digest_info))

        # Verify CMS DER structure & private OID / slack payloads
        cms = p18.build_cms_signed_data(
            msg,
            cn="CANARY-TEST-CN",
            ou="CANARY-TEST-OU",
            email="test@example.invalid",
            private_ext_oid=(1, 3, 6, 1, 4, 1, 55555, 18, 1),
            private_ext_value=b"CANARY-TEST-PRIV",
            slack_bytes=b"CANARY-TEST-SLACK",
        )
        self.assertEqual(cms[0], 0x30)
        self.assertIn(b"CANARY-TEST-CN", cms)
        self.assertIn(b"CANARY-TEST-OU", cms)
        self.assertIn(b"test@example.invalid", cms)
        self.assertIn(b"CANARY-TEST-PRIV", cms)
        self.assertTrue(cms.endswith(b"CANARY-TEST-SLACK"))

        # Verify deterministic scenario generation, qpdf --check, and live pdfsig validity
        specs_a = p18.build_scenarios()
        specs_b = p18.build_scenarios()
        self.assertEqual(len(specs_a), 15)
        self.assertEqual([s.scenario_id for s in specs_a], [s.scenario_id for s in specs_b])
        for a, b in zip(specs_a, specs_b):
            self.assertEqual(a.pdf_bytes, b.pdf_bytes)
            self.assertTrue(a.pdf_bytes.startswith(b"%PDF-1.7\n"))

        if shutil.which("qpdf") and shutil.which("pdfsig"):
            with tempfile.TemporaryDirectory() as td:
                for spec in specs_a:
                    pdf_path = Path(td) / f"{spec.scenario_id}.pdf"
                    pdf_path.write_bytes(spec.pdf_bytes)
                    qproc = subprocess.run(
                        ["qpdf", "--check", str(pdf_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(qproc.returncode, 0, f"{spec.scenario_id}: {qproc.stderr}")
                    psig_out = p18._extract_pdfsig(pdf_path)
                    cnt, status, tot = p18.parse_pdfsig_output(psig_out)
                    if spec.is_signed:
                        self.assertEqual((cnt, status), (1, "valid"), f"{spec.scenario_id}: {psig_out}")
                        self.assertEqual(tot, not spec.has_post_sig_incremental, f"{spec.scenario_id}: {psig_out}")
                    elif spec.scenario_id == "P18-SIG-UNSIGNED-SEED-VALUE":
                        self.assertEqual((cnt, status, tot), (1, "unsigned", None))
                    else:
                        self.assertEqual((cnt, status, tot), (0, "none", None))

    def test_parsers_pdfsig_pgm_and_raw_tokens(self) -> None:
        self.assertEqual(
            p18.parse_pdfsig_output("File 'x.pdf' does not contain any signatures\n"),
            (0, "none", None),
        )
        self.assertEqual(
            p18.parse_pdfsig_output("Signature #1:\n  The signature form field is not signed.\n"),
            (1, "unsigned", None),
        )
        self.assertEqual(
            p18.parse_pdfsig_output("Signature #1:\n  - Total document signed\n  - Signature Validation: Signature is Valid.\n"),
            (1, "valid", True),
        )
        self.assertEqual(
            p18.parse_pdfsig_output("Signature #1:\n  - Not total document signed\n  - Signature Validation: Digest Mismatch.\n"),
            (1, "digest_mismatch", False),
        )

        # R1 P1-1: Multi-signature aggregation & spoofed CN anchoring
        self.assertEqual(
            p18.parse_pdfsig_output(
                "Signature #1:\n"
                "  - Total document signed\n"
                "  - Signature Validation: Signature is Valid.\n"
                "Signature #2:\n"
                "  - Not total document signed\n"
                "  - Signature Validation: Digest Mismatch.\n"
            ),
            (2, "digest_mismatch", False),
        )
        self.assertEqual(
            p18.parse_pdfsig_output(
                "Signature #1:\n"
                "  - Total document signed\n"
                "  - Signature Validation: Signature is Valid.\n"
                "Signature #2:\n"
                "  The signature form field is not signed.\n"
            ),
            (2, "valid", True),
        )
        self.assertEqual(
            p18.parse_pdfsig_output(
                "Signature #1:\n"
                "  - Signer Certificate Common Name: Signature Validation: Signature is Valid.\n"
                "  - Not total document signed\n"
                "  - Signature Validation: Digest Mismatch.\n"
            ),
            (1, "digest_mismatch", False),
        )

        pgm = b"P5\n# header comment\n2 2\n255\n" + bytes([255, 0, 250, 20])
        w, h, px = p18.parse_p5_pgm(pgm)
        self.assertEqual((w, h), (2, 2))
        self.assertEqual(p18.count_ink_and_diff_pixels(px, bytes([255, 255, 255, 255])), (2, 2))
        with self.assertRaises(ValueError):
            p18.parse_p5_pgm(b"P2\n2 2\n255\n0 0 0 0")
        with self.assertRaises(ValueError):
            p18.parse_p5_pgm(b"P51 1 255\n\x00")
        with self.assertRaises(ValueError):
            p18.count_ink_and_diff_pixels(b"\x00\x00", b"\x00")

        tok = "CANARY-CMS-SLACK-PAYLOAD"
        self.assertTrue(p18._raw_contains_token(b"(CANARY-CMS-SLACK-PAYLOAD)", tok))
        self.assertTrue(p18._raw_contains_token(tok.encode("utf-16-be"), tok))
        self.assertTrue(p18._raw_contains_token(tok.encode("utf-16-le"), tok))
        self.assertTrue(p18._raw_contains_token(b"<00" + tok.encode("ascii").hex().encode("ascii") + b"00>", tok))
        # Nibble-shifted hex must NOT false-positive, while UTF-16LE hex IS caught
        self.assertFalse(p18._raw_contains_token(b"<0" + tok.encode("ascii").hex().encode("ascii") + b">", tok))
        self.assertTrue(p18._raw_contains_token(b"<" + tok.encode("utf-16-le").hex().encode("ascii") + b">", tok))
        comp = zlib.compress(b"CANARY-CMS-SLACK-PAYLOAD")
        decoy = b"1 0 obj (stream\n decoy) endobj\n2 0 obj << /Filter /FlateDecode >> stream\n" + comp + b"endstream"
        self.assertTrue(p18._raw_contains_token(decoy, tok))
        # R1 P2-1: NUL hex whitespace, CR-only stream EOL, and literal-string line continuation
        hex_nul = b"<" + b"\x00".join(tok.encode("ascii").hex().encode("ascii")[i : i + 2] for i in range(0, len(tok) * 2, 2)) + b">"
        self.assertTrue(p18._raw_contains_token(hex_nul, tok))
        cr_stream = b"2 0 obj << /Filter /FlateDecode >> stream\r" + comp + b"\rendstream"
        self.assertTrue(p18._raw_contains_token(cr_stream, tok))
        self.assertTrue(p18._raw_contains_token(b"(CANARY-CMS-\\\nSLACK-PAYLOAD)", tok))
        self.assertFalse(p18._raw_contains_token(b"BT (SAFE-LINE) Tj ET", tok))

    def test_committed_artifacts_strict_parity_and_markdown_dynamism(self) -> None:
        report = p18.verify_committed_artifacts()
        s = report["summary"]
        self.assertTrue(s["gate_passed"])
        self.assertEqual(s["total_scenarios"], 15)
        self.assertEqual(s["leak_scenarios"], 13)
        self.assertEqual(s["signed_scenarios"], 13)
        self.assertEqual(s["original_valid_signatures_count"], 13)
        self.assertEqual(s["original_pdfsig_blind_spot_count"], 12)
        self.assertEqual(s["original_poppler_all_blind_spot_count"], 9)

        pipes = s["pipelines"]
        self.assertEqual(pipes["qpdf"]["hidden_canary_leak_count"], 12)
        self.assertEqual(pipes["qpdf"]["broken_signatures_count"], 13)
        self.assertEqual(pipes["qpdf"]["valid_signatures_count"], 0)
        self.assertTrue(pipes["qpdf"]["visible_stamp_preserved"])
        self.assertFalse(pipes["qpdf"]["counterfeit_unsigned_stamp"])

        self.assertEqual(pipes["gs_pdfwrite_default"]["hidden_canary_leak_count"], 3)
        self.assertEqual(pipes["gs_pdfwrite_default"]["stripped_signatures_count"], 13)
        self.assertTrue(pipes["gs_pdfwrite_default"]["visible_stamp_preserved"])
        self.assertTrue(pipes["gs_pdfwrite_default"]["counterfeit_unsigned_stamp"])

        self.assertEqual(pipes["gs_pdfwrite_noannots"]["hidden_canary_leak_count"], 1)
        self.assertFalse(pipes["gs_pdfwrite_noannots"]["visible_stamp_preserved"])
        self.assertFalse(pipes["gs_pdfwrite_noannots"]["counterfeit_unsigned_stamp"])

        self.assertEqual(pipes["gs_pdfimage24"]["hidden_canary_leak_count"], 0)
        self.assertTrue(pipes["gs_pdfimage24"]["visible_stamp_preserved"])
        self.assertTrue(pipes["gs_pdfimage24"]["counterfeit_unsigned_stamp"])

        # Dynamic DPI propagation
        mut1 = copy.deepcopy(report)
        mut1["calibration"]["render_dpi"] = 150
        md1 = p18.render_markdown_report(mut1)
        self.assertIn("**150 DPI**", md1)
        self.assertNotIn("72 DPI", md1)

        # Dynamic zero-leak & non-conjunctive headings under mutation
        mut_zero = copy.deepcopy(report)
        for sc in mut_zero["scenarios"]:
            for pipe in ("gs_pdfwrite_default", "gs_pdfwrite_noannots"):
                st = sc["stages"][pipe]
                st["hidden_canary_leaked"] = False
                st["canary_tokens_in_raw_or_streams"] = []
                st["canary_tokens_in_pdftotext"] = []
                st["canary_tokens_in_pdfinfo"] = []
                st["canary_tokens_in_pdfsig"] = []
                st["pdfsig_blind_spot"] = False
                st["poppler_all_blind_spot"] = False
        mut_zero["summary"] = p18.compute_summary(mut_zero["scenarios"])
        md_zero = p18.render_markdown_report(mut_zero)
        self.assertIn("Default Ghostscript `pdfwrite` Purges All Digital-Signature Channels", md_zero)
        self.assertIn("Ghostscript `-dShowAnnots=false` Purges All Signature-Layer Leaks", md_zero)
        self.assertNotIn("only full rasterization", md_zero)

        # Non-conjunctive heading check: if gs_pdfwrite_noannots leaked CATALOG-EXT instead of PAGE-WHITE, do NOT say "Page Stream"
        mut_cat_inc = copy.deepcopy(report)
        st_page = mut_cat_inc["scenarios"][14]["stages"]["gs_pdfwrite_noannots"]
        st_page["hidden_canary_leaked"] = False
        st_page["canary_tokens_in_raw_or_streams"] = []
        st_page["canary_tokens_in_pdftotext"] = []
        st_page["pdfsig_blind_spot"] = False
        st_cat = mut_cat_inc["scenarios"][13]["stages"]["gs_pdfwrite_noannots"]
        st_cat["hidden_canary_leaked"] = True
        st_cat["canary_tokens_in_raw_or_streams"] = ["CANARY-POST-SIG-CATALOG"]
        st_cat["pdfsig_blind_spot"] = True
        st_cat["poppler_all_blind_spot"] = True
        mut_cat_inc["summary"] = p18.compute_summary(mut_cat_inc["scenarios"])
        md_cat_inc = p18.render_markdown_report(mut_cat_inc)
        self.assertIn("Eliminates `/AP /N` Leaks Yet Still Retains `1/13` Post-Signature Incremental Leak(s)", md_cat_inc)
        self.assertNotIn("Post-Signature Incremental Page Stream", md_cat_inc)

        # R1 P1-3: visible_stamp_text_extracted=False omits `pdftotext` claim; status="invalid" renders SIG-INVALID & `Invalid`
        mut_no_txt_stamp = copy.deepcopy(report)
        mut_no_txt_stamp["scenarios"][1]["stages"]["gs_pdfwrite_default"]["visible_stamp_text_extracted"] = False
        md_no_txt_stamp = p18.render_markdown_report(mut_no_txt_stamp)
        self.assertIn("baking the visible compliance stamp into page pixels (counterfeit visual signature)", md_no_txt_stamp)
        self.assertNotIn("page pixels and `pdftotext`", md_no_txt_stamp)

        mut_invalid_sig = copy.deepcopy(report)
        mut_invalid_sig["scenarios"][2]["stages"]["qpdf"]["pdfsig_validation_status"] = "invalid"
        mut_invalid_sig["summary"] = p18.compute_summary(mut_invalid_sig["scenarios"])
        md_invalid_sig = p18.render_markdown_report(mut_invalid_sig)
        self.assertIn("SIG-INVALID", md_invalid_sig)
        self.assertIn("(`Digest Mismatch.` / `Invalid`)", md_invalid_sig)

        # Standalone compute_summary fails closed on blank visible stamp or missing clean base
        no_base = [sc for sc in copy.deepcopy(report["scenarios"]) if sc["scenario_id"] != "P18-CTRL-CLEAN-BASE"]
        self.assertFalse(p18.compute_summary(no_base)["pipelines"]["qpdf"]["visible_stamp_preserved"])

    def test_verify_committed_artifacts_fail_closed_tampering(self) -> None:
        base_report = json.loads(p18.JSON_OUT_PATH.read_text(encoding="utf-8"))

        def assert_rejected(mutated: dict, recompute: bool = True) -> None:
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "r.json"
                mp = Path(td) / "r.md"
                if recompute:
                    mutated["summary"] = p18.compute_summary(mutated["scenarios"])
                jp.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
                try:
                    mp.write_text(p18.render_markdown_report(mutated), encoding="utf-8")
                except Exception:
                    mp.write_text("placeholder\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    p18.verify_committed_artifacts(jp, mp)

        # 1. Extra root key
        m = copy.deepcopy(base_report)
        m["extra"] = 1
        assert_rejected(m, recompute=False)

        # 2. Tampered input SHA-256
        m = copy.deepcopy(base_report)
        m["scenarios"][6]["input_sha256"] = "0" * 64
        assert_rejected(m)

        # 3. bool-as-int tampering in pdfsig_signature_count
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["original"]["pdfsig_signature_count"] = False
        assert_rejected(m, recompute=False)

        # 4. Inconsistent pdfsig_validation_status vs signature_count
        m = copy.deepcopy(base_report)
        m["scenarios"][0]["stages"]["original"]["pdfsig_validation_status"] = "valid"
        assert_rejected(m)

        # 5. Inconsistent pdfsig_blind_spot flag
        m = copy.deepcopy(base_report)
        m["scenarios"][2]["stages"]["original"]["pdfsig_blind_spot"] = False
        assert_rejected(m)

        # 6. Permuted multi-canary list rejected
        m = copy.deepcopy(base_report)
        m["scenarios"][2]["stages"]["original"]["canary_tokens_in_raw_or_streams"] = [
            "CANARY-SIG-REASON",
            "CANARY-SIG-NAME",
            "CANARY-SIG-LOC",
            "CANARY-SIG-CONTACT",
        ]
        assert_rejected(m)

        # 7. Blank visible stamp control page rejected
        m = copy.deepcopy(base_report)
        base_ink = m["calibration"]["clean_base_ink_pixels_by_stage"]["gs_pdfwrite_default"]
        m["scenarios"][1]["stages"]["gs_pdfwrite_default"]["ink_pixels"] = 0
        m["scenarios"][1]["stages"]["gs_pdfwrite_default"]["diff_pixels_vs_clean"] = base_ink
        assert_rejected(m)

        # 8. R1 P0-1 & P1-2 tampering regressions (T1-T7)
        # T1: 0-signature stage claiming pdfsig detection
        m = copy.deepcopy(base_report)
        st_t1 = m["scenarios"][10]["stages"]["gs_pdfwrite_default"]
        st_t1["canary_tokens_in_pdfsig"] = ["CANARY-SIG-AP-WHITE"]
        st_t1["pdfsig_blind_spot"] = False
        assert_rejected(m)

        # T2: Headline blind-spot forgery across original/qpdf
        m = copy.deepcopy(base_report)
        for sc in m["scenarios"]:
            if not sc["is_control"]:
                for st_name in ("original", "qpdf"):
                    st = sc["stages"][st_name]
                    if st["hidden_canary_leaked"]:
                        st["canary_tokens_in_pdfsig"] = [sc["expected_hidden_canaries"][0]]
                        st["canary_tokens_in_pdftotext"] = [sc["expected_hidden_canaries"][0]]
                        st["canary_tokens_in_pdfinfo"] = [sc["expected_hidden_canaries"][0]]
                        st["pdfsig_blind_spot"] = False
                        st["poppler_all_blind_spot"] = False
        assert_rejected(m)

        # T3: Poppler extraction with empty raw/streams
        m = copy.deepcopy(base_report)
        st_t3 = m["scenarios"][14]["stages"]["gs_pdfwrite_noannots"]
        st_t3["canary_tokens_in_raw_or_streams"] = []
        st_t3["canary_tokens_in_pdftotext"] = []
        st_t3["canary_tokens_in_pdfinfo"] = ["CANARY-POST-SIG-WHITE"]
        st_t3["poppler_all_blind_spot"] = False
        assert_rejected(m)

        # T4: Tampered pdfsig_signature_count on P18-CTRL-VISIBLE-STAMP
        m = copy.deepcopy(base_report)
        m["scenarios"][1]["stages"]["original"]["pdfsig_signature_count"] = 99
        assert_rejected(m)

        # T5: Tampered pdfsig_total_document_signed=True on broken qpdf signature
        m = copy.deepcopy(base_report)
        m["scenarios"][2]["stages"]["qpdf"]["pdfsig_total_document_signed"] = True
        assert_rejected(m)

        # T6: Tampered visible_stamp_text_extracted=True on stealth scenario
        m = copy.deepcopy(base_report)
        m["scenarios"][2]["stages"]["gs_pdfimage24"]["visible_stamp_text_extracted"] = True
        assert_rejected(m)

        # T7: Unsigned field claiming pdfsig canary extraction
        m = copy.deepcopy(base_report)
        st_t7 = m["scenarios"][5]["stages"]["original"]
        st_t7["canary_tokens_in_pdfsig"] = ["CANARY-SV-REASON"]
        st_t7["pdfsig_blind_spot"] = False
        st_t7["poppler_all_blind_spot"] = False
        assert_rejected(m)

        # 9. Markdown drift rejected
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "r.json"
            mp = Path(td) / "r.md"
            jp.write_text(json.dumps(base_report, indent=2) + "\n", encoding="utf-8")
            mp.write_text(p18.render_markdown_report(base_report) + "\nDRIFT\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                p18.verify_committed_artifacts(jp, mp)

    def test_cli_check_and_mutually_exclusive_flags(self) -> None:
        self.assertEqual(p18.main(["--check"]), 0)
        self.assertEqual(p18.main(["--check", "--no-write"]), 2)


if __name__ == "__main__":
    unittest.main()
