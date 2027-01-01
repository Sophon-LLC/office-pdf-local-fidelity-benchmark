#!/usr/bin/env python3
"""Unit & live-E2E test suite for Phase 6 PDF Encryption & Decryption Hygiene Study."""
from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_pdf_encryption_hygiene_study as p6  # noqa: E402


class PdfEncryptionHygieneStudyTests(unittest.TestCase):
    def test_scenario_specs_cardinality_and_verified_corpus(self):
        blobs = p6._load_verified_pdf_corpus()
        self.assertEqual(len(p6.SCENARIO_SPECS), p6.EXPECTED_TOTAL_SCENARIOS)
        ids = [spec[0] for spec in p6.SCENARIO_SPECS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(frozenset(ids), p6.EXPECTED_SCENARIO_IDS)

        group_counts: dict[str, int] = {}
        for spec in p6.SCENARIO_SPECS:
            sid, group, src_id, cipher, expected_r, pw_mode, clear_meta, restrict_p, canary, visible, exp_out, desc = spec
            self.assertIn(group, p6.VALID_GROUPS)
            self.assertIn(src_id, blobs)
            self.assertIn(cipher, p6.VALID_CIPHERS)
            self.assertIn(expected_r, p6.VALID_REVISIONS)
            self.assertIn(pw_mode, p6.VALID_PASSWORD_MODES)
            self.assertIsInstance(clear_meta, bool)
            self.assertIsInstance(restrict_p, bool)
            self.assertTrue(canary and visible and desc)
            self.assertIn(exp_out, p6.VALID_OUTCOMES)
            group_counts[group] = group_counts.get(group, 0) + 1
        self.assertEqual(group_counts, p6.EXPECTED_GROUP_COUNTS)

    def test_committed_artifacts_match_check_and_renderer(self):
        committed = p6.verify_committed_artifacts()
        s = committed["summary"]

        self.assertEqual(committed["schema_version"], p6.SCHEMA_VERSION)
        self.assertEqual(committed["study"], p6.STUDY_NAME)
        self.assertTrue(s["verification_passed"])
        self.assertTrue(s["ids_exact"])
        self.assertEqual(s["expected_total_scenarios"], 12)
        self.assertEqual(s["total_scenarios"], 12)
        self.assertEqual(s["input_precheck_ok_count"], 12)
        self.assertEqual(s["scenarios_passed"], 12)
        self.assertEqual(s["owner_drm_scenarios"], 4)
        self.assertEqual(s["owner_drm_stripped_nopw_count"], 4)
        self.assertEqual(s["user_encmeta_scenarios"], 2)
        self.assertEqual(s["user_encmeta_zero_plaintext_count"], 2)
        self.assertEqual(s["user_clearmeta_scenarios"], 2)
        self.assertEqual(s["user_clearmeta_xmp_exposed_count"], 2)
        self.assertTrue(s["user_password_stripped_owner_drm_verified"])
        self.assertTrue(s["gs_silent_blank_trap_verified"])
        self.assertEqual(s["decryption_hygiene_scenarios"], 2)
        self.assertEqual(s["qpdf_decrypt_preserved_hidden_leak_count"], 2)
        self.assertEqual(s["gs_decrypt_removed_crop_or_form_count"], 2)
        self.assertTrue(s["gs_decrypt_still_leaked_blackbox_overlay"])

        self.assertEqual(p6.main(["--check"]), 0)

    def test_parse_qpdf_show_encryption_and_build_encrypt_cmd(self):
        sample_r6 = (
            "File is encrypted\n"
            "R = 6\n"
            "P = -3904\n"
            "User password = \n"
            "extract for accessibility: allowed\n"
            "extract for any purpose: not allowed\n"
            "print low resolution: not allowed\n"
            "print high resolution: not allowed\n"
            "modify document assembly: not allowed\n"
            "modify forms: not allowed\n"
            "modify annotations: not allowed\n"
            "modify other: not allowed\n"
            "modify anything: not allowed\n"
            "stream encryption method: AESv3\n"
        )
        parsed = p6._parse_qpdf_show_encryption(sample_r6)
        self.assertEqual(parsed["observed_r"], 6)
        self.assertTrue(parsed["extract_restricted"])
        self.assertTrue(parsed["print_restricted"])
        self.assertTrue(parsed["modify_restricted"])

        sample_open = "File is not encrypted\n"
        parsed_open = p6._parse_qpdf_show_encryption(sample_open)
        self.assertIsNone(parsed_open["observed_r"])
        self.assertFalse(parsed_open["extract_restricted"])
        self.assertFalse(parsed_open["print_restricted"])
        self.assertFalse(parsed_open["modify_restricted"])

        # P2-4: --print=low (low allowed, high not allowed) must NOT set print_restricted=True
        sample_low_print = (
            "R = 6\n"
            "extract for any purpose: not allowed\n"
            "print low resolution: allowed\n"
            "print high resolution: not allowed\n"
            "modify anything: not allowed\n"
        )
        parsed_low = p6._parse_qpdf_show_encryption(sample_low_print)
        self.assertFalse(parsed_low["print_restricted"])

        # RC4-40 & RC4-128 must place --allow-weak-crypto BEFORE --encrypt
        cmd_rc40 = p6._build_qpdf_encrypt_cmd(
            "qpdf", Path("in.pdf"), Path("out.pdf"), "RC4-40", "owner_only", False, True
        )
        self.assertLess(cmd_rc40.index("--allow-weak-crypto"), cmd_rc40.index("--encrypt"))
        self.assertIn("--extract=n", cmd_rc40)
        self.assertIn("--modify=n", cmd_rc40)
        self.assertIn("--print=n", cmd_rc40)
        self.assertIn("--annotate=n", cmd_rc40)

        cmd_rc128 = p6._build_qpdf_encrypt_cmd(
            "qpdf", Path("in.pdf"), Path("out.pdf"), "RC4-128", "owner_only", False, True
        )
        self.assertLess(cmd_rc128.index("--allow-weak-crypto"), cmd_rc128.index("--encrypt"))
        self.assertIn("--use-aes=n", cmd_rc128)
        self.assertIn("--accessibility=n", cmd_rc128)

        cmd_aes256_cm = p6._build_qpdf_encrypt_cmd(
            "qpdf", Path("in.pdf"), Path("out.pdf"), "AES-256", "user_and_owner", True, False
        )
        self.assertNotIn("--allow-weak-crypto", cmd_aes256_cm)
        self.assertNotIn("--accessibility=n", cmd_aes256_cm)
        self.assertIn("--cleartext-metadata", cmd_aes256_cm)
        self.assertEqual(cmd_aes256_cm[cmd_aes256_cm.index("--encrypt") + 1], p6.SYNTH_USER_PASS)

        with self.assertRaises(ValueError):
            p6._build_qpdf_encrypt_cmd("qpdf", Path("in.pdf"), Path("out.pdf"), "RC4-256", "owner_only", False, False)

    def test_classify_scenario_outcome_and_dynamic_markdown_mutations(self):
        committed = p6.verify_committed_artifacts()

        # 1. Wrong R -> unexpected
        bad_r = copy.deepcopy(committed)
        bad_r["scenarios"][0]["metrics"]["observed_r"] = 4
        obs_r = p6.classify_scenario_outcome(
            bad_r["scenarios"][0]["group"],
            bad_r["scenarios"][0]["id"],
            bad_r["scenarios"][0]["expected_r"],
            bad_r["scenarios"][0]["cleartext_metadata"],
            bad_r["scenarios"][0]["restrict_permissions"],
            bad_r["scenarios"][0]["metrics"],
        )
        self.assertEqual(obs_r, "unexpected")

        # 2. Mutate P6-GS-SILENT-BLANK-TRAP so gs fails closed by default -> MISMATCH + invariant NO
        mut_gs = copy.deepcopy(committed)
        gs_sc = next(sc for sc in mut_gs["scenarios"] if sc["id"] == "P6-GS-SILENT-BLANK-TRAP")
        gs_sc["metrics"]["gs_nopw_rc"] = 1
        gs_sc["metrics"]["gs_nopw_still_encrypted"] = None
        gs_sc["observed_outcome"] = "unexpected"
        gs_sc["outcome_ok"] = False
        gs_sc["scenario_passed"] = False
        rep_gs = p6.evaluate_study_summary(mut_gs["scenarios"], mut_gs["environment"])
        self.assertFalse(rep_gs["summary"]["gs_silent_blank_trap_verified"])
        self.assertFalse(rep_gs["summary"]["verification_passed"])
        md_gs = p6.render_encryption_hygiene_markdown(rep_gs)
        self.assertIn("**MISMATCH**", md_gs)
        self.assertIn("Ghostscript silent blank-page check", md_gs)
        self.assertNotIn("Always pass `-dPDFSTOPONERROR`", md_gs)

        # 3. Mutate P6-DEC-HYGIENE-CROPBOX so qpdf_decrypt fails -> never claims "DRM stripped",
        #    and P2-2: gs_decrypt_removed_crop_or_form_count remains 2 (decoupled from qpdf)!
        mut_dec = copy.deepcopy(committed)
        dec_sc = next(sc for sc in mut_dec["scenarios"] if sc["id"] == "P6-DEC-HYGIENE-CROPBOX")
        dec_sc["metrics"]["qpdf_decrypt_nopw_rc"] = 2
        dec_sc["metrics"]["qpdf_decrypt_nopw_still_encrypted"] = None
        dec_sc["metrics"]["qpdf_decrypt_nopw_canary_recovered"] = None
        dec_sc["metrics"]["qpdf_decrypt_nopw_visible_preserved"] = None
        dec_sc["observed_outcome"] = "unexpected"
        dec_sc["outcome_ok"] = False
        dec_sc["scenario_passed"] = False
        rep_dec = p6.evaluate_study_summary(mut_dec["scenarios"], mut_dec["environment"])
        self.assertEqual(rep_dec["summary"]["qpdf_decrypt_preserved_hidden_leak_count"], 1)
        self.assertEqual(rep_dec["summary"]["gs_decrypt_removed_crop_or_form_count"], 2)
        md_dec = p6.render_encryption_hygiene_markdown(rep_dec)
        crop_row = next(ln for ln in md_dec.splitlines() if "`P6-DEC-HYGIENE-CROPBOX`" in ln)
        self.assertIn("`rc=2` · canary=n/a", crop_row)
        self.assertIn("| FAIL |", crop_row)

        # 3b. P1-2(1): When gs fails on Group D, table must show canary=n/a (never canary=removed)
        mut_dec_gs = copy.deepcopy(committed)
        dec_gs_sc = next(sc for sc in mut_dec_gs["scenarios"] if sc["id"] == "P6-DEC-HYGIENE-CROPBOX")
        dec_gs_sc["metrics"]["gs_nopw_rc"] = 1
        dec_gs_sc["metrics"]["gs_nopw_output_exists"] = False
        dec_gs_sc["metrics"]["gs_nopw_still_encrypted"] = None
        dec_gs_sc["metrics"]["gs_nopw_visible_preserved"] = False
        dec_gs_sc["metrics"]["gs_nopw_canary_recovered"] = False
        dec_gs_sc["observed_outcome"] = "unexpected"
        dec_gs_sc["outcome_ok"] = False
        dec_gs_sc["scenario_passed"] = False
        rep_dec_gs = p6.evaluate_study_summary(mut_dec_gs["scenarios"], mut_dec_gs["environment"])
        self.assertEqual(rep_dec_gs["summary"]["gs_decrypt_removed_crop_or_form_count"], 1)
        md_dec_gs = p6.render_encryption_hygiene_markdown(rep_dec_gs)
        crop_gs_row = next(ln for ln in md_dec_gs.splitlines() if "`P6-DEC-HYGIENE-CROPBOX`" in ln)
        self.assertIn("`rc=1` · canary=n/a", crop_gs_row)
        self.assertNotIn("`rc=1` · canary=removed", crop_gs_row)

        # 3c. P1-2(2): Mutating P6-USER-AES-256-CLEARMETA removes "(including AES-256)" from intro prose
        mut_cm256 = copy.deepcopy(committed)
        cm256_sc = next(sc for sc in mut_cm256["scenarios"] if sc["id"] == "P6-USER-AES-256-CLEARMETA")
        cm256_sc["metrics"]["raw_xmp_plaintext_exposed"] = False
        cm256_sc["metrics"]["raw_canary_plaintext_exposed"] = False
        cm256_sc["metrics"]["raw_encrypt_metadata_false_flag"] = False
        cm256_sc["observed_outcome"] = "unexpected"
        cm256_sc["outcome_ok"] = False
        cm256_sc["scenario_passed"] = False
        rep_cm256 = p6.evaluate_study_summary(mut_cm256["scenarios"], mut_cm256["environment"])
        md_cm256 = p6.render_encryption_hygiene_markdown(rep_cm256)
        self.assertNotIn("(including AES-256)", md_cm256)

        # 3d. P1-2(3): Group B table never claims User-PW Decrypt OK when visible/canary failed,
        #     and never claims "Encrypted" when encrypted_qpdf_is_encrypted=False
        mut_gb = copy.deepcopy(committed)
        gb_sc = next(sc for sc in mut_gb["scenarios"] if sc["id"] == "P6-USER-AES-128-ENCMETA")
        gb_sc["metrics"]["encrypted_qpdf_is_encrypted"] = False
        gb_sc["metrics"]["observed_r"] = None
        gb_sc["metrics"]["qpdf_decrypt_upw_visible_preserved"] = False
        gb_sc["metrics"]["qpdf_decrypt_upw_canary_recovered"] = False
        gb_sc["observed_outcome"] = "unexpected"
        gb_sc["outcome_ok"] = False
        gb_sc["scenario_passed"] = False
        rep_gb = p6.evaluate_study_summary(mut_gb["scenarios"], mut_gb["environment"])
        md_gb = p6.render_encryption_hygiene_markdown(rep_gb)
        gb_row = next(ln for ln in md_gb.splitlines() if "`P6-USER-AES-128-ENCMETA`" in ln)
        self.assertIn("| Not encrypted | Not encrypted | `FAIL` | FAIL |", gb_row)

        # 4. Mutate P6-USER-AES-256-DRM-STRIP -> invariant NO in summary & takeaways
        mut_upw = copy.deepcopy(committed)
        upw_sc = next(sc for sc in mut_upw["scenarios"] if sc["id"] == "P6-USER-AES-256-DRM-STRIP")
        upw_sc["metrics"]["qpdf_decrypt_upw_still_encrypted"] = True
        upw_sc["observed_outcome"] = "unexpected"
        upw_sc["outcome_ok"] = False
        upw_sc["scenario_passed"] = False
        rep_upw = p6.evaluate_study_summary(mut_upw["scenarios"], mut_upw["environment"])
        self.assertFalse(rep_upw["summary"]["user_password_stripped_owner_drm_verified"])
        md_upw = p6.render_encryption_hygiene_markdown(rep_upw)
        self.assertIn("User-password owner-DRM stripping check", md_upw)

    def test_verify_committed_artifacts_fails_closed_on_tampering(self):
        committed = p6.verify_committed_artifacts()
        committed_md = p6.OUT_MD_PATH.read_text(encoding="utf-8")

        def _assert_rejected(mut_json: dict, mut_md: str | None = None):
            with tempfile.TemporaryDirectory() as td:
                jp = Path(td) / "study.json"
                mp = Path(td) / "STUDY.md"
                jp.write_text(json.dumps(mut_json, indent=2) + "\n", encoding="utf-8")
                mp.write_text(committed_md if mut_md is None else mut_md, encoding="utf-8")
                with self.assertRaises(ValueError):
                    p6.verify_committed_artifacts(jp, mp)

        # Extra root key
        m = copy.deepcopy(committed)
        m["extra"] = 1
        _assert_rejected(m)

        # Bad environment (multiline)
        m = copy.deepcopy(committed)
        m["environment"]["qpdf"] = "qpdf 12\ninjected"
        _assert_rejected(m)

        # Extra scenario key
        m = copy.deepcopy(committed)
        m["scenarios"][0]["extra_key"] = True
        _assert_rejected(m)

        # Bool-for-int coercion in expected_r
        m = copy.deepcopy(committed)
        m["scenarios"][0]["expected_r"] = True
        _assert_rejected(m)

        # Tampered input_sha256
        m = copy.deepcopy(committed)
        m["scenarios"][0]["input_sha256"] = "0" * 64
        _assert_rejected(m)

        # Missing metrics key
        m = copy.deepcopy(committed)
        del m["scenarios"][0]["metrics"]["gs_nopw_still_encrypted"]
        _assert_rejected(m)

        # Invalid observed_r when encrypted_qpdf_is_encrypted=False
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["encrypted_qpdf_is_encrypted"] = False
        _assert_rejected(m)

        # Non-null user-only field on owner_only scenario
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["qpdf_decrypt_upw_rc"] = 0
        _assert_rejected(m)

        # qpdf_decrypt_nopw_rc != 0 with non-null still_encrypted
        m = copy.deepcopy(committed)
        m["scenarios"][4]["metrics"]["qpdf_decrypt_nopw_still_encrypted"] = True
        _assert_rejected(m)

        # gs_nopw_output_exists=False with gs_nopw_visible_preserved=True
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["gs_nopw_output_exists"] = False
        m["scenarios"][0]["metrics"]["gs_nopw_still_encrypted"] = None
        _assert_rejected(m)

        # gs_nopw_still_encrypted non-null when gs_nopw_rc != 0
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["gs_nopw_rc"] = 1
        _assert_rejected(m)

        # R1 P1-1(1): Unchecked gs_* confidentiality bypass on Group B & DRM-STRIP must fail --check
        m = copy.deepcopy(committed)
        m["scenarios"][4]["metrics"]["gs_nopw_visible_preserved"] = True
        m["scenarios"][4]["metrics"]["gs_nopw_canary_recovered"] = True
        _assert_rejected(m)

        m = copy.deepcopy(committed)
        m["scenarios"][8]["metrics"]["gs_stop_on_error_nopw_rc"] = 0
        _assert_rejected(m)

        # R1 P1-1(2): Unchecked qpdf_decrypt_upw_* on P6-GS-SILENT-BLANK-TRAP must fail --check
        m = copy.deepcopy(committed)
        m["scenarios"][9]["metrics"]["qpdf_decrypt_upw_rc"] = 2
        m["scenarios"][9]["metrics"]["qpdf_decrypt_upw_still_encrypted"] = None
        m["scenarios"][9]["metrics"]["qpdf_decrypt_upw_canary_recovered"] = None
        m["scenarios"][9]["metrics"]["qpdf_decrypt_upw_visible_preserved"] = None
        _assert_rejected(m)

        # R1 P1-1(3): Flipping restrict flags on unrestricted scenario must fail --check
        m = copy.deepcopy(committed)
        m["scenarios"][4]["metrics"]["extract_restricted"] = True
        _assert_rejected(m)

        # R1 P1-1(4): Flipping raw_* flags on cleartext_metadata=False non-Group-B scenario must fail --check
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["raw_xmp_plaintext_exposed"] = True
        _assert_rejected(m)
        m = copy.deepcopy(committed)
        m["scenarios"][9]["metrics"]["raw_canary_plaintext_exposed"] = True
        _assert_rejected(m)

        # R1 P1-1(5): gs_nopw_rc != 0 with gs_nopw_visible_preserved=True must fail schema validation
        m = copy.deepcopy(committed)
        m["scenarios"][5]["metrics"]["gs_nopw_rc"] = 1
        m["scenarios"][5]["metrics"]["gs_nopw_still_encrypted"] = None
        m["scenarios"][5]["metrics"]["gs_nopw_visible_preserved"] = True
        _assert_rejected(m)

        # R1 P2-5: Impossible encrypted_bytes or out-of-range exit code or owner_only pdfinfo_nopw_rc != 0
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["encrypted_bytes"] = 1
        _assert_rejected(m)
        m = copy.deepcopy(committed)
        m["scenarios"][0]["metrics"]["pdfinfo_nopw_rc"] = 2
        _assert_rejected(m)
        m = copy.deepcopy(committed)
        m["scenarios"][4]["metrics"]["pdfinfo_nopw_rc"] = 999999
        _assert_rejected(m)

        # R1 P2-1: _pdf_has_marker_via_cli accepts qpdf exit code 3 (succeeded with warnings)
        with tempfile.TemporaryDirectory() as td:
            fake_pdf = Path(td) / "warn.pdf"
            fake_pdf.write_bytes(b"%PDF-1.4\nplaceholder")
            uncomp_pdf = fake_pdf.with_name("warn.uncomp.pdf")

            def _fake_run_cmd(cmd, timeout=45):
                if "--stream-data=uncompress" in cmd:
                    uncomp_pdf.write_bytes(b"%PDF-1.4\n(SYNTH-WARN-CANARY)")
                    return mock.Mock(returncode=3, stdout=b"", stderr=b"warning")
                return mock.Mock(returncode=1, stdout=b"", stderr=b"")

            with mock.patch.object(p6, "_run_cmd", side_effect=_fake_run_cmd):
                self.assertTrue(
                    p6._pdf_has_marker_via_cli(fake_pdf, "SYNTH-WARN-CANARY", "qpdf", "pdfinfo", "pdftotext")
                )
            self.assertFalse(uncomp_pdf.exists())

        # Extra summary key
        m = copy.deepcopy(committed)
        m["summary"]["extra_summary"] = 0
        _assert_rejected(m)

        # Bool-for-int coercion in summary
        m = copy.deepcopy(committed)
        m["summary"]["owner_drm_stripped_nopw_count"] = True
        _assert_rejected(m)

        # Markdown drift
        _assert_rejected(committed, committed_md + "\n<!-- drift -->\n")

        # Dynamic OUT_JSON_PATH patching + CLI error handling
        with tempfile.TemporaryDirectory() as td:
            bad_json = Path(td) / "missing.json"
            with mock.patch.object(p6, "OUT_JSON_PATH", bad_json):
                self.assertEqual(p6.main(["--check"]), 1)

        self.assertEqual(p6.main(["--check", "--no-write"]), 2)

        with mock.patch.object(p6, "verify_committed_artifacts", side_effect=PermissionError("denied")):
            self.assertEqual(p6.main(["--check"]), 1)

        with mock.patch.object(p6, "run_pdf_encryption_hygiene_study", side_effect=RuntimeError("missing tool")):
            self.assertEqual(p6.main(["--no-write"]), 1)

    def test_live_pdf_encryption_hygiene_invariants_if_tools_present(self):
        required = ("qpdf", "gs", "pdfinfo", "pdftotext")
        missing = [t for t in required if not shutil.which(t)]
        if missing:
            self.skipTest(f"Missing CLI tools for live E2E test: {', '.join(missing)}")

        report = p6.run_pdf_encryption_hygiene_study(write_reports=False)
        s = report["summary"]
        self.assertTrue(s["verification_passed"], f"Live Phase 6 verification failed: {s}")
        self.assertEqual(s["total_scenarios"], 12)
        self.assertEqual(s["scenarios_passed"], 12)
        self.assertEqual(s["owner_drm_stripped_nopw_count"], 4)
        self.assertEqual(s["user_encmeta_zero_plaintext_count"], 2)
        self.assertEqual(s["user_clearmeta_xmp_exposed_count"], 2)
        self.assertTrue(s["user_password_stripped_owner_drm_verified"])
        self.assertTrue(s["gs_silent_blank_trap_verified"])
        self.assertEqual(s["qpdf_decrypt_preserved_hidden_leak_count"], 2)
        self.assertEqual(s["gs_decrypt_removed_crop_or_form_count"], 2)
        self.assertTrue(s["gs_decrypt_still_leaked_blackbox_overlay"])

        # Rendered Markdown from live run is clean and passes verify_committed_artifacts in temp dir
        live_md = p6.render_encryption_hygiene_markdown(report)
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "live.json"
            mp = Path(td) / "live.md"
            jp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            mp.write_text(live_md, encoding="utf-8")
            verified = p6.verify_committed_artifacts(jp, mp)
            self.assertTrue(verified["summary"]["verification_passed"])


if __name__ == "__main__":
    unittest.main()
