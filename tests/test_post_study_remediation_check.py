#!/usr/bin/env python3
"""Unit, determinism, qpdf syntax, strict schema, identity, exit-code, and mutation tests for Phase 1.1 Addendum."""
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_post_study_remediation_check as addendum  # noqa: E402
import run_redaction_reliability_study as phase1  # noqa: E402


EXISTING_CORPUS_PDF = Path(ROOT) / "corpus" / "PDF-01-cropbox-hidden-margin-trap.pdf"
EXISTING_CORPUS_BYTES = EXISTING_CORPUS_PDF.stat().st_size
OTHER_CORPUS_PDF = Path(ROOT) / "corpus" / "PDF-02-black-box-fake-redaction.pdf"


def _valid_cli_payload(
    file: str | None = None,
    byte_size: int | None = None,
    risk: str = "clean",
    findings: list[str] | None = None,
    overlay: bool = False,
    img_only: bool = False,
    img_count: int = 0,
    spans_count: int = 2,
    canary_found: bool | None = None,
    failed_count: int = 0,
    fail_on: str = "none",
    highest_risk: str | None = None,
    failed: bool = False,
    valid_pdf_header: bool = True,
) -> dict:
    return {
        "checked_count": 1,
        "failed_count": failed_count,
        "error_count": 0,
        "fail_on": fail_on,
        "highest_risk": risk if highest_risk is None else highest_risk,
        "results": [
            {
                "file": str(EXISTING_CORPUS_PDF) if file is None else file,
                "bytes": EXISTING_CORPUS_BYTES if byte_size is None else byte_size,
                "failed": failed,
                "valid_pdf_header": valid_pdf_header,
                "risk_level": risk,
                "findings": list(findings or []),
                "signals": {
                    "eof_markers": 1,
                    "cmap_fonts_decoded": 0,
                    "image_xobjects_count": img_count,
                    "extracted_text_spans_count": spans_count,
                    "image_only_unverified_without_ocr": img_only,
                    "has_xmp_metadata": False,
                    "has_acroform": False,
                    "has_annotations": False,
                    "has_cropbox_and_mediabox": False,
                    "possible_overlay_redaction_risk": overlay,
                    "canary_found_in_bytes": canary_found,
                },
            }
        ],
    }


class PostStudyRemediationCheckTest(unittest.TestCase):
    def test_adversarial_regression_pdfs_are_deterministic_and_qpdf_clean(self):
        first = addendum.generate_adversarial_regression_blobs()
        second = addendum.generate_adversarial_regression_blobs()
        self.assertEqual(set(first.keys()), set(second.keys()))
        self.assertEqual(len(first), 6)
        for key, blob in first.items():
            self.assertEqual(
                hashlib.sha256(blob).hexdigest(),
                hashlib.sha256(second[key]).hexdigest(),
                f"Non-deterministic bytes for {key}",
            )

        if not shutil.which("qpdf"):
            self.skipTest("qpdf not installed")
        with tempfile.TemporaryDirectory() as td:
            for key, blob in first.items():
                p = Path(td) / f"{key}.pdf"
                p.write_bytes(blob)
                self.assertEqual(phase1._qpdf_check(p), "ok", f"{key} failed qpdf --check")

    def test_candidate_runner_fails_closed_on_malformed_or_incomplete_payloads(self):
        bad_cases = [
            (2, "", None),
            (0, "not-json", None),
            (0, json.dumps({"error_count": 0, "results": []}), None),
            (0, json.dumps({"error_count": 1, "results": [_valid_cli_payload()["results"][0]]}), None),
            (0, json.dumps({"error_count": 0, "results": [{}]}), None),
            (0, json.dumps({"error_count": 0, "results": [_valid_cli_payload()["results"][0], _valid_cli_payload()["results"][0]]}), None),
        ]
        # Missing signals object
        no_sig = _valid_cli_payload()
        del no_sig["results"][0]["signals"]
        bad_cases.append((0, json.dumps(no_sig), None))

        # Missing required boolean signal
        miss_bool = _valid_cli_payload()
        del miss_bool["results"][0]["signals"]["possible_overlay_redaction_risk"]
        bad_cases.append((0, json.dumps(miss_bool), None))

        # Non-boolean string "false" for canary_found_in_bytes on canary pass
        str_canary = _valid_cli_payload(canary_found="false")  # type: ignore[arg-type]
        bad_cases.append((0, json.dumps(str_canary), "SYNTH-CANARY-1"))

        # Unrecognized risk_level
        bad_risk = _valid_cli_payload(risk="unknown")
        bad_cases.append((0, json.dumps(bad_risk), None))

        # Non-list findings
        bad_findings = _valid_cli_payload()
        bad_findings["results"][0]["findings"] = "HIGH: nope"
        bad_cases.append((0, json.dumps(bad_findings), None))

        # P2-R2-01 & P2-01: replayed file mismatch, unresolvable '..' path, missing file, or wrong/bool byte size MUST be rejected
        bad_file = _valid_cli_payload(file=str(OTHER_CORPUS_PDF))
        bad_cases.append((0, json.dumps(bad_file), None))
        unresolvable_dotdot = _valid_cli_payload(file=f"{EXISTING_CORPUS_PDF.parent}/nonexistent/../{EXISTING_CORPUS_PDF.name}")
        bad_cases.append((0, json.dumps(unresolvable_dotdot), None))
        missing_file = _valid_cli_payload()
        del missing_file["results"][0]["file"]
        bad_cases.append((0, json.dumps(missing_file), None))
        bad_bytes = _valid_cli_payload(byte_size=EXISTING_CORPUS_BYTES + 1)
        bad_cases.append((0, json.dumps(bad_bytes), None))
        bool_bytes = _valid_cli_payload(byte_size=True)  # type: ignore[arg-type]
        bad_cases.append((0, json.dumps(bool_bytes), None))

        # P1-02: contradictory failure metadata MUST be rejected individually
        bad_cases.append((0, json.dumps(_valid_cli_payload(failed_count=1)), None))
        bad_cases.append((0, json.dumps(_valid_cli_payload(fail_on="high")), None))
        bad_cases.append((0, json.dumps(_valid_cli_payload(risk="clean", highest_risk="high")), None))
        bad_cases.append((0, json.dumps(_valid_cli_payload(failed=True)), None))
        bad_cases.append((0, json.dumps(_valid_cli_payload(valid_pdf_header=False)), None))
        bad_exceeded = _valid_cli_payload()
        bad_exceeded["results"][0]["exceeded"] = True
        bad_cases.append((0, json.dumps(bad_exceeded), None))
        bad_unreadable = _valid_cli_payload()
        bad_unreadable["results"][0]["signals"]["is_invalid_or_unreadable"] = True
        bad_cases.append((0, json.dumps(bad_unreadable), None))
        bad_reason = _valid_cli_payload()
        bad_reason["results"][0]["signals"]["invalid_reason"] = "corrupt stream"
        bad_cases.append((0, json.dumps(bad_reason), None))
        missing_checked = _valid_cli_payload()
        del missing_checked["checked_count"]
        bad_cases.append((0, json.dumps(missing_checked), None))

        for rc, out, canary in bad_cases:
            with patch.object(addendum.subprocess, "run", return_value=CompletedProcess([], rc, out, "err")):
                with self.assertRaises(RuntimeError):
                    addendum._run_candidate_audit_raw(
                        EXISTING_CORPUS_PDF,
                        "/usr/bin/true",
                        canary=canary,
                        expected_bytes=EXISTING_CORPUS_BYTES,
                    )

        # P2-01: missing fixture file and boolean expected_bytes MUST be rejected even with a mocked CLI
        with patch.object(
            addendum.subprocess,
            "run",
            return_value=CompletedProcess([], 0, json.dumps(_valid_cli_payload()), ""),
        ):
            with self.assertRaises(RuntimeError):
                addendum._run_candidate_audit_raw(Path(ROOT) / "corpus" / "DOES-NOT-EXIST.pdf", "/usr/bin/true")
            with self.assertRaises(RuntimeError):
                addendum._run_candidate_audit_raw(
                    EXISTING_CORPUS_PDF,
                    "/usr/bin/true",
                    expected_bytes=True,  # type: ignore[arg-type]
                )

    def test_phase1_fixture_identity_verification_rejects_drift_and_mismatches(self):
        baseline = json.loads(addendum.BASELINE_JSON_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            local_specs = addendum._build_phase1_fixture_specs(Path(td))
            verified = addendum._verify_phase1_fixture_identity(baseline["detection_cases"], local_specs)
            self.assertEqual(len(verified), 16)

            # Hash drift
            mut_hash = copy.deepcopy(local_specs)
            mut_hash[0]["sha256_12"] = "000000000000"
            with self.assertRaises(RuntimeError):
                addendum._verify_phase1_fixture_identity(baseline["detection_cases"], mut_hash)

            # Byte size drift
            mut_bytes = copy.deepcopy(local_specs)
            mut_bytes[0]["bytes"] += 1
            with self.assertRaises(RuntimeError):
                addendum._verify_phase1_fixture_identity(baseline["detection_cases"], mut_bytes)

            # Group drift
            mut_group = copy.deepcopy(local_specs)
            mut_group[0]["group"] = "benign_control"
            with self.assertRaises(RuntimeError):
                addendum._verify_phase1_fixture_identity(baseline["detection_cases"], mut_group)

            # Canary drift
            mut_canary = copy.deepcopy(local_specs)
            mut_canary[0]["expected_canary"] = "WRONG-CANARY"
            with self.assertRaises(RuntimeError):
                addendum._verify_phase1_fixture_identity(baseline["detection_cases"], mut_canary)

            # Duplicate baseline ID
            dup_base = copy.deepcopy(baseline["detection_cases"])
            dup_base.append(copy.deepcopy(dup_base[0]))
            with self.assertRaises(RuntimeError):
                addendum._verify_phase1_fixture_identity(dup_base, local_specs)

            # Missing local ID
            with self.assertRaises(RuntimeError):
                addendum._verify_phase1_fixture_identity(baseline["detection_cases"], local_specs[:-1])

            # Unexpected local ID
            extra_local = copy.deepcopy(local_specs)
            extra_local.append({**local_specs[0], "id": "UNEXPECTED-99"})
            with self.assertRaises(RuntimeError):
                addendum._verify_phase1_fixture_identity(baseline["detection_cases"], extra_local)

    def test_committed_phase1_1_artifacts_match_generator_and_mutations(self):
        json_path = Path(ROOT) / "results" / "phase-1.1-post-study-verification.json"
        md_path = Path(ROOT) / "results" / "PHASE-1.1-POST-STUDY-VERIFICATION.md"
        data = json.loads(json_path.read_text(encoding="utf-8"))
        md_committed = md_path.read_text(encoding="utf-8")

        self.assertEqual(data["summary"]["phase1_total_cases"], 16)
        self.assertEqual(data["summary"]["phase1_fixture_identity_verified"], "16/16")
        self.assertEqual(data["summary"]["baseline_benign_false_positives"], "2/8")
        self.assertEqual(data["summary"]["candidate_benign_false_positives"], "0/8")
        self.assertEqual(data["summary"]["adversarial_pass_rate"], "6/6")
        self.assertTrue(data["summary"]["verification_passed"])
        self.assertEqual(addendum.render_post_study_markdown(data), md_committed)

        # Mutation proof: when regressions fail, Markdown MUST drop affirmative pass claims and emit VERIFICATION FAILED
        mut = copy.deepcopy(data)
        mut["summary"]["candidate_benign_false_positives"] = "1/8"
        mut["summary"]["candidate_fp_cases"] = ["STUDY-FP-BLACK-TABLE"]
        mut["summary"]["adversarial_passed_cases"] = 5
        mut["summary"]["adversarial_pass_rate"] = "5/6"
        mut["summary"]["verification_passed"] = False
        mut["adversarial_regressions"][0]["passed"] = False
        mut["adversarial_regressions"][0]["actual_risk"] = "clean"
        for row in mut["phase1_comparisons"]:
            if row["id"] == "STUDY-IMG-01":
                row["candidate_risk"] = "clean"
                row["candidate_findings"] = 0
                row["candidate_image_only_signal"] = False
        md_mut = addendum.render_post_study_markdown(mut)
        self.assertIn("**`1/8`** (`STUDY-FP-BLACK-TABLE`)", md_mut)
        self.assertNotIn("**`0/8`**", md_mut)
        self.assertIn("**`5/6`** passed", md_mut)
        self.assertIn("**FAIL**", md_mut)
        self.assertIn("**VERIFICATION FAILED**: Only **5/6**", md_mut)
        self.assertIn("`ADV-MULTI-TR-01`", md_mut)
        self.assertNotIn("confirming that none of these", md_mut)
        self.assertIn("`image_only_unverified_without_ocr=False`", md_mut)

    def test_main_exits_nonzero_when_verification_fails(self):
        fake_report = {
            "summary": {"verification_passed": False, "adversarial_pass_rate": "5/6"},
        }
        with patch.object(addendum, "run_post_study_verification", return_value=fake_report):
            with patch.object(sys, "argv", ["run_post_study_remediation_check.py", "--candidate-bin", "fake", "--candidate-ref", "fake", "--no-write"]):
                with self.assertRaises(SystemExit) as cm:
                    addendum.main()
                self.assertEqual(cm.exception.code, 1)

    def test_adv_regression_specs_rejects_omission_duplication_or_substitution(self):
        # P2-02: omitting, duplicating, or coordinated renaming (unknown ID or Phase 1 collision) MUST fail closed
        orig_blobs = addendum.generate_adversarial_regression_blobs()
        last_spec = addendum.ADV_REGRESSION_SPECS[-1]

        bad_spec_variants = [
            (addendum.ADV_REGRESSION_SPECS[:-1], orig_blobs),
            ((*addendum.ADV_REGRESSION_SPECS[:-1], addendum.ADV_REGRESSION_SPECS[-2]), orig_blobs),
        ]
        for renamed_id in ("ADV-UNKNOWN-99", "PDF-01"):
            renamed_specs = (*addendum.ADV_REGRESSION_SPECS[:-1], (renamed_id, *last_spec[1:]))
            renamed_blobs = {
                (renamed_id if k == last_spec[0] else k): v for k, v in orig_blobs.items()
            }
            bad_spec_variants.append((renamed_specs, renamed_blobs))

        for bad_specs, bad_blobs in bad_spec_variants:
            with patch.object(addendum, "ADV_REGRESSION_SPECS", bad_specs):
                with patch.object(addendum, "generate_adversarial_regression_blobs", return_value=bad_blobs):
                    with self.assertRaisesRegex(RuntimeError, r"^ADV_REGRESSION_SPECS"):
                        addendum.run_post_study_verification(
                            candidate_bin="/usr/bin/true",
                            candidate_ref="test",
                            write_reports=False,
                        )

    def test_optional_live_candidate_regeneration_when_env_provided(self):
        cand_bin = os.environ.get("SOPHON_CANDIDATE_BIN")
        if not cand_bin or not Path(cand_bin).is_file():
            self.skipTest("Set SOPHON_CANDIDATE_BIN to verify live end-to-end regeneration against a candidate CLI")
        committed = json.loads(addendum.OUT_JSON_PATH.read_text(encoding="utf-8"))
        live = addendum.run_post_study_verification(
            candidate_bin=cand_bin,
            candidate_ref=committed["candidate_label"],
            write_reports=False,
        )
        self.assertEqual(live["summary"], committed["summary"])
        self.assertEqual(live["phase1_comparisons"], committed["phase1_comparisons"])
        self.assertEqual(live["adversarial_regressions"], committed["adversarial_regressions"])
        # P2-R2-02: verify stable candidate provenance matches committed JSON
        self.assertEqual(live["candidate_provenance"], committed["candidate_provenance"])


if __name__ == "__main__":
    unittest.main()
