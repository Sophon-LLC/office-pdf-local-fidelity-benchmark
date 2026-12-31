#!/usr/bin/env python3
"""Unit, fail-closed sanitizer contract, tracked-HEAD, mutation, exit-code, and live OOXML remediation study tests."""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_ooxml_remediation_study as rem  # noqa: E402

EXISTING_DOCX = Path(ROOT) / "corpus" / "DOCX-01-headings-hierarchy.docx"
EXISTING_DOCX_RAW = EXISTING_DOCX.read_bytes()
EXISTING_DOCX_SHA = hashlib.sha256(EXISTING_DOCX_RAW).hexdigest()


class OoxmlRemediationStudyTest(unittest.TestCase):
    def test_remediation_specs_match_canonical_12_ids_and_reject_drift(self):
        self.assertEqual(len(rem.REMEDIATION_SPECS), 12)
        self.assertEqual({s[0] for s in rem.REMEDIATION_SPECS}, rem.EXPECTED_REMEDIATION_IDS)

        last = rem.REMEDIATION_SPECS[-1]
        for bad_specs in (
            rem.REMEDIATION_SPECS[:-1],
            (*rem.REMEDIATION_SPECS[:-1], rem.REMEDIATION_SPECS[-2]),
            (*rem.REMEDIATION_SPECS[:-1], ("OOXML-UNKNOWN-99", *last[1:])),
        ):
            with patch.object(rem, "REMEDIATION_SPECS", bad_specs):
                with self.assertRaisesRegex(RuntimeError, r"^REMEDIATION_SPECS"):
                    rem.run_ooxml_remediation_study(
                        node_sanitize_bin="/nonexistent/bin/sophon-ooxml-sanitize.mjs",
                        node_audit_bin="/nonexistent/bin/audit-ooxml.mjs",
                        python_src_dir=Path(ROOT),
                        candidate_ref="test",
                        write_reports=False,
                    )

    def test_runtime_identity_canonical_sanitize_entrypoint_and_python_isolation(self):
        with self.assertRaisesRegex(RuntimeError, r"canonical Node\.js ESM entrypoint 'bin/sophon-ooxml-sanitize\.mjs'"):
            rem._validate_node_sanitize_entrypoint(sys.executable)
        with self.assertRaisesRegex(RuntimeError, r"does not exist as a regular file"):
            rem._validate_node_sanitize_entrypoint(Path(ROOT) / "missing-sanitize.mjs")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            wrong = td_path / "sophon-ooxml-sanitize.mjs"
            wrong.write_text("export {};\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, r"canonical Node\.js ESM entrypoint 'bin/sophon-ooxml-sanitize\.mjs'"):
                rem._validate_node_sanitize_entrypoint(wrong)

            # CWD shadowing + -I -B clean-repo check for isolated Python sanitizer launcher
            repo = td_path / "fake_repo"
            pkg = repo / "python" / "sophon_pdf_audit"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "_cli_meta.py").write_text("V = '1'\n", encoding="utf-8")
            (pkg / "ooxml.py").write_text("V = '1'\n", encoding="utf-8")
            (pkg / "ooxml_sanitize.py").write_text(
                "def main(argv=None):\n    print('sophon-ooxml-sanitize 1.0')\n    return 0\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init"],
                check=True,
            )
            prov = rem._collect_python_sanitize_provenance(repo / "python")
            self.assertTrue(prov["tracked_head_verified"])
            self.assertFalse(prov["git_dirty"])

            shadow_cwd = td_path / "shadow_cwd"
            spkg = shadow_cwd / "sophon_pdf_audit"
            spkg.mkdir(parents=True)
            (spkg / "__init__.py").write_text("", encoding="utf-8")
            (spkg / "_cli_meta.py").write_text("V = 's'\n", encoding="utf-8")
            (spkg / "ooxml.py").write_text("V = 's'\n", encoding="utf-8")
            (spkg / "ooxml_sanitize.py").write_text(
                "def main(argv=None):\n    print('SHADOW')\n    return 0\n",
                encoding="utf-8",
            )
            proc = rem._run_python_sanitize_cli(repo / "python", ["--version"], cwd=shadow_cwd)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "sophon-ooxml-sanitize 1.0")

    def test_validate_sanitize_payload_fails_closed_on_mismatches(self):
        base = {
            "ok": True,
            "valid_document": True,
            "dry_run": False,
            "preset": "strict_clean",
            "format": "docx",
            "changed": False,
            "input_file": str(EXISTING_DOCX),
            "output_file": str(EXISTING_DOCX),
            "before_sha256": EXISTING_DOCX_SHA,
            "after_sha256": EXISTING_DOCX_SHA,
            "bytes_before": len(EXISTING_DOCX_RAW),
            "bytes_after": len(EXISTING_DOCX_RAW),
            "bytes_delta": 0,
            "operations_applied": {},
            "parts_removed": [],
            "warnings": [],
        }
        res = rem._validate_sanitize_payload(base, EXISTING_DOCX, EXISTING_DOCX, "docx", len(EXISTING_DOCX_RAW), EXISTING_DOCX_SHA)
        self.assertTrue(res["ok"])
        # Basename-only output (privacy-preserving sanitizer CLI format) is also accepted when SHA-256 & bytes bind
        base_name_only = {**base, "input_file": EXISTING_DOCX.name, "output_file": EXISTING_DOCX.name}
        self.assertTrue(
            rem._validate_sanitize_payload(base_name_only, EXISTING_DOCX, EXISTING_DOCX, "docx", len(EXISTING_DOCX_RAW), EXISTING_DOCX_SHA)["ok"]
        )

        bad_mutations = [
            {"ok": False},
            {"valid_document": False},
            {"dry_run": True},
            {"preset": "external_share"},
            {"format": "xlsx"},
            {"changed": "false"},
            {"before_sha256": "0" * 64},
            {"after_sha256": "0" * 64},
            {"bytes_before": len(EXISTING_DOCX_RAW) + 1},
            {"bytes_after": len(EXISTING_DOCX_RAW) + 1},
            {"bytes_delta": 1},
            {"input_file": str(Path(ROOT) / "corpus" / "DOCX-02-tracked-changes-and-comments.docx")},
            {"output_file": str(Path(ROOT) / "corpus" / "DOCX-02-tracked-changes-and-comments.docx")},
            {"warnings": "none"},
        ]
        for mut in bad_mutations:
            cand = {**base, **mut}
            with self.assertRaises(RuntimeError):
                rem._validate_sanitize_payload(cand, EXISTING_DOCX, EXISTING_DOCX, "docx", len(EXISTING_DOCX_RAW), EXISTING_DOCX_SHA)

    def test_committed_remediation_artifacts_match_generator_and_mutations(self):
        data = json.loads(rem.OUT_JSON_PATH.read_text(encoding="utf-8"))
        md_committed = rem.OUT_MD_PATH.read_text(encoding="utf-8")

        self.assertEqual(data["summary"]["total_fixtures"], 12)
        self.assertEqual(data["summary"]["bit_exact_output_rate"], "12/12")
        self.assertEqual(data["summary"]["divergent_output_ids"], [])
        self.assertTrue(data["summary"]["verification_passed"])
        self.assertTrue(data["same_git_commit"])
        self.assertTrue(data["summary"]["verification_checks"]["tracked_head_sources_verified"])
        self.assertEqual(rem.render_ooxml_remediation_markdown(data), md_committed)

        # Mutation 1: canary survives sanitization on OOXML-ADV-XLSX-VERYHIDDEN
        mut_can = copy.deepcopy(data)
        vh = next(c for c in mut_can["cases"] if c["id"] == "OOXML-ADV-XLSX-VERYHIDDEN")
        vh["node"]["after_canary_found"] = True
        vh["python"]["after_canary_found"] = True
        mut_can["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_can["cases"], mut_can["node_provenance"], mut_can["python_provenance"]
        )
        self.assertFalse(mut_can["summary"]["verification_passed"])
        md_can = rem.render_ooxml_remediation_markdown(mut_can)
        self.assertIn("**VERIFICATION FAILED**", md_can)
        self.assertIn("`3/4` canaries purged", md_can)
        self.assertIn("**SURVIVED**", md_can)

        # Mutation 2: bit-exact ZIP divergence between Node and Python
        mut_div = copy.deepcopy(data)
        mut_div["cases"][0]["bit_exact_output_parity"] = False
        mut_div["cases"][0]["python"]["after_sha256_12"] = "deadbeef0000"
        mut_div["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_div["cases"], mut_div["node_provenance"], mut_div["python_provenance"]
        )
        self.assertFalse(mut_div["summary"]["verification_passed"])
        md_div = rem.render_ooxml_remediation_markdown(mut_div)
        self.assertIn("**OUTPUT PARITY MISMATCH DETECTED**: Only **11/12**", md_div)
        self.assertIn("**DIFF**", md_div)

        # Mutation 3: visible content lost during sanitization
        mut_vis = copy.deepcopy(data)
        mut_vis["cases"][1]["node"]["visible_content_preserved"] = False
        mut_vis["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_vis["cases"], mut_vis["node_provenance"], mut_vis["python_provenance"]
        )
        self.assertFalse(mut_vis["summary"]["verification_passed"])
        self.assertFalse(mut_vis["summary"]["node_invariants"]["all_12_visible_preserved"])

        # Mutation 4: untracked provenance flips heading to Unverified Dual-Runtime Provenance
        mut_prov = copy.deepcopy(data)
        mut_prov["python_provenance"]["tracked_head_verified"] = False
        mut_prov["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_prov["cases"], mut_prov["node_provenance"], mut_prov["python_provenance"]
        )
        self.assertFalse(mut_prov["summary"]["verification_passed"])
        md_prov = rem.render_ooxml_remediation_markdown(mut_prov)
        self.assertIn("Unverified Dual-Runtime Provenance", md_prov)
        self.assertIn("unverified package digest", md_prov)
        self.assertNotIn("Verified Dual-Runtime Provenance", md_prov)

    def test_main_exits_nonzero_when_remediation_verification_fails(self):
        fake = {"summary": {"verification_passed": False, "bit_exact_output_rate": "11/12"}}
        with patch.object(rem, "run_ooxml_remediation_study", return_value=fake):
            with patch.object(
                sys,
                "argv",
                [
                    "run_ooxml_remediation_study.py",
                    "--node-sanitize-bin",
                    "s",
                    "--node-audit-bin",
                    "a",
                    "--python-src-dir",
                    "p",
                    "--candidate-ref",
                    "r",
                    "--no-write",
                ],
            ):
                with self.assertRaises(SystemExit) as cm:
                    rem.main()
                self.assertEqual(cm.exception.code, 1)

    def test_optional_live_ooxml_remediation_regeneration_when_env_provided(self):
        san_bin = os.environ.get("SOPHON_OOXML_SANITIZE_BIN")
        aud_bin = os.environ.get("SOPHON_OOXML_NODE_BIN")
        py_dir = os.environ.get("SOPHON_PYTHON_SRC_DIR")
        if not (san_bin and aud_bin and py_dir and Path(san_bin).is_file() and Path(aud_bin).is_file() and Path(py_dir).is_dir()):
            self.skipTest("Set SOPHON_OOXML_SANITIZE_BIN, SOPHON_OOXML_NODE_BIN, SOPHON_PYTHON_SRC_DIR for live remediation test")
        committed = json.loads(rem.OUT_JSON_PATH.read_text(encoding="utf-8"))
        live = rem.run_ooxml_remediation_study(
            node_sanitize_bin=san_bin,
            node_audit_bin=aud_bin,
            python_src_dir=py_dir,
            candidate_ref=committed["candidate_label"],
            write_reports=False,
        )
        self.assertEqual(live["summary"], committed["summary"])
        self.assertEqual(live["cases"], committed["cases"])
        self.assertEqual(live["node_provenance"], committed["node_provenance"])
        self.assertEqual(live["python_provenance"], committed["python_provenance"])


if __name__ == "__main__":
    unittest.main()
