#!/usr/bin/env python3
"""Unit, determinism, OPC/XML integrity, fail-closed contract, runtime-identity, mutation, and live OOXML parity tests."""
import copy
import hashlib
import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_ooxml_hidden_data_parity_study as ooxml_study  # noqa: E402

EXISTING_DOCX = Path(ROOT) / "corpus" / "DOCX-01-headings-hierarchy.docx"
EXISTING_DOCX_BYTES = EXISTING_DOCX.stat().st_size
OTHER_DOCX = Path(ROOT) / "corpus" / "DOCX-02-tracked-changes-and-comments.docx"


def _sample_signals(**overrides):
    sig = {
        "opc_valid": True,
        "zip_entry_count": 6,
        "xml_parts_inspected": 6,
        "uninspected_entries": 0,
        "is_encrypted": False,
        "zip_bomb_or_cap_exceeded": False,
        "has_zip_slip": False,
        "duplicate_zip_entries_count": 0,
        "has_xml_dtd_or_xxe": False,
        "has_macros": False,
        "has_activex": False,
        "has_xlm_macros": False,
        "has_dde_or_external_fields": False,
        "dde_or_external_fields": [],
        "external_beacon_targets": [],
        "external_hyperlinks_count": 0,
        "broken_internal_rels": [],
        "tracked_insertions_count": 0,
        "tracked_deletions_count": 0,
        "comments_count": 0,
        "has_hidden_text": False,
        "very_hidden_sheets_count": 0,
        "hidden_sheets_count": 0,
        "hidden_slides_count": 0,
        "speaker_notes_slides_count": 0,
        "embedded_files": [],
        "metadata_fields": {},
        "has_custom_properties": False,
        "custom_xml_parts_count": 0,
        "formula_error_count": 0,
        "invisible_unicode_counts": {"zero_width": 0, "bidi_control": 0, "unicode_tag": 0},
        "decoded_unicode_tag_payload": "",
        "canary_found_in_ooxml": None,
    }
    sig.update(overrides)
    return sig


def _valid_ooxml_payload(**overrides):
    risk = overrides.pop("risk_level", "clean")
    res_overrides = overrides.pop("result_overrides", {})
    sig_overrides = overrides.pop("signal_overrides", {})
    res = {
        "file": str(EXISTING_DOCX),
        "bytes": EXISTING_DOCX_BYTES,
        "format": "docx",
        "engine_version": "1.12.0",
        "failed": False,
        "valid_ooxml_package": True,
        "risk_level": risk,
        "findings": [],
        "signals": _sample_signals(**sig_overrides),
    }
    res.update(res_overrides)
    payload = {
        "checked_count": 1,
        "failed_count": 0,
        "error_count": 0,
        "fail_on": "none",
        "highest_risk": risk,
        "results": [res],
    }
    payload.update(overrides)
    return payload


class OoxmlHiddenDataParityStudyTest(unittest.TestCase):
    def test_adversarial_ooxml_blobs_are_deterministic_and_opc_xml_valid(self):
        first = ooxml_study.generate_adversarial_ooxml_blobs()
        second = ooxml_study.generate_adversarial_ooxml_blobs()
        self.assertEqual(set(first.keys()), ooxml_study.EXPECTED_ADV_OOXML_IDS)
        self.assertEqual(set(first.keys()), set(second.keys()))
        for aid, blob in first.items():
            self.assertEqual(
                hashlib.sha256(blob).hexdigest(),
                hashlib.sha256(second[aid]).hexdigest(),
                f"Non-deterministic OOXML bytes for {aid}",
            )

        with tempfile.TemporaryDirectory() as td:
            for aid, ext, *_ in ooxml_study.ADV_OOXML_SPECS:
                p = Path(td) / f"{aid}.{ext}"
                p.write_bytes(first[aid])
                self.assertEqual(ooxml_study.verify_ooxml_opc_integrity(p), "ok", f"{aid} failed OPC/XML check")

    def test_archived_corpus_17_fixtures_identity_and_opc_integrity(self):
        rows, ids = ooxml_study._load_archived_ooxml_corpus()
        self.assertEqual(len(rows), 17)
        self.assertEqual(len(ids), 17)
        self.assertTrue(ids.isdisjoint(ooxml_study.EXPECTED_ADV_OOXML_IDS))
        for rec in rows:
            self.assertEqual(ooxml_study.verify_ooxml_opc_integrity(rec["path"]), "ok", rec["id"])

    def test_runtime_identity_enforcement_for_canonical_node_entrypoint_and_python_isolation(self):
        with self.assertRaisesRegex(RuntimeError, r"canonical Node\.js ESM entrypoint 'audit-ooxml\.mjs'"):
            ooxml_study._validate_node_ooxml_entrypoint(sys.executable)
        with self.assertRaisesRegex(RuntimeError, r"does not exist as a regular file"):
            ooxml_study._validate_node_ooxml_entrypoint(Path(ROOT) / "missing-audit-ooxml.mjs")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Wrong canonical filename (audit-pdfs.mjs) must be rejected
            wrong = td_path / "audit-pdfs.mjs"
            wrong.write_text("export {};\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, r"canonical Node\.js ESM entrypoint 'audit-ooxml\.mjs'"):
                ooxml_study._validate_node_ooxml_entrypoint(wrong)

            # Right filename without sibling src/ooxml-audit.mjs must be rejected
            missing_dep = td_path / "bin" / "audit-ooxml.mjs"
            missing_dep.parent.mkdir(parents=True)
            missing_dep.write_text("export {};\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, r"missing required dependency"):
                ooxml_study._validate_node_ooxml_entrypoint(missing_dep)

            # CWD shadowing test for isolated Python OOXML launcher
            real_pkg = td_path / "real_src" / "sophon_pdf_audit"
            real_pkg.mkdir(parents=True)
            (real_pkg / "__init__.py").write_text("", encoding="utf-8")
            (real_pkg / "_cli_meta.py").write_text("V = 'real'\n", encoding="utf-8")
            (real_pkg / "ooxml.py").write_text("def main(argv=None):\n    print('REAL_OOXML')\n    return 0\n", encoding="utf-8")

            shadow_cwd = td_path / "shadow_cwd"
            shadow_pkg = shadow_cwd / "sophon_pdf_audit"
            shadow_pkg.mkdir(parents=True)
            (shadow_pkg / "__init__.py").write_text("", encoding="utf-8")
            (shadow_pkg / "_cli_meta.py").write_text("V = 'shadow'\n", encoding="utf-8")
            (shadow_pkg / "ooxml.py").write_text("def main(argv=None):\n    print('SHADOW_OOXML')\n    return 0\n", encoding="utf-8")

            proc = ooxml_study._run_python_ooxml_cli(td_path / "real_src", ["--version"], cwd=shadow_cwd)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "REAL_OOXML")

    def test_both_runners_fail_closed_on_contradictory_metadata_and_file_bytes_replay(self):
        bad_payloads = [
            _valid_ooxml_payload(checked_count=2),
            _valid_ooxml_payload(failed_count=1),
            _valid_ooxml_payload(error_count=1),
            _valid_ooxml_payload(fail_on="high"),
            _valid_ooxml_payload(risk_level="clean", highest_risk="high"),
            _valid_ooxml_payload(result_overrides={"failed": True}),
            _valid_ooxml_payload(result_overrides={"exceeded": True}),
            _valid_ooxml_payload(result_overrides={"valid_ooxml_package": False}),
            _valid_ooxml_payload(result_overrides={"file": str(OTHER_DOCX)}),
            _valid_ooxml_payload(result_overrides={"file": f"{EXISTING_DOCX.parent}/missing/../{EXISTING_DOCX.name}"}),
            _valid_ooxml_payload(result_overrides={"bytes": EXISTING_DOCX_BYTES + 1}),
            _valid_ooxml_payload(result_overrides={"bytes": True}),
            _valid_ooxml_payload(result_overrides={"format": "xlsx"}),
            _valid_ooxml_payload(signal_overrides={"opc_valid": False}),
            _valid_ooxml_payload(signal_overrides={"is_invalid_or_unreadable": True}),
            _valid_ooxml_payload(signal_overrides={"invalid_reason": "bad zip"}),
            _valid_ooxml_payload(signal_overrides={"canary_found_in_ooxml": "true"}),
        ]

        # Test Node runner
        for p in bad_payloads:
            with patch.object(ooxml_study.subprocess, "run", return_value=CompletedProcess([], 0, json.dumps(p), "")):
                with self.assertRaises(RuntimeError):
                    ooxml_study._run_node_ooxml_audit_raw(
                        EXISTING_DOCX, Path("audit-ooxml.mjs"), expected_format="docx", expected_bytes=EXISTING_DOCX_BYTES
                    )
        # Test Python runner
        for p in bad_payloads:
            with patch.object(ooxml_study, "_run_python_ooxml_cli", return_value=CompletedProcess([], 0, json.dumps(p), "")):
                with self.assertRaises(RuntimeError):
                    ooxml_study._run_python_ooxml_audit_raw(
                        EXISTING_DOCX, Path(ROOT), expected_format="docx", expected_bytes=EXISTING_DOCX_BYTES
                    )

        # Prelaunch missing file and bool expected_bytes rejected on both runners
        with self.assertRaisesRegex(RuntimeError, r"does not exist as a regular file"):
            ooxml_study._run_node_ooxml_audit_raw(Path(ROOT) / "corpus" / "MISSING.docx", Path("audit-ooxml.mjs"), "docx")
        with self.assertRaisesRegex(RuntimeError, r"nonnegative exact int"):
            ooxml_study._run_python_ooxml_audit_raw(EXISTING_DOCX, Path(ROOT), "docx", expected_bytes=True)  # type: ignore[arg-type]

    def test_spec_omission_duplication_and_coordinated_rename_fail_closed(self):
        orig_blobs = ooxml_study.generate_adversarial_ooxml_blobs()
        last_spec = ooxml_study.ADV_OOXML_SPECS[-1]

        bad_variants = [
            (ooxml_study.ADV_OOXML_SPECS[:-1], orig_blobs),
            ((*ooxml_study.ADV_OOXML_SPECS[:-1], ooxml_study.ADV_OOXML_SPECS[-2]), orig_blobs),
        ]
        for renamed_id in ("OOXML-ADV-UNKNOWN-99", "DOCX-01"):
            renamed_specs = (*ooxml_study.ADV_OOXML_SPECS[:-1], (renamed_id, *last_spec[1:]))
            renamed_blobs = {(renamed_id if k == last_spec[0] else k): v for k, v in orig_blobs.items()}
            bad_variants.append((renamed_specs, renamed_blobs))

        for bad_specs, bad_blobs in bad_variants:
            with patch.object(ooxml_study, "ADV_OOXML_SPECS", bad_specs):
                with patch.object(ooxml_study, "generate_adversarial_ooxml_blobs", return_value=bad_blobs):
                    with self.assertRaisesRegex(RuntimeError, r"^ADV_OOXML_SPECS"):
                        ooxml_study.run_ooxml_hidden_data_parity_study(
                            node_bin="/nonexistent/audit-ooxml.mjs",
                            python_src_dir=Path(ROOT),
                            candidate_ref="test",
                            write_reports=False,
                        )

    def test_committed_ooxml_artifacts_match_generator_and_case_mutations(self):
        data = json.loads(ooxml_study.OUT_JSON_PATH.read_text(encoding="utf-8"))
        md_committed = ooxml_study.OUT_MD_PATH.read_text(encoding="utf-8")

        self.assertEqual(data["summary"]["total_fixtures"], 24)
        self.assertEqual(data["summary"]["structured_parity_rate"], "24/24")
        self.assertEqual(data["summary"]["divergent_case_ids"], [])
        self.assertTrue(data["summary"]["verification_passed"])
        self.assertTrue(data["same_git_commit"])
        self.assertTrue(data["summary"]["verification_checks"]["clean_git_checkouts"])
        self.assertEqual(ooxml_study.render_ooxml_parity_markdown(data), md_committed)

        # Mutation 1: both runtimes miss canary on OOXML-ADV-XLSX-VERYHIDDEN
        mut_canary = copy.deepcopy(data)
        vh = next(c for c in mut_canary["cases"] if c["id"] == "OOXML-ADV-XLSX-VERYHIDDEN")
        vh["node"]["canary_confirmed"] = False
        vh["python"]["canary_confirmed"] = False
        mut_canary["summary"], mut_canary["same_git_commit"] = ooxml_study.build_ooxml_parity_summary(
            mut_canary["cases"], mut_canary["node_provenance"], mut_canary["python_provenance"]
        )
        self.assertFalse(mut_canary["summary"]["verification_passed"])
        md_c = ooxml_study.render_ooxml_parity_markdown(mut_canary)
        self.assertIn("**VERIFICATION FAILED**", md_c)
        self.assertIn("`3/4` canary (missed: OOXML-ADV-XLSX-VERYHIDDEN)", md_c)
        self.assertNotIn("`4/4` canary", md_c)
        self.assertIn("invariant fail: `node:canary=miss; python:canary=miss`", md_c)

        # Mutation 2: Node vs Python structured divergence on OOXML-ADV-DOCX-VANISH
        mut_div = copy.deepcopy(data)
        van = next(c for c in mut_div["cases"] if c["id"] == "OOXML-ADV-DOCX-VANISH")
        van["python"]["risk_level"] = "clean"
        van["python"]["signals"]["has_hidden_text"] = False
        van.update(ooxml_study.compare_ooxml_runtime_outputs(van["node"], van["python"]))
        mut_div["summary"], mut_div["same_git_commit"] = ooxml_study.build_ooxml_parity_summary(
            mut_div["cases"], mut_div["node_provenance"], mut_div["python_provenance"]
        )
        md_div = ooxml_study.render_ooxml_parity_markdown(mut_div)
        self.assertIn("**PARITY MISMATCH DETECTED**: Only **23/24**", md_div)
        self.assertIn("**DIFF** (`risk_level, has_hidden_text`)", md_div)
        self.assertIn("**FAIL**", md_div)

        # Mutation 3: mismatched Git commits emit dual checkout blocks and fail gate
        mut_rev = copy.deepcopy(data)
        mut_rev["python_provenance"]["git_commit"] = "deadbeef00000000000000000000000000000000"
        mut_rev["summary"], mut_rev["same_git_commit"] = ooxml_study.build_ooxml_parity_summary(
            mut_rev["cases"], mut_rev["node_provenance"], mut_rev["python_provenance"]
        )
        self.assertFalse(mut_rev["summary"]["verification_passed"])
        md_rev = ooxml_study.render_ooxml_parity_markdown(mut_rev)
        self.assertIn("/tmp/sophon-mcp-node", md_rev)
        self.assertIn("/tmp/sophon-mcp-python", md_rev)

        # Mutation 4: dirty or unknown git_dirty fails clean_git_checkouts
        for dirty_val in (True, None):
            mut_dirty = copy.deepcopy(data)
            mut_dirty["node_provenance"]["git_dirty"] = dirty_val
            mut_dirty["summary"], _ = ooxml_study.build_ooxml_parity_summary(
                mut_dirty["cases"], mut_dirty["node_provenance"], mut_dirty["python_provenance"]
            )
            self.assertFalse(mut_dirty["summary"]["verification_checks"]["clean_git_checkouts"])
            self.assertFalse(mut_dirty["summary"]["verification_passed"])

        # Mutation 5: pre-import deletion of an adversarial spec still fails completeness gate
        orig_specs = ooxml_study.ADV_OOXML_SPECS
        try:
            ooxml_study.ADV_OOXML_SPECS = orig_specs[:-1]
            reloaded = importlib.reload(ooxml_study)
            short_cases = [c for c in data["cases"] if c["id"] != orig_specs[-1][0]]
            short_sum, _ = reloaded.build_ooxml_parity_summary(
                short_cases, data["node_provenance"], data["python_provenance"]
            )
            self.assertFalse(short_sum["verification_checks"]["expected_24_fixture_corpus_complete"])
            self.assertFalse(short_sum["verification_passed"])
        finally:
            ooxml_study.ADV_OOXML_SPECS = orig_specs
            importlib.reload(ooxml_study)

    def test_main_exits_nonzero_when_verification_fails(self):
        fake = {"summary": {"verification_passed": False, "structured_parity_rate": "23/24"}}
        with patch.object(ooxml_study, "run_ooxml_hidden_data_parity_study", return_value=fake):
            with patch.object(
                sys,
                "argv",
                ["run_ooxml_hidden_data_parity_study.py", "--node-bin", "n", "--python-src-dir", "p", "--candidate-ref", "r", "--no-write"],
            ):
                with self.assertRaises(SystemExit) as cm:
                    ooxml_study.main()
                self.assertEqual(cm.exception.code, 1)

    def test_optional_live_ooxml_cross_runtime_regeneration_when_env_provided(self):
        node_bin = os.environ.get("SOPHON_OOXML_NODE_BIN")
        py_dir = os.environ.get("SOPHON_PYTHON_SRC_DIR")
        if not (node_bin and py_dir and Path(node_bin).is_file() and Path(py_dir).is_dir()):
            self.skipTest("Set SOPHON_OOXML_NODE_BIN and SOPHON_PYTHON_SRC_DIR for live OOXML parity regeneration test")
        committed = json.loads(ooxml_study.OUT_JSON_PATH.read_text(encoding="utf-8"))
        live = ooxml_study.run_ooxml_hidden_data_parity_study(
            node_bin=node_bin,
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
