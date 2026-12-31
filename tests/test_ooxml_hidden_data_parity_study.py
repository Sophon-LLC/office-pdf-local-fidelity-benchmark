#!/usr/bin/env python3
"""Unit, determinism, OPC/XML integrity, fail-closed contract, runtime-identity, mutation, and live OOXML parity tests."""
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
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
    def test_adversarial_ooxml_blobs_are_deterministic_spec_valid_and_opc_reachable(self):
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
            # P2-4: verify fixed cross-platform Unix create_system=3 on every entry
            with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
                for zi in zf.infolist():
                    self.assertEqual(zi.create_system, 3, f"{aid}:{zi.filename}")

        # P1.3: verify OOXML-ADV-XLSX-COMMENTS has OPC relationship xl/worksheets/_rels/sheet1.xml.rels -> ../comments1.xml
        with zipfile.ZipFile(io.BytesIO(first["OOXML-ADV-XLSX-COMMENTS"]), "r") as zf:
            self.assertIn("xl/worksheets/_rels/sheet1.xml.rels", zf.namelist())
            s1_rels = ET.fromstring(zf.read("xl/worksheets/_rels/sheet1.xml.rels"))
            targets = [
                (r.attrib.get("Type"), r.attrib.get("Target"))
                for r in s1_rels.findall(f"{{{ooxml_study.OPC_REL_NS}}}Relationship")
            ]
            self.assertIn(
                ("http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments", "../comments1.xml"),
                targets,
            )

        # P2-1: verify <w:sectPr> remains the final child of <w:body> in vanish & unicode-tag DOCX fixtures
        w_ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        for aid in ("OOXML-ADV-DOCX-VANISH", "OOXML-ADV-DOCX-UNICODE-TAG"):
            with zipfile.ZipFile(io.BytesIO(first[aid]), "r") as zf:
                body = ET.fromstring(zf.read("word/document.xml")).find(f"{{{w_ns}}}body")
                self.assertIsNotNone(body)
                self.assertEqual(list(body)[-1].tag, f"{{{w_ns}}}sectPr", aid)

        # P2-2: verify OOXML-ADV-DOCX-EXT-BEACON uses full WordprocessingML settings.xml + settings.xml.rels
        with zipfile.ZipFile(io.BytesIO(first["OOXML-ADV-DOCX-EXT-BEACON"]), "r") as zf:
            self.assertIn("word/settings.xml", zf.namelist())
            self.assertIn("word/_rels/settings.xml.rels", zf.namelist())
            self.assertIn("w:attachedTemplate", zf.read("word/settings.xml").decode("utf-8"))

        with tempfile.TemporaryDirectory() as td:
            for aid, ext, *_ in ooxml_study.ADV_OOXML_SPECS:
                p = Path(td) / f"{aid}.{ext}"
                p.write_bytes(first[aid])
                self.assertEqual(ooxml_study.verify_ooxml_opc_integrity(p), "ok", f"{aid} failed OPC/XML check")

            # P2-3 & PR#4 R2 P2: fake ZIP, external officeDocument, and non-main-doc officeDocument target MUST fail
            fake_zip = Path(td) / "fake.docx"
            fake_zip.write_bytes(
                ooxml_study._make_deterministic_zip({
                    "[Content_Types].xml": b"<bogus/>",
                    "_rels/.rels": b"<bogus/>",
                })
            )
            self.assertNotEqual(ooxml_study.verify_ooxml_opc_integrity(fake_zip), "ok")

            ext_od_zip = Path(td) / "ext-officedoc.docx"
            with zipfile.ZipFile(io.BytesIO(first["OOXML-ADV-DOCX-VANISH"]), "r") as zf:
                orig_rels = zf.read("_rels/.rels").decode("utf-8")
            ext_rels = orig_rels.replace(
                'Target="word/document.xml"/>',
                'Target="word/document.xml" TargetMode="External"/>',
            )
            ext_od_zip.write_bytes(
                ooxml_study._copy_zip_with_edits(EXISTING_DOCX, {"_rels/.rels": ext_rels.encode("utf-8")})
            )
            self.assertEqual(ooxml_study.verify_ooxml_opc_integrity(ext_od_zip), "external_office_document_relationship")

            wrong_ct_zip = Path(td) / "styles-officedoc.docx"
            wrong_rels = orig_rels.replace('Target="word/document.xml"', 'Target="word/styles.xml"')
            wrong_ct_zip.write_bytes(
                ooxml_study._copy_zip_with_edits(EXISTING_DOCX, {"_rels/.rels": wrong_rels.encode("utf-8")})
            )
            self.assertTrue(
                ooxml_study.verify_ooxml_opc_integrity(wrong_ct_zip, expected_format="docx").startswith(
                    "mismatched_office_document_content_type:docx:"
                )
            )

            # PR#5 R1 P2-4: unknown TargetMode and cross-format main ContentType (DOCX declaring XLSX main CT) MUST fail
            unk_mode_zip = Path(td) / "unknown-targetmode.docx"
            unk_rels = orig_rels.replace(
                'Target="word/document.xml"/>',
                'Target="word/document.xml" TargetMode="Unknown"/>',
            )
            unk_mode_zip.write_bytes(
                ooxml_study._copy_zip_with_edits(EXISTING_DOCX, {"_rels/.rels": unk_rels.encode("utf-8")})
            )
            self.assertEqual(
                ooxml_study.verify_ooxml_opc_integrity(unk_mode_zip, expected_format="docx"),
                "invalid_office_document_target_mode:Unknown",
            )

            cross_fmt_zip = Path(td) / "docx-with-xlsx-ct.docx"
            with zipfile.ZipFile(EXISTING_DOCX, "r") as zf:
                orig_ct = zf.read("[Content_Types].xml").decode("utf-8")
            bad_ct = orig_ct.replace(
                ooxml_study.MAIN_DOC_CONTENT_TYPE_BY_FORMAT["docx"],
                ooxml_study.MAIN_DOC_CONTENT_TYPE_BY_FORMAT["xlsx"],
            )
            cross_fmt_zip.write_bytes(
                ooxml_study._copy_zip_with_edits(EXISTING_DOCX, {"[Content_Types].xml": bad_ct.encode("utf-8")})
            )
            self.assertTrue(
                ooxml_study.verify_ooxml_opc_integrity(cross_fmt_zip, expected_format="docx").startswith(
                    "mismatched_office_document_content_type:docx:"
                )
            )

    def test_archived_corpus_17_fixtures_identity_and_opc_integrity(self):
        rows, ids = ooxml_study._load_archived_ooxml_corpus()
        self.assertEqual(len(rows), 17)
        self.assertEqual(len(ids), 17)
        self.assertTrue(ids.isdisjoint(ooxml_study.EXPECTED_ADV_OOXML_IDS))
        for rec in rows:
            self.assertEqual(ooxml_study.verify_ooxml_opc_integrity(rec["path"]), "ok", rec["id"])

    def test_runtime_identity_canonical_path_tracked_head_and_python_isolation(self):
        with self.assertRaisesRegex(RuntimeError, r"canonical Node\.js ESM entrypoint 'bin/audit-ooxml\.mjs'"):
            ooxml_study._validate_node_ooxml_entrypoint(sys.executable)
        with self.assertRaisesRegex(RuntimeError, r"does not exist as a regular file"):
            ooxml_study._validate_node_ooxml_entrypoint(Path(ROOT) / "missing-audit-ooxml.mjs")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # P1.2: audit-ooxml.mjs outside bin/ MUST be rejected even if sibling dependencies exist
            alt_dir = td_path / "alt"
            (alt_dir / "src").mkdir(parents=True)
            (alt_dir / "src" / "ooxml-audit.mjs").write_text("export {};\n", encoding="utf-8")
            (alt_dir / "src" / "unicode-scan.mjs").write_text("export {};\n", encoding="utf-8")
            (alt_dir / "src" / "cli-meta.mjs").write_text("export {};\n", encoding="utf-8")
            (alt_dir / "package.json").write_text("{}\n", encoding="utf-8")
            alt_entry = alt_dir / "audit-ooxml.mjs"
            alt_entry.write_text("export {};\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, r"canonical Node\.js ESM entrypoint 'bin/audit-ooxml\.mjs'"):
                ooxml_study._validate_node_ooxml_entrypoint(alt_entry)

            # Right filename under bin/ without sibling src/ooxml-audit.mjs must be rejected
            missing_dep = td_path / "repo_missing_dep" / "bin" / "audit-ooxml.mjs"
            missing_dep.parent.mkdir(parents=True)
            missing_dep.write_text("export {};\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, r"missing required dependency"):
                ooxml_study._validate_node_ooxml_entrypoint(missing_dep)

            # P1.2: ignored alternate runtime tree inside a clean Git repo MUST fail tracked_head_verified
            repo = td_path / "fake_git_repo"
            (repo / "python" / "sophon_pdf_audit").mkdir(parents=True)
            (repo / ".gitignore").write_text("python/dist/\n", encoding="utf-8")
            (repo / "python" / "sophon_pdf_audit" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "python" / "sophon_pdf_audit" / "_cli_meta.py").write_text("V = '1'\n", encoding="utf-8")
            (repo / "python" / "sophon_pdf_audit" / "ooxml.py").write_text(
                "def main(argv=None):\n    print('sophon-ooxml-audit 1.0')\n    return 0\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "init"],
                check=True,
            )
            ignored_pkg = repo / "python" / "dist" / "sophon_pdf_audit"
            ignored_pkg.mkdir(parents=True)
            (ignored_pkg / "__init__.py").write_text("", encoding="utf-8")
            (ignored_pkg / "_cli_meta.py").write_text("V = 'ignored'\n", encoding="utf-8")
            (ignored_pkg / "ooxml.py").write_text(
                "def main(argv=None):\n    print('sophon-ooxml-audit 1.0')\n    return 0\n",
                encoding="utf-8",
            )
            # Clean tracked tree passes tracked_head_verified
            prov_real = ooxml_study._collect_python_ooxml_provenance(repo / "python")
            self.assertTrue(prov_real["tracked_head_verified"])
            self.assertFalse(prov_real["git_dirty"])
            # Ignored alternate tree under python/dist/ reports git_dirty=False BUT fails tracked_head_verified!
            prov_ignored = ooxml_study._collect_python_ooxml_provenance(repo / "python" / "dist")
            self.assertFalse(prov_ignored["tracked_head_verified"])

            # CWD shadowing test for isolated Python OOXML launcher
            shadow_cwd = td_path / "shadow_cwd"
            shadow_pkg = shadow_cwd / "sophon_pdf_audit"
            shadow_pkg.mkdir(parents=True)
            (shadow_pkg / "__init__.py").write_text("", encoding="utf-8")
            (shadow_pkg / "_cli_meta.py").write_text("V = 'shadow'\n", encoding="utf-8")
            (shadow_pkg / "ooxml.py").write_text(
                "def main(argv=None):\n    print('SHADOW_OOXML')\n    return 0\n",
                encoding="utf-8",
            )
            proc = ooxml_study._run_python_ooxml_cli(repo / "python", ["--version"], cwd=shadow_cwd)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "sophon-ooxml-audit 1.0")

    def test_both_runners_fail_closed_on_contradictory_metadata_canary_and_file_bytes_replay(self):
        # P1.1: structural pass without --canary MUST reject missing, True, or False canary_found_in_ooxml
        missing_canary = _valid_ooxml_payload()
        del missing_canary["results"][0]["signals"]["canary_found_in_ooxml"]

        bad_structural_payloads = [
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
            _valid_ooxml_payload(signal_overrides={"canary_found_in_ooxml": True}),
            _valid_ooxml_payload(signal_overrides={"canary_found_in_ooxml": False}),
            _valid_ooxml_payload(signal_overrides={"canary_found_in_ooxml": "true"}),
            missing_canary,
        ]

        for p in bad_structural_payloads:
            with patch.object(ooxml_study.subprocess, "run", return_value=CompletedProcess([], 0, json.dumps(p), "")):
                with self.assertRaises(RuntimeError):
                    ooxml_study._run_node_ooxml_audit_raw(
                        EXISTING_DOCX, Path("bin/audit-ooxml.mjs"), expected_format="docx", expected_bytes=EXISTING_DOCX_BYTES
                    )
            with patch.object(ooxml_study, "_run_python_ooxml_cli", return_value=CompletedProcess([], 0, json.dumps(p), "")):
                with self.assertRaises(RuntimeError):
                    ooxml_study._run_python_ooxml_audit_raw(
                        EXISTING_DOCX, Path(ROOT), expected_format="docx", expected_bytes=EXISTING_DOCX_BYTES
                    )

        # P1.1: canary pass MUST reject None or missing canary_found_in_ooxml
        for bad_canary in (_valid_ooxml_payload(signal_overrides={"canary_found_in_ooxml": None}), missing_canary):
            with patch.object(ooxml_study.subprocess, "run", return_value=CompletedProcess([], 0, json.dumps(bad_canary), "")):
                with self.assertRaises(RuntimeError):
                    ooxml_study._run_node_ooxml_audit_raw(
                        EXISTING_DOCX, Path("bin/audit-ooxml.mjs"), "docx", canary="SYNTH-C", expected_bytes=EXISTING_DOCX_BYTES
                    )
            with patch.object(ooxml_study, "_run_python_ooxml_cli", return_value=CompletedProcess([], 0, json.dumps(bad_canary), "")):
                with self.assertRaises(RuntimeError):
                    ooxml_study._run_python_ooxml_audit_raw(
                        EXISTING_DOCX, Path(ROOT), "docx", canary="SYNTH-C", expected_bytes=EXISTING_DOCX_BYTES
                    )

        # Prelaunch missing file and bool expected_bytes rejected on both runners
        with self.assertRaisesRegex(RuntimeError, r"does not exist as a regular file"):
            ooxml_study._run_node_ooxml_audit_raw(Path(ROOT) / "corpus" / "MISSING.docx", Path("bin/audit-ooxml.mjs"), "docx")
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
                            node_bin="/nonexistent/bin/audit-ooxml.mjs",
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
        self.assertTrue(data["summary"]["verification_checks"]["tracked_head_sources_verified"])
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

        # P2-5 Mutation 2: removing comment detection on archived DOCX-02 in BOTH runtimes MUST fail corpus_17_of_17
        mut_arch = copy.deepcopy(data)
        docx2 = next(c for c in mut_arch["cases"] if c["id"] == "DOCX-02")
        docx2["node"]["signals"]["comments_count"] = 0
        docx2["python"]["signals"]["comments_count"] = 0
        mut_arch["summary"], _ = ooxml_study.build_ooxml_parity_summary(
            mut_arch["cases"], mut_arch["node_provenance"], mut_arch["python_provenance"]
        )
        self.assertFalse(mut_arch["summary"]["node_invariants"]["corpus_17_of_17"])
        self.assertFalse(mut_arch["summary"]["python_invariants"]["corpus_17_of_17"])
        self.assertFalse(mut_arch["summary"]["verification_passed"])

        # PR#4 R2 P2: clearing metadata_fields on archived DOCX-01 in BOTH runtimes MUST fail corpus_17_of_17
        mut_meta = copy.deepcopy(data)
        docx1 = next(c for c in mut_meta["cases"] if c["id"] == "DOCX-01")
        docx1["node"]["signals"]["metadata_fields"] = {}
        docx1["python"]["signals"]["metadata_fields"] = {}
        mut_meta["summary"], _ = ooxml_study.build_ooxml_parity_summary(
            mut_meta["cases"], mut_meta["node_provenance"], mut_meta["python_provenance"]
        )
        self.assertFalse(mut_meta["summary"]["node_invariants"]["corpus_17_of_17"])
        self.assertFalse(mut_meta["summary"]["verification_passed"])

        # Mutation 3: Node vs Python structured divergence on OOXML-ADV-DOCX-VANISH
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

        # Mutation 4: mismatched Git commits emit dual checkout blocks and fail gate
        mut_rev = copy.deepcopy(data)
        mut_rev["python_provenance"]["git_commit"] = "deadbeef00000000000000000000000000000000"
        mut_rev["summary"], mut_rev["same_git_commit"] = ooxml_study.build_ooxml_parity_summary(
            mut_rev["cases"], mut_rev["node_provenance"], mut_rev["python_provenance"]
        )
        self.assertFalse(mut_rev["summary"]["verification_passed"])
        md_rev = ooxml_study.render_ooxml_parity_markdown(mut_rev)
        self.assertIn("/tmp/sophon-mcp-node", md_rev)
        self.assertIn("/tmp/sophon-mcp-python", md_rev)

        # Mutation 5: dirty/unknown git_dirty or untracked HEAD fails provenance gates
        for dirty_val in (True, None):
            mut_dirty = copy.deepcopy(data)
            mut_dirty["node_provenance"]["git_dirty"] = dirty_val
            mut_dirty["summary"], _ = ooxml_study.build_ooxml_parity_summary(
                mut_dirty["cases"], mut_dirty["node_provenance"], mut_dirty["python_provenance"]
            )
            self.assertFalse(mut_dirty["summary"]["verification_checks"]["clean_git_checkouts"])
            self.assertFalse(mut_dirty["summary"]["verification_passed"])

        mut_untracked = copy.deepcopy(data)
        mut_untracked["python_provenance"]["tracked_head_verified"] = False
        mut_untracked["summary"], _ = ooxml_study.build_ooxml_parity_summary(
            mut_untracked["cases"], mut_untracked["node_provenance"], mut_untracked["python_provenance"]
        )
        self.assertFalse(mut_untracked["summary"]["verification_checks"]["tracked_head_sources_verified"])
        self.assertFalse(mut_untracked["summary"]["verification_passed"])
        md_untracked = ooxml_study.render_ooxml_parity_markdown(mut_untracked)
        self.assertIn("Unverified Dual-Runtime Provenance", md_untracked)
        self.assertIn("unverified package digest", md_untracked)
        self.assertNotIn("Verified Dual-Runtime Provenance", md_untracked)

        # P2-6 & PR#4 R2 P2 Mutation 6: capture removed_id BEFORE patching so both specs & case rows drop the exact same ID
        removed_id = ooxml_study.ADV_OOXML_SPECS[-1][0]
        with patch.object(ooxml_study, "ADV_OOXML_SPECS", ooxml_study.ADV_OOXML_SPECS[:-1]):
            short_cases = [c for c in data["cases"] if c["id"] != removed_id]
            short_sum, _ = ooxml_study.build_ooxml_parity_summary(
                short_cases, data["node_provenance"], data["python_provenance"]
            )
            self.assertFalse(short_sum["verification_checks"]["expected_24_fixture_corpus_complete"])
            self.assertFalse(short_sum["verification_passed"])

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
