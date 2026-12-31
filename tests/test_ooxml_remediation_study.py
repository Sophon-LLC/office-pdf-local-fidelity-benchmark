#!/usr/bin/env python3
"""Unit, baseline-marker, XML-element preservation, formula-dependency, contract, mutation, and live OOXML remediation tests."""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_ooxml_hidden_data_parity_study as p2  # noqa: E402
import run_ooxml_remediation_study as rem  # noqa: E402

EXISTING_DOCX = Path(ROOT) / "corpus" / "DOCX-01-headings-hierarchy.docx"
EXISTING_DOCX_RAW = EXISTING_DOCX.read_bytes()
EXISTING_DOCX_SHA = hashlib.sha256(EXISTING_DOCX_RAW).hexdigest()
EXISTING_XLSX = Path(ROOT) / "corpus" / "XLSX-01-core-formulas-sum-if.xlsx"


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

    def test_all_10_leak_fixtures_actually_contain_configured_baseline_markers_and_visible_elements(self):
        """PR#5 R1 P1-1 regression: every configured forbidden marker and visible/formula baseline MUST exist pre-sanitization."""
        archived_rows, _ = p2._load_archived_ooxml_corpus()
        archived_by_id = {r["id"]: r for r in archived_rows}
        adv_blobs = p2.generate_adversarial_ooxml_blobs()

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for (
                cid,
                suite,
                ext,
                group,
                expect_changed,
                _canary,
                forbidden,
                req_vis,
                req_formulas,
                _allow_loss,
            ) in rem.REMEDIATION_SPECS:
                if suite == "archived_corpus":
                    fp = archived_by_id[cid]["path"]
                else:
                    fp = td_path / f"{cid}.{ext}"
                    fp.write_bytes(adv_blobs[cid])

                self.assertEqual(p2.verify_ooxml_opc_integrity(fp, expected_format=ext), "ok", cid)
                found = rem._scan_raw_ooxml_markers(fp, forbidden)
                if group == "clean_control":
                    self.assertFalse(expect_changed, cid)
                    self.assertEqual(forbidden, (), cid)
                else:
                    self.assertTrue(expect_changed, cid)
                    self.assertGreaterEqual(len(forbidden), 1, cid)
                    self.assertEqual(
                        found,
                        list(forbidden),
                        f"Unsanitized baseline fixture {cid} is missing configured forbidden marker(s)",
                    )

                baseline_vis = rem._inspect_ooxml_visible_content_and_formulas(fp, ext, req_vis, req_formulas)
                self.assertTrue(baseline_vis["visible_text_preserved"], f"{cid}: {baseline_vis['missing_visible_texts']}")
                self.assertTrue(
                    baseline_vis["formulas_executable_intact"],
                    f"{cid}: missing={baseline_vis['missing_formulas']} broken={baseline_vis['broken_formula_dependencies']}",
                )

            # Negative test: bogus non-existent marker MUST be rejected by baseline verifier
            self.assertEqual(rem._scan_raw_ooxml_markers(EXISTING_DOCX, ("NONEXISTENT-MARKER-XYZ",)), [])
            with self.assertRaisesRegex(RuntimeError, r"missing configured forbidden marker"):
                rem._verify_baseline_markers(EXISTING_DOCX, "DOCX-01", ("NONEXISTENT-MARKER-XYZ",))

    def test_xml_element_formula_and_dependency_verification_rejects_comments_cached_only_and_deleted_sheets(self):
        """PR#5 R1 P1-2 regression: reject cached-value-only survival, formulas moved to XML comments, and removed sheet deps."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. Baseline XLSX-01 passes strict <f> formula inspection across ALL 3 cells (A2, B2, C2)
            ok_res = rem._inspect_ooxml_visible_content_and_formulas(
                EXISTING_XLSX, "xlsx", (), ("SUM(A1:C1)", "AVERAGE(A1:C1)", 'IF(A2>500,"OK","LOW")')
            )
            self.assertTrue(ok_res["formulas_executable_intact"])
            self.assertEqual(ok_res["broken_formula_dependencies"], [])
            self.assertEqual(
                ok_res["visible_formula_map"],
                {
                    "Budget!A2": "SUM(A1:C1)",
                    "Budget!B2": "AVERAGE(A1:C1)",
                    "Budget!C2": 'IF(A2>500,"OK","LOW")',
                },
            )

            with zipfile.ZipFile(EXISTING_XLSX, "r") as zf:
                sheet1_orig = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")

            # 2a. Cached-value-only survival on A2 (<f>SUM(A1:C1)</f> deleted, <v>600</v> kept) MUST FAIL
            cached_only_xml = sheet1_orig.replace("<f>SUM(A1:C1)</f>", "")
            cached_only_path = td_path / "cached-only.xlsx"
            cached_only_path.write_bytes(
                p2._copy_zip_with_edits(EXISTING_XLSX, {"xl/worksheets/sheet1.xml": cached_only_xml.encode("utf-8")})
            )
            res_cached = rem._inspect_ooxml_visible_content_and_formulas(
                cached_only_path,
                "xlsx",
                (),
                ("SUM(A1:C1)",),
                baseline_formula_map=ok_res["visible_formula_map"],
            )
            self.assertFalse(res_cached["formulas_present"])
            self.assertFalse(res_cached["formulas_executable_intact"])
            self.assertEqual(res_cached["missing_formulas"], ["SUM(A1:C1)"])

            # 2b. PR#5 R2 P1-2: Deleting C2 formula IF(A2>500,"OK","LOW") while keeping cached <v>OK</v> MUST FAIL even if required_formulas is partial
            c2_deleted_xml = sheet1_orig.replace('<f>IF(A2&gt;500,"OK","LOW")</f>', "")
            c2_deleted_path = td_path / "c2-deleted.xlsx"
            c2_deleted_path.write_bytes(
                p2._copy_zip_with_edits(EXISTING_XLSX, {"xl/worksheets/sheet1.xml": c2_deleted_xml.encode("utf-8")})
            )
            res_c2 = rem._inspect_ooxml_visible_content_and_formulas(
                c2_deleted_path,
                "xlsx",
                (),
                ("SUM(A1:C1)",),
                baseline_formula_map=ok_res["visible_formula_map"],
            )
            self.assertFalse(res_c2["formulas_present"])
            self.assertFalse(res_c2["formulas_executable_intact"])
            self.assertTrue(any("Budget!C2" in d for d in res_c2["baseline_formula_diffs"]))

            # 2c. PR#5 R3 P1-1: Unexpected additional formula inserted during sanitization MUST FAIL exact formula-map comparison (COMMENTS & VERYHIDDEN)
            adv_blobs = p2.generate_adversarial_ooxml_blobs()
            for cid_extra, target_cell in (
                ("OOXML-ADV-XLSX-COMMENTS", "Budget!D2"),
                ("OOXML-ADV-XLSX-VERYHIDDEN", "Summary!B1"),
            ):
                orig_p = td_path / f"{cid_extra}-orig.xlsx"
                orig_p.write_bytes(adv_blobs[cid_extra])
                base_insp = rem._inspect_ooxml_visible_content_and_formulas(orig_p, "xlsx", (), ())
                with zipfile.ZipFile(orig_p, "r") as zf:
                    s1 = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
                cell_ref = target_cell.split("!", 1)[1]
                s1_added = s1.replace("</row></sheetData>", f'<c r="{cell_ref}"><f>1+1</f><v>2</v></c></row></sheetData>')
                added_p = td_path / f"{cid_extra}-added.xlsx"
                added_p.write_bytes(
                    p2._copy_zip_with_edits(orig_p, {"xl/worksheets/sheet1.xml": s1_added.encode("utf-8")})
                )
                res_added = rem._inspect_ooxml_visible_content_and_formulas(
                    added_p, "xlsx", (), (), baseline_formula_map=base_insp["visible_formula_map"]
                )
                self.assertFalse(res_added["formulas_present"], cid_extra)
                self.assertFalse(res_added["formulas_executable_intact"], cid_extra)
                self.assertTrue(any(target_cell in d and "'1+1'" in d for d in res_added["baseline_formula_diffs"]), cid_extra)

            # 2d. PR#5 R4 P1-1: Shared-formula follower (<f t="shared" si="0"/>) added on COMMENTS or VERYHIDDEN MUST FAIL exact formula-map comparison & catch inherited broken deps
            for cid_sh, master_old, master_new, follower_xml, exp_cell in (
                (
                    "OOXML-ADV-XLSX-COMMENTS",
                    '<f>IF(A2&gt;500,"OK","LOW")</f>',
                    '<f t="shared" ref="C2:D2" si="0">IF(A2&gt;500,"OK","LOW")</f>',
                    '<c r="D2" t="str"><f t="shared" si="0"/><v>LOW</v></c>',
                    "Budget!D2",
                ),
                (
                    "OOXML-ADV-XLSX-VERYHIDDEN",
                    "<f>Rates!B1*10</f>",
                    '<f t="shared" ref="A1:B1" si="0">Rates!B1*10</f>',
                    '<c r="B1"><f t="shared" si="0"/><v>420</v></c>',
                    "Summary!B1",
                ),
            ):
                orig_p = td_path / f"{cid_sh}-sh-orig.xlsx"
                orig_p.write_bytes(adv_blobs[cid_sh])
                base_insp = rem._inspect_ooxml_visible_content_and_formulas(orig_p, "xlsx", (), ())
                with zipfile.ZipFile(orig_p, "r") as zf:
                    s1 = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
                    wb_orig_xml = zf.read("xl/workbook.xml").decode("utf-8")
                s1_sh = s1.replace(master_old, master_new).replace("</row></sheetData>", f"{follower_xml}</row></sheetData>")
                edits = {"xl/worksheets/sheet1.xml": s1_sh.encode("utf-8")}
                if cid_sh == "OOXML-ADV-XLSX-VERYHIDDEN":
                    # Also strip Rates sheet to simulate sanitized VERYHIDDEN with added shared follower
                    edits["xl/workbook.xml"] = wb_orig_xml.replace(
                        '<sheet name="Rates" sheetId="2" state="veryHidden" r:id="rIdSheet2"/>', ""
                    ).encode("utf-8")
                sh_p = td_path / f"{cid_sh}-sh-added.xlsx"
                sh_p.write_bytes(p2._copy_zip_with_edits(orig_p, edits))
                res_sh = rem._inspect_ooxml_visible_content_and_formulas(
                    sh_p, "xlsx", (), (), baseline_formula_map=base_insp["visible_formula_map"]
                )
                self.assertFalse(res_sh["formulas_present"], cid_sh)
                self.assertFalse(res_sh["formulas_executable_intact"], cid_sh)
                self.assertTrue(
                    any(exp_cell in d and "shared_follower(si=0,master_template=" in d for d in res_sh["baseline_formula_diffs"]),
                    cid_sh,
                )
                self.assertIn(exp_cell, res_sh["unresolved_formula_cells"], cid_sh)
                if cid_sh == "OOXML-ADV-XLSX-VERYHIDDEN":
                    # Must detect BOTH A1 and B1 broken dependencies to deleted Rates sheet
                    dep_cells = {d["cell"] for d in res_sh["broken_formula_dependencies"]}
                    self.assertEqual(dep_cells, {"A1", "B1"})

            # 2e. Orphan empty <f/> or unresolved shared follower without master MUST FAIL
            orphan_xml = sheet1_orig.replace("</row></sheetData>", '<c r="D2"><f t="shared" si="99"/><v>0</v></c></row></sheetData>')
            orphan_p = td_path / "orphan-shared.xlsx"
            orphan_p.write_bytes(p2._copy_zip_with_edits(EXISTING_XLSX, {"xl/worksheets/sheet1.xml": orphan_xml.encode("utf-8")}))
            res_orphan = rem._inspect_ooxml_visible_content_and_formulas(
                orphan_p, "xlsx", (), (), baseline_formula_map=ok_res["visible_formula_map"]
            )
            self.assertFalse(res_orphan["formulas_present"])
            self.assertEqual(res_orphan["unresolved_formula_cells"], ["Budget!D2"])

            # 2f. PR#5 R5 P1-1: Multiple <f> children inside a single <c> MUST FAIL on COMMENTS and VERYHIDDEN
            for cid_multi, old_f, extra_f, exp_cell in (
                ("OOXML-ADV-XLSX-COMMENTS", '<f>IF(A2&gt;500,"OK","LOW")</f>', "<f>Missing!A1</f>", "Budget!C2"),
                ("OOXML-ADV-XLSX-COMMENTS", '<f>IF(A2&gt;500,"OK","LOW")</f>', "<f/>", "Budget!C2"),
                ("OOXML-ADV-XLSX-VERYHIDDEN", "<f>Rates!B1*10</f>", "<f>Missing!A1</f>", "Summary!A1"),
                ("OOXML-ADV-XLSX-VERYHIDDEN", "<f>Rates!B1*10</f>", '<f t="shared" si="99"/>', "Summary!A1"),
            ):
                orig_p = td_path / f"{cid_multi}-multi-orig.xlsx"
                orig_p.write_bytes(adv_blobs[cid_multi])
                base_insp = rem._inspect_ooxml_visible_content_and_formulas(orig_p, "xlsx", (), ())
                with zipfile.ZipFile(orig_p, "r") as zf:
                    s1 = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
                s1_multi = s1.replace(old_f, f"{old_f}{extra_f}", 1)
                multi_p = td_path / f"{cid_multi}-multi.xlsx"
                multi_p.write_bytes(p2._copy_zip_with_edits(orig_p, {"xl/worksheets/sheet1.xml": s1_multi.encode("utf-8")}))
                res_multi = rem._inspect_ooxml_visible_content_and_formulas(
                    multi_p, "xlsx", (), (), baseline_formula_map=base_insp["visible_formula_map"]
                )
                self.assertFalse(res_multi["formulas_present"], f"{cid_multi}:{extra_f}")
                self.assertFalse(res_multi["formulas_executable_intact"], f"{cid_multi}:{extra_f}")
                self.assertIn(exp_cell, res_multi["unresolved_formula_cells"], f"{cid_multi}:{extra_f}")
                self.assertTrue(
                    any("multiple_formula_elements(count=2)" in d for d in res_multi["baseline_formula_diffs"]),
                    f"{cid_multi}:{extra_f}",
                )
                if "Missing!A1" in extra_f:
                    self.assertTrue(
                        any(d["missing_sheet"] == "Missing" for d in res_multi["broken_formula_dependencies"]),
                        f"{cid_multi}:{extra_f}",
                    )

            # 2g. PR#5 R5 P2-1: Missing xl/_rels/workbook.xml.rels MUST return structured failure (never KeyError)
            no_wb_rels_p = td_path / "no-wb-rels.xlsx"
            no_wb_rels_p.write_bytes(p2._copy_zip_with_edits(EXISTING_XLSX, deletes={"xl/_rels/workbook.xml.rels"}))
            res_no_rels = rem._inspect_ooxml_visible_content_and_formulas(
                no_wb_rels_p, "xlsx", (), (), baseline_formula_map=ok_res["visible_formula_map"]
            )
            self.assertFalse(res_no_rels["formulas_present"])
            self.assertFalse(res_no_rels["formulas_executable_intact"])
            self.assertIn("missing:xl/_rels/workbook.xml.rels", res_no_rels["unresolved_formula_cells"])

            # 3. Formula moved into an XML comment (<!-- SUM(A1:C1) -->) MUST FAIL
            commented_xml = sheet1_orig.replace("<f>SUM(A1:C1)</f>", "<!-- SUM(A1:C1) -->")
            commented_path = td_path / "commented-formula.xlsx"
            commented_path.write_bytes(
                p2._copy_zip_with_edits(EXISTING_XLSX, {"xl/worksheets/sheet1.xml": commented_xml.encode("utf-8")})
            )
            res_comment = rem._inspect_ooxml_visible_content_and_formulas(
                commented_path, "xlsx", (), ("SUM(A1:C1)",)
            )
            self.assertFalse(res_comment["formulas_present"])
            self.assertFalse(res_comment["formulas_executable_intact"])

            # 4a. Removed worksheet dependency (Rates sheet removed from workbook while Summary!A1 keeps <f>Rates!B1*10</f>) MUST be flagged
            vh_orig = td_path / "vh-orig.xlsx"
            vh_orig.write_bytes(adv_blobs["OOXML-ADV-XLSX-VERYHIDDEN"])
            res_vh_before = rem._inspect_ooxml_visible_content_and_formulas(vh_orig, "xlsx", (), ("Rates!B1*10",))
            self.assertTrue(res_vh_before["formulas_executable_intact"])
            self.assertEqual(res_vh_before["broken_formula_dependencies"], [])

            with zipfile.ZipFile(vh_orig, "r") as zf:
                wb_xml = zf.read("xl/workbook.xml").decode("utf-8")
                wb_rels_xml = zf.read("xl/_rels/workbook.xml.rels").decode("utf-8")
            wb_no_rates = wb_xml.replace(
                '<sheet name="Rates" sheetId="2" state="veryHidden" r:id="rIdSheet2"/>',
                "",
            )
            vh_broken = td_path / "vh-broken.xlsx"
            vh_broken.write_bytes(
                p2._copy_zip_with_edits(vh_orig, {"xl/workbook.xml": wb_no_rates.encode("utf-8")})
            )
            res_vh_broken = rem._inspect_ooxml_visible_content_and_formulas(vh_broken, "xlsx", (), ("Rates!B1*10",))
            self.assertTrue(res_vh_broken["formulas_present"])
            self.assertFalse(res_vh_broken["formulas_executable_intact"])
            self.assertEqual(len(res_vh_broken["broken_formula_dependencies"]), 1)
            self.assertEqual(res_vh_broken["broken_formula_dependencies"][0]["missing_sheet"], "Rates")
            self.assertEqual(res_vh_broken["broken_formula_dependencies"][0]["cell"], "A1")

            # 4b. PR#5 R2 P1-3: Unresolved <sheet name="Rates" r:id="rIdSheet2"/> declaration without relationship/worksheet part MUST NOT get dependency credit
            wb_rels_no_s2 = wb_rels_xml.replace(
                '<Relationship Id="rIdSheet2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>',
                "",
            )
            vh_dangling_decl = td_path / "vh-dangling-decl.xlsx"
            vh_dangling_decl.write_bytes(
                p2._copy_zip_with_edits(
                    vh_orig,
                    {"xl/_rels/workbook.xml.rels": wb_rels_no_s2.encode("utf-8")},
                    deletes={"xl/worksheets/sheet2.xml"},
                )
            )
            res_dangling = rem._inspect_ooxml_visible_content_and_formulas(vh_dangling_decl, "xlsx", (), ("Rates!B1*10",))
            self.assertFalse(res_dangling["formulas_executable_intact"])
            self.assertEqual(res_dangling["dangling_sheet_declarations"], ["Rates"])
            self.assertEqual(len(res_dangling["broken_formula_dependencies"]), 1)
            self.assertEqual(res_dangling["broken_formula_dependencies"][0]["missing_sheet"], "Rates")

            # 4c. PR#5 R3 P2-2: Invalid TargetMode="Bogus" on worksheet relationship MUST be rejected by resolver
            wb_rels_bogus = wb_rels_xml.replace(
                'Target="worksheets/sheet2.xml"/>',
                'Target="worksheets/sheet2.xml" TargetMode="Bogus"/>',
            )
            vh_bogus_tm = td_path / "vh-bogus-targetmode.xlsx"
            vh_bogus_tm.write_bytes(
                p2._copy_zip_with_edits(vh_orig, {"xl/_rels/workbook.xml.rels": wb_rels_bogus.encode("utf-8")})
            )
            res_bogus = rem._inspect_ooxml_visible_content_and_formulas(vh_bogus_tm, "xlsx", (), ("Rates!B1*10",))
            self.assertFalse(res_bogus["formulas_executable_intact"])
            self.assertEqual(res_bogus["dangling_sheet_declarations"], ["Rates"])
            self.assertEqual(len(res_bogus["broken_formula_dependencies"]), 1)
            self.assertEqual(res_bogus["broken_formula_dependencies"][0]["missing_sheet"], "Rates")

            # 5. String literal containing "FakeSheet!B1" inside formula MUST NOT false-positive as missing sheet
            self.assertEqual(rem._extract_excel_formula_sheet_refs('IF(A1>0,"FakeSheet!B1","OK")'), [])
            self.assertEqual(rem._extract_excel_formula_sheet_refs("'Q1 Rates'!B1*10 + Rates!C2"), ["Q1 Rates", "Rates"])

            # 6. DOCX visible text moved into XML comment or <w:vanish/> run MUST FAIL
            with zipfile.ZipFile(EXISTING_DOCX, "r") as zf:
                doc_xml = zf.read("word/document.xml").decode("utf-8")
            doc_commented = doc_xml.replace(
                "<w:t>1. Executive Architecture Overview</w:t>",
                "<!-- 1. Executive Architecture Overview --><w:t>Replaced</w:t>",
            )
            doc_c_path = td_path / "doc-commented.docx"
            doc_c_path.write_bytes(
                p2._copy_zip_with_edits(EXISTING_DOCX, {"word/document.xml": doc_commented.encode("utf-8")})
            )
            res_doc_c = rem._inspect_ooxml_visible_content_and_formulas(
                doc_c_path, "docx", ("1. Executive Architecture Overview",), ()
            )
            self.assertFalse(res_doc_c["visible_text_preserved"])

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

    def test_validate_sanitize_payload_fails_closed_on_mismatches_and_malformed_warnings(self):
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
        # Basename-only output & valid string warnings accepted
        base_ok = {
            **base,
            "input_file": EXISTING_DOCX.name,
            "output_file": EXISTING_DOCX.name,
            "warnings": ["Tracked revisions were resolved using default redline_mode=\"accept_all\"."],
        }
        self.assertTrue(
            rem._validate_sanitize_payload(base_ok, EXISTING_DOCX, EXISTING_DOCX, "docx", len(EXISTING_DOCX_RAW), EXISTING_DOCX_SHA)["ok"]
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
            {"warnings": [None, 23, {}]},
            {"warnings": [""]},
            {"warnings": ["   "]},
        ]
        for mut in bad_mutations:
            cand = {**base, **mut}
            with self.assertRaises(RuntimeError, msg=f"Should reject {mut!r}"):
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

        # Verify P1-2 documented dependency loss and P2-3 DOCX-02 warning are honestly surfaced in committed artifacts
        vh_case = next(c for c in data["cases"] if c["id"] == "OOXML-ADV-XLSX-VERYHIDDEN")
        self.assertFalse(vh_case["node"]["after_formulas_executable_intact"])
        self.assertEqual(vh_case["node"]["after_broken_formula_dependencies"][0]["missing_sheet"], "Rates")
        self.assertEqual(data["summary"]["node_invariants"]["xlsx_formulas_intact_after_count"], 2)
        self.assertEqual(data["summary"]["node_invariants"]["xlsx_broken_formula_dependency_ids"], ["OOXML-ADV-XLSX-VERYHIDDEN"])
        self.assertIn("OPC OK · DEP LOST", md_committed)
        self.assertIn("#REF!", md_committed)

        docx2_case = next(c for c in data["cases"] if c["id"] == "DOCX-02")
        self.assertTrue(any("accept_all" in w for w in docx2_case["node"]["warnings"]))
        self.assertIn("redline_mode=\"accept_all\"", md_committed)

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

        # Mutation 3 (P1-1): missing baseline forbidden marker on DOCX-01 fails raw_secrets_purged
        mut_base_m = copy.deepcopy(data)
        d1 = next(c for c in mut_base_m["cases"] if c["id"] == "DOCX-01")
        d1["node"]["baseline_forbidden_markers_present"] = False
        mut_base_m["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_base_m["cases"], mut_base_m["node_provenance"], mut_base_m["python_provenance"]
        )
        self.assertFalse(mut_base_m["summary"]["verification_passed"])
        self.assertFalse(mut_base_m["summary"]["node_invariants"]["all_10_raw_secrets_purged"])

        # Mutation 4 (P2-1): DOCX-01 changed=False, DOCX-01 starts clean, XLSX-01 starts high-risk MUST ALL FAIL
        mut_chg = copy.deepcopy(data)
        for rt in ("node", "python"):
            mut_chg["cases"][0][rt]["changed"] = False
        mut_chg["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_chg["cases"], mut_chg["node_provenance"], mut_chg["python_provenance"]
        )
        self.assertFalse(mut_chg["summary"]["verification_passed"])
        self.assertEqual(mut_chg["summary"]["node_invariants"]["expect_changed_failed_ids"], ["DOCX-01"])

        mut_bclean = copy.deepcopy(data)
        for rt in ("node", "python"):
            mut_bclean["cases"][0][rt]["before_risk_level"] = "clean"
            mut_bclean["cases"][0][rt]["before_findings_count"] = 0
        mut_bclean["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_bclean["cases"], mut_bclean["node_provenance"], mut_bclean["python_provenance"]
        )
        self.assertFalse(mut_bclean["summary"]["verification_passed"])
        self.assertEqual(mut_bclean["summary"]["node_invariants"]["baseline_classification_failed_ids"], ["DOCX-01"])

        mut_xhigh = copy.deepcopy(data)
        x1 = next(c for c in mut_xhigh["cases"] if c["id"] == "XLSX-01")
        for rt in ("node", "python"):
            x1[rt]["before_risk_level"] = "high"
            x1[rt]["before_findings_count"] = 1
        mut_xhigh["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_xhigh["cases"], mut_xhigh["node_provenance"], mut_xhigh["python_provenance"]
        )
        self.assertFalse(mut_xhigh["summary"]["verification_passed"])
        self.assertEqual(mut_xhigh["summary"]["node_invariants"]["baseline_classification_failed_ids"], ["XLSX-01"])

        # Mutation 5 (P2-2 & R2 P2-1): clean control mutating decompressed package content MUST FAIL AND flip Section 3 disclosure
        mut_pkg = copy.deepcopy(data)
        x1_p = next(c for c in mut_pkg["cases"] if c["id"] == "XLSX-01")
        x1_p["node"]["decompressed_package_content_unchanged"] = False
        mut_pkg["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_pkg["cases"], mut_pkg["node_provenance"], mut_pkg["python_provenance"]
        )
        self.assertFalse(mut_pkg["summary"]["verification_passed"])
        self.assertFalse(mut_pkg["summary"]["node_invariants"]["all_2_clean_controls_content_unchanged"])
        md_pkg = rem.render_ooxml_remediation_markdown(mut_pkg)
        self.assertIn("Clean-control verification failed (`XLSX-01`)", md_pkg)
        self.assertNotIn("Both clean controls report `changed=false` and preserve **100% identical", md_pkg)

        # Mutation 6 (P1-2 & R2 P1-1 & R4 P2-1): cached-only formula deletion on VERYHIDDEN MUST FAIL overall gate AND Section 3 must NOT claim 3/3 intact
        mut_vh_cached = copy.deepcopy(data)
        vh_c = next(c for c in mut_vh_cached["cases"] if c["id"] == "OOXML-ADV-XLSX-VERYHIDDEN")
        for rt in ("node", "python"):
            vh_c[rt]["after_formulas_present"] = False
            vh_c[rt]["after_baseline_formula_diffs"] = ["Summary!A1: expected 'Rates!B1*10', got None"]
            vh_c[rt]["after_broken_formula_dependencies"] = []
            vh_c[rt]["after_formulas_executable_intact"] = False
        mut_vh_cached["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_vh_cached["cases"], mut_vh_cached["node_provenance"], mut_vh_cached["python_provenance"]
        )
        self.assertFalse(mut_vh_cached["summary"]["verification_passed"])
        self.assertFalse(mut_vh_cached["summary"]["node_invariants"]["all_3_xlsx_formula_elements_preserved"])
        md_vh_c = rem.render_ooxml_remediation_markdown(mut_vh_cached)
        self.assertIn("Formula preservation failure", md_vh_c)
        self.assertIn("Summary!A1: expected 'Rates!B1*10', got None", md_vh_c)
        self.assertNotIn("All 3/3 XLSX workbooks retained intact formula dependencies", md_vh_c)

        # Mutation 6b (R2 P2-2 & R3 P2-3): divergent Python-only warning on DOCX-02 and VERYHIDDEN MUST render BOTH Node and Python warnings/counts in Section 3
        mut_warn = copy.deepcopy(data)
        d2_w = next(c for c in mut_warn["cases"] if c["id"] == "DOCX-02")
        d2_w["python"]["warnings"].append("Python-only extra warning")
        vh_w = next(c for c in mut_warn["cases"] if c["id"] == "OOXML-ADV-XLSX-VERYHIDDEN")
        vh_w["python"]["warnings"].append("Python-only hidden-sheet warning")
        mut_warn["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_warn["cases"], mut_warn["node_provenance"], mut_warn["python_provenance"]
        )
        self.assertEqual(mut_warn["summary"]["warnings_divergent_ids"], ["DOCX-02", "OOXML-ADV-XLSX-VERYHIDDEN"])
        md_warn = rem.render_ooxml_remediation_markdown(mut_warn)
        self.assertIn("Sanitizer warning mismatch (`DOCX-02`)", md_warn)
        self.assertIn("Python-only extra warning", md_warn)
        self.assertIn("Node `0` / Python `1` sanitizer warning(s)", md_warn)
        self.assertIn("Python-only hidden-sheet warning", md_warn)

        # Mutation 6b2 (R3 P2-1 & R4 P2-1): unexpected broken dependency on COMMENTS or XLSX-01 MUST FAIL all_3_xlsx_formula_elements_preserved AND NOT be misattributed to veryHidden removal
        for non_vh_id in ("XLSX-01", "OOXML-ADV-XLSX-COMMENTS"):
            mut_dep = copy.deepcopy(data)
            row_dep = next(c for c in mut_dep["cases"] if c["id"] == non_vh_id)
            row_dep["node"]["after_broken_formula_dependencies"] = [
                {"sheet": "Budget", "cell": "D2", "formula": "Missing!A1", "missing_sheet": "Missing"}
            ]
            row_dep["node"]["after_formulas_executable_intact"] = False
            mut_dep["summary"], _ = rem.build_ooxml_remediation_summary(
                mut_dep["cases"], mut_dep["node_provenance"], mut_dep["python_provenance"]
            )
            self.assertFalse(mut_dep["summary"]["node_invariants"]["all_3_xlsx_formula_elements_preserved"], non_vh_id)
            self.assertIn(non_vh_id, mut_dep["summary"]["node_invariants"]["xlsx_unexpected_dep_loss_ids"])
            self.assertFalse(mut_dep["summary"]["verification_passed"], non_vh_id)
            md_dep = rem.render_ooxml_remediation_markdown(mut_dep)
            self.assertIn(f"Unexpected broken formula dependency (`{non_vh_id}`)", md_dep)
            self.assertIn("missing sheet `Missing`", md_dep)
            self.assertNotIn("deleted sheet `Missing`", md_dep)
            self.assertNotIn(f"Cross-sheet formula dependency loss (`{non_vh_id}`)", md_dep)

        # Mutation 6b3 (R5 P2-3): Python-only unexpected Missing!A1 on VERYHIDDEN MUST show BOTH Node and Python dependencies in Section 3
        mut_py_dep = copy.deepcopy(data)
        vh_pd = next(c for c in mut_py_dep["cases"] if c["id"] == "OOXML-ADV-XLSX-VERYHIDDEN")
        vh_pd["python"]["after_broken_formula_dependencies"].append(
            {"sheet": "Summary", "cell": "B1", "formula": "Missing!A1", "missing_sheet": "Missing"}
        )
        mut_py_dep["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_py_dep["cases"], mut_py_dep["node_provenance"], mut_py_dep["python_provenance"]
        )
        self.assertFalse(mut_py_dep["summary"]["verification_passed"])
        md_py_dep = rem.render_ooxml_remediation_markdown(mut_py_dep)
        self.assertIn("Unexpected broken formula dependency (`OOXML-ADV-XLSX-VERYHIDDEN`)", md_py_dep)
        self.assertIn("Summary!B1", md_py_dep)
        self.assertIn("missing sheet `Missing`", md_py_dep)
        self.assertIn("Node:", md_py_dep)
        self.assertIn("Python:", md_py_dep)

        # Mutation 6c: visible DOCX text lost or non-hidden XLSX formula broken MUST FAIL
        mut_vis = copy.deepcopy(data)
        mut_vis["cases"][1]["node"]["visible_text_preserved"] = False
        mut_vis["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_vis["cases"], mut_vis["node_provenance"], mut_vis["python_provenance"]
        )
        self.assertFalse(mut_vis["summary"]["verification_passed"])
        self.assertFalse(mut_vis["summary"]["node_invariants"]["all_9_doc_slide_visible_text_preserved"])

        mut_xf = copy.deepcopy(data)
        x1_f = next(c for c in mut_xf["cases"] if c["id"] == "XLSX-01")
        x1_f["node"]["after_formulas_executable_intact"] = False
        mut_xf["summary"], _ = rem.build_ooxml_remediation_summary(
            mut_xf["cases"], mut_xf["node_provenance"], mut_xf["python_provenance"]
        )
        self.assertFalse(mut_xf["summary"]["verification_passed"])
        self.assertFalse(mut_xf["summary"]["node_invariants"]["all_2_non_hidden_xlsx_formulas_intact"])

        # Mutation 7: untracked provenance flips heading to Unverified Dual-Runtime Provenance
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
