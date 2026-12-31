#!/usr/bin/env python3
"""
Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study:
  Before-vs-After Verification of Sophon-LLC/sophon-mcp Node.js ESM vs. Python 3 Stdlib Sanitizers

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Evaluates 12 deterministic OOXML fixtures (5 archived corpus fixtures verified against data/fixtures.jsonl
+ 7 Phase 2 adversarial/control OOXML fixtures) through BOTH zero-dependency copy-only sanitizers
(`bin/sophon-ooxml-sanitize.mjs` and isolated `python3 -I -B` `sophon_pdf_audit.ooxml_sanitize`) under
`--preset strict_clean`, then independently verifies:
  1. Bit-exact output ZIP parity between Node.js ESM and Python 3 Stdlib sanitized archives
  2. Fresh OPC integrity (ZIP CRC, [Content_Types].xml, internal officeDocument + format-matched
     main-doc content type, valid ECMA-376 TargetMode, all internal .rels targets, XML well-formedness)
     on all 24 sanitized outputs
  3. Baseline risk/finding classification and expected `changed` status on both runtimes
  4. Independent post-sanitization security re-audit (Node `bin/audit-ooxml.mjs` + Python `ooxml.py`)
     including explicit `--canary` checks proving 4/4 canary leaks exist before and are purged after
  5. Independent raw ZIP XML/rels member scan confirming every configured forbidden marker exists in the
     unsanitized baseline archive and zero bytes survive after sanitization
  6. XML-element-aware visible text (`<w:t>` outside `<w:del>`/`<w:vanish>`, `<a:t>` on non-hidden slides)
     and `<c><f>` formula & cross-sheet dependency verification (explicitly surfacing hidden-sheet formula
     dependency loss when `strict_clean` removes a referenced `veryHidden` worksheet)
  7. Clean-control package content preservation (`changed == False`, `risk_level == "clean"`, and identical
     decompressed ZIP member map before vs. after)

Usage:
  python3 scripts/run_ooxml_remediation_study.py \
    --node-sanitize-bin /path/to/sophon-mcp/bin/sophon-ooxml-sanitize.mjs \
    --node-audit-bin /path/to/sophon-mcp/bin/audit-ooxml.mjs \
    --python-src-dir /path/to/sophon-mcp/python \
    --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import run_ooxml_hidden_data_parity_study as p2

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "ooxml-remediation-study.json"
OUT_MD_PATH = RESULTS_DIR / "OOXML-REMEDIATION-STUDY.md"

SANITIZE_PRESET = "strict_clean"
EXPECTED_TOTAL_REMEDIATION_FIXTURES = 12
EXPECTED_LEAK_FIXTURES = 10
EXPECTED_CLEAN_CONTROLS = 2
EXPECTED_CANARY_FIXTURES = 4
EXPECTED_DOC_SLIDE_FIXTURES = 9
EXPECTED_XLSX_FIXTURES = 3
EXPECTED_NON_HIDDEN_XLSX_FIXTURES = 2

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
SML_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
WORKSHEET_REL_TYPE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"

EXPECTED_REMEDIATION_IDS = frozenset({
    "DOCX-01",
    "DOCX-02",
    "DOCX-06",
    "PPTX-03",
    "XLSX-01",
    "OOXML-ADV-XLSX-VERYHIDDEN",
    "OOXML-ADV-XLSX-COMMENTS",
    "OOXML-ADV-PPTX-HIDDEN-SLIDE",
    "OOXML-ADV-DOCX-VANISH",
    "OOXML-ADV-DOCX-EXT-BEACON",
    "OOXML-ADV-DOCX-UNICODE-TAG",
    "OOXML-ADV-DOCX-CLEAN-STRIPPED",
})

# Tuple:
# (id, source_suite, ext, group, expect_changed, canary,
#  forbidden_substrings, required_visible_texts, required_formulas, allow_hidden_sheet_dep_loss)
REMEDIATION_SPECS = (
    (
        "DOCX-01",
        "archived_corpus",
        "docx",
        "leak_metadata",
        True,
        None,
        ("Sophon Open Benchmark Harness",),
        ("1. Executive Architecture Overview",),
        (),
        False,
    ),
    (
        "DOCX-02",
        "archived_corpus",
        "docx",
        "leak_revisions_comments",
        True,
        None,
        ("Verify revision preservation after save.",),
        ("Baseline clause with explicit consent notice",),
        (),
        False,
    ),
    (
        "DOCX-06",
        "archived_corpus",
        "docx",
        "leak_custom_properties",
        True,
        None,
        ("OpenBenchmarkQA",),
        ("Fixture inspecting custom.xml document property retention and scrubbing.",),
        (),
        False,
    ),
    (
        "PPTX-03",
        "archived_corpus",
        "pptx",
        "leak_speaker_notes",
        True,
        None,
        ("Speaker note benchmark marker: verify preservation on save and removal on PDF export.",),
        ("Public Slide Headline",),
        (),
        False,
    ),
    (
        "XLSX-01",
        "archived_corpus",
        "xlsx",
        "clean_control",
        False,
        None,
        (),
        (),
        ("SUM(A1:C1)", "AVERAGE(A1:C1)", 'IF(A2>500,"OK","LOW")'),
        False,
    ),
    (
        "OOXML-ADV-XLSX-VERYHIDDEN",
        "phase2_adversarial",
        "xlsx",
        "leak_very_hidden_sheet",
        True,
        "SYNTH-OOXML-CANARY-VH-01",
        ("SYNTH-OOXML-CANARY-VH-01",),
        (),
        ("Rates!B1*10",),
        True,
    ),
    (
        "OOXML-ADV-XLSX-COMMENTS",
        "phase2_adversarial",
        "xlsx",
        "leak_xlsx_comments",
        True,
        "SYNTH-OOXML-CANARY-CMT-02",
        ("SYNTH-OOXML-CANARY-CMT-02",),
        (),
        ("SUM(A1:C1)", "AVERAGE(A1:C1)", 'IF(A2>500,"OK","LOW")'),
        False,
    ),
    (
        "OOXML-ADV-PPTX-HIDDEN-SLIDE",
        "phase2_adversarial",
        "pptx",
        "leak_hidden_slide",
        True,
        "SYNTH-OOXML-CANARY-SLD-03",
        ("SYNTH-OOXML-CANARY-SLD-03",),
        ("Slide 1: Problem Statement",),
        (),
        False,
    ),
    (
        "OOXML-ADV-DOCX-VANISH",
        "phase2_adversarial",
        "docx",
        "leak_vanish_text",
        True,
        "SYNTH-OOXML-CANARY-VAN-04",
        ("SYNTH-OOXML-CANARY-VAN-04",),
        ("1. Executive Architecture Overview",),
        (),
        False,
    ),
    (
        "OOXML-ADV-DOCX-EXT-BEACON",
        "phase2_adversarial",
        "docx",
        "leak_external_beacon",
        True,
        None,
        ("example.invalid",),
        ("1. Executive Architecture Overview",),
        (),
        False,
    ),
    (
        "OOXML-ADV-DOCX-UNICODE-TAG",
        "phase2_adversarial",
        "docx",
        "leak_unicode_tag",
        True,
        None,
        ("".join(chr(0xE0000 + ord(ch)) for ch in "SYNTH-TAG-SMUGGLE-06"),),
        ("1. Executive Architecture Overview", "Visible summary."),
        (),
        False,
    ),
    (
        "OOXML-ADV-DOCX-CLEAN-STRIPPED",
        "phase2_adversarial",
        "docx",
        "clean_control",
        False,
        None,
        (),
        ("1. Executive Architecture Overview",),
        (),
        False,
    ),
)

NODE_SANITIZE_MANIFEST = (
    "bin/sophon-ooxml-sanitize.mjs",
    "bin/audit-ooxml.mjs",
    "src/ooxml-sanitize.mjs",
    "src/ooxml-audit.mjs",
    "src/unicode-scan.mjs",
    "src/cli-meta.mjs",
    "package.json",
)

_ISOLATED_PYTHON_SANITIZE_LAUNCHER = """
import pathlib, sys
src_dir = pathlib.Path(sys.argv[1]).resolve(strict=True)
pkg_root = (src_dir / "sophon_pdf_audit").resolve(strict=True)
sys.path.insert(0, str(src_dir))
import sophon_pdf_audit.ooxml_sanitize as _san
import sophon_pdf_audit.ooxml as _ooxml
import sophon_pdf_audit._cli_meta as _meta
for _mod in (_san, _ooxml, _meta):
    _mf = getattr(_mod, "__file__", None)
    if not _mf:
        raise RuntimeError(f"module {_mod.__name__} has no __file__")
    _mp = pathlib.Path(_mf).resolve(strict=True)
    if pkg_root not in _mp.parents:
        raise RuntimeError(f"module {_mod.__name__} loaded outside {pkg_root}: {_mp}")
sys.exit(_san.main(sys.argv[2:]))
""".strip()

_EXCEL_STRING_LITERAL_RE = re.compile(r'"(?:[^"]|"")*"')
_EXCEL_QUOTED_SHEET_REF_RE = re.compile(r"'((?:[^']|'')+)'!")
_EXCEL_UNQUOTED_SHEET_REF_RE = re.compile(r"(?<![A-Za-z0-9_.\]'!])([A-Za-z_\\][A-Za-z0-9_.]*(?::[A-Za-z_\\][A-Za-z0-9_.]*)?)!")


def _validate_node_sanitize_entrypoint(node_san_bin: str | Path) -> Path:
    p = Path(node_san_bin)
    if not p.is_file():
        raise RuntimeError(f"Node OOXML sanitize entrypoint does not exist as a regular file: {str(node_san_bin)!r}")
    resolved = p.resolve(strict=True)
    if resolved.name != "sophon-ooxml-sanitize.mjs" or resolved.parent.name != "bin":
        raise RuntimeError(
            "OOXML remediation study requires canonical Node.js ESM entrypoint 'bin/sophon-ooxml-sanitize.mjs', "
            f"got {resolved.parent.name}/{resolved.name}"
        )
    repo_root = resolved.parent.parent
    for rel in NODE_SANITIZE_MANIFEST:
        if not (repo_root / rel).is_file():
            raise RuntimeError(f"Node OOXML sanitize entrypoint missing required dependency: {rel}")
    return resolved


def _run_python_sanitize_cli(
    python_src_dir: Path,
    cli_args: list[str],
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess:
    resolved = Path(python_src_dir).resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    cmd = [sys.executable, "-I", "-B", "-c", _ISOLATED_PYTHON_SANITIZE_LAUNCHER, str(resolved), *cli_args]
    return subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=str(cwd) if cwd is not None else None)


def _validate_sanitize_payload(
    data: object,
    input_path: Path,
    output_path: Path,
    expected_format: str,
    expected_in_bytes: int,
    expected_in_sha256: str,
) -> dict:
    """Strictly validate sanitizer CLI JSON output and bind input/output paths, byte sizes, and SHA-256 digests."""
    if not input_path.is_file():
        raise RuntimeError(f"Input OOXML file does not exist: {str(input_path)!r}")
    if not output_path.is_file():
        raise RuntimeError(f"Sanitized output OOXML file was not created: {str(output_path)!r}")
    if type(expected_in_bytes) is not int or expected_in_bytes < 0:
        raise RuntimeError(f"expected_in_bytes must be a nonnegative exact int, got {expected_in_bytes!r}")

    in_resolved = input_path.resolve(strict=True)
    out_resolved = output_path.resolve(strict=True)
    out_raw = out_resolved.read_bytes()
    out_len = len(out_raw)
    out_sha = hashlib.sha256(out_raw).hexdigest()

    if not isinstance(data, dict):
        raise RuntimeError(f"Sanitizer CLI returned non-object JSON on {input_path.name}")
    if data.get("ok") is not True:
        raise RuntimeError(f"Sanitizer CLI reported ok={data.get('ok')!r} on {input_path.name}")
    if data.get("valid_document") is not True:
        raise RuntimeError(f"Sanitizer CLI reported valid_document={data.get('valid_document')!r} on {input_path.name}")
    if data.get("dry_run") is not False:
        raise RuntimeError(f"Sanitizer CLI reported dry_run={data.get('dry_run')!r} on {input_path.name}")
    if data.get("preset") != SANITIZE_PRESET:
        raise RuntimeError(f"Sanitizer CLI reported preset={data.get('preset')!r} != {SANITIZE_PRESET!r}")
    if data.get("format") != expected_format:
        raise RuntimeError(f"Sanitizer CLI reported format={data.get('format')!r} != {expected_format!r}")
    if not isinstance(data.get("changed"), bool):
        raise RuntimeError(f"Sanitizer CLI reported non-bool changed={data.get('changed')!r}")

    for field, target_resolved in (("input_file", in_resolved), ("output_file", out_resolved)):
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            raise RuntimeError(f"Sanitizer CLI missing/invalid {field}={val!r}")
        if val != target_resolved.name:
            try:
                got_resolved = Path(val).resolve(strict=True)
            except OSError as exc:
                raise RuntimeError(f"Sanitizer CLI unresolvable {field}={val!r}: {exc}") from exc
            if got_resolved != target_resolved:
                raise RuntimeError(f"Sanitizer CLI {field}={val!r} != requested {str(target_resolved)!r}")

    if data.get("before_sha256") != expected_in_sha256:
        raise RuntimeError(f"Sanitizer CLI before_sha256 mismatch on {input_path.name}")
    if data.get("after_sha256") != out_sha:
        raise RuntimeError(f"Sanitizer CLI after_sha256 mismatch on {input_path.name}")
    if type(data.get("bytes_before")) is not int or data["bytes_before"] != expected_in_bytes:
        raise RuntimeError(f"Sanitizer CLI bytes_before mismatch on {input_path.name}")
    if type(data.get("bytes_after")) is not int or data["bytes_after"] != out_len:
        raise RuntimeError(f"Sanitizer CLI bytes_after mismatch on {input_path.name}")
    if type(data.get("bytes_delta")) is not int or data["bytes_delta"] != (out_len - expected_in_bytes):
        raise RuntimeError(f"Sanitizer CLI bytes_delta mismatch on {input_path.name}")
    ops = data.get("operations_applied")
    if not isinstance(ops, dict) or not all(
        isinstance(k, str) and (isinstance(v, bool) or (type(v) is int and v >= 0)) for k, v in ops.items()
    ):
        raise RuntimeError(f"Sanitizer CLI invalid operations_applied on {input_path.name}")
    if not isinstance(data.get("parts_removed"), list) or not all(isinstance(x, str) for x in data["parts_removed"]):
        raise RuntimeError(f"Sanitizer CLI invalid parts_removed on {input_path.name}")
    warnings = data.get("warnings")
    if not isinstance(warnings, list) or not all(isinstance(w, str) and bool(w.strip()) for w in warnings):
        raise RuntimeError(f"Sanitizer CLI invalid warnings on {input_path.name}: must be list[non-empty str]")

    return data


def _read_zip_member_map(zip_path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        if len(names) != len(set(names)):
            raise RuntimeError(f"Duplicate ZIP entries in {zip_path.name}")
        return {name: zf.read(name) for name in sorted(names)}


def _scan_raw_ooxml_markers(ooxml_path: Path, markers: tuple[str, ...]) -> list[str]:
    """Scan all decompressed XML/rels parts for literal secret/canary/beacon/tag markers."""
    if not markers:
        return []
    combined_parts: list[str] = []
    with zipfile.ZipFile(ooxml_path, "r") as zf:
        for name in sorted(zf.namelist()):
            if name.endswith(".xml") or name.endswith(".rels"):
                combined_parts.append(zf.read(name).decode("utf-8", errors="replace"))
    corpus_text = "\n".join(combined_parts)
    return [m for m in markers if m in corpus_text]


def _verify_baseline_markers(in_path: Path, case_id: str, forbidden: tuple[str, ...]) -> bool:
    """Verify every configured forbidden marker exists in the unsanitized baseline OOXML archive."""
    if not forbidden:
        return True
    baseline_found = _scan_raw_ooxml_markers(in_path, forbidden)
    missing_baseline = [m for m in forbidden if m not in baseline_found]
    if missing_baseline:
        raise RuntimeError(
            f"Baseline fixture {case_id} is missing configured forbidden marker(s): {missing_baseline!r}"
        )
    return True


def _extract_excel_formula_sheet_refs(formula: str) -> list[str]:
    """Extract referenced worksheet names from an Excel formula string, ignoring string literals."""
    stripped = _EXCEL_STRING_LITERAL_RE.sub('""', formula)
    refs: list[str] = []

    def _consume_quoted(match: re.Match[str]) -> str:
        raw_sheet = match.group(1).replace("''", "'")
        # Strip optional external workbook prefix like [1]Sheet1
        if "]" in raw_sheet:
            raw_sheet = raw_sheet.split("]", 1)[1]
        for part in raw_sheet.split(":"):
            if part:
                refs.append(part)
        return " "

    without_quoted = _EXCEL_QUOTED_SHEET_REF_RE.sub(_consume_quoted, stripped)
    for match in _EXCEL_UNQUOTED_SHEET_REF_RE.finditer(without_quoted):
        for part in match.group(1).split(":"):
            if part:
                refs.append(part)
    return refs


def _is_w_flag_enabled(el: ET.Element | None) -> bool:
    if el is None:
        return False
    val = el.attrib.get(f"{{{W_NS}}}val")
    if val is None:
        return True
    return val.strip().lower() not in ("0", "false")


def _extract_docx_visible_paragraphs(zf: zipfile.ZipFile) -> list[str]:
    if "word/document.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("word/document.xml"))
    body = root.find(f"{{{W_NS}}}body")
    if body is None:
        return []

    def _collect_run_texts(node: ET.Element, out: list[str]) -> None:
        for child in node:
            if child.tag == f"{{{W_NS}}}del":
                continue
            if child.tag == f"{{{W_NS}}}r":
                rpr = child.find(f"{{{W_NS}}}rPr")
                if rpr is not None:
                    if _is_w_flag_enabled(rpr.find(f"{{{W_NS}}}vanish")) or _is_w_flag_enabled(
                        rpr.find(f"{{{W_NS}}}webHidden")
                    ):
                        continue
                for sub in child:
                    if sub.tag == f"{{{W_NS}}}t" and sub.text:
                        out.append(sub.text)
            else:
                _collect_run_texts(child, out)

    paragraphs: list[str] = []
    for p in body.iter(f"{{{W_NS}}}p"):
        chunks: list[str] = []
        _collect_run_texts(p, chunks)
        joined = "".join(chunks)
        if joined:
            paragraphs.append(joined)
    return paragraphs


def _extract_pptx_visible_paragraphs(zf: zipfile.ZipFile) -> list[str]:
    names = set(zf.namelist())
    if "ppt/presentation.xml" not in names or "ppt/_rels/presentation.xml.rels" not in names:
        return []
    pres = ET.fromstring(zf.read("ppt/presentation.xml"))
    pres_rels = ET.fromstring(zf.read("ppt/_rels/presentation.xml.rels"))
    rel_map: dict[str, str] = {}
    for rel in pres_rels.findall(f"{{{p2.OPC_REL_NS}}}Relationship"):
        rid = rel.attrib.get("Id")
        target = rel.attrib.get("Target")
        if rid and target and rel.attrib.get("TargetMode") in (None, "Internal"):
            rel_map[rid] = p2._resolve_opc_rel_target("ppt/_rels/presentation.xml.rels", target)

    paragraphs: list[str] = []
    for sld_id in pres.findall(f".//{{{P_NS}}}sldId"):
        rid = sld_id.attrib.get(f"{{{R_NS}}}id")
        slide_part = rel_map.get(rid or "")
        if not slide_part or slide_part not in names:
            continue
        slide_root = ET.fromstring(zf.read(slide_part))
        show_attr = (slide_root.attrib.get("show") or "").strip().lower()
        if show_attr in ("0", "false"):
            continue
        for p_el in slide_root.iter(f"{{{A_NS}}}p"):
            chunks = [t.text for t in p_el.iter(f"{{{A_NS}}}t") if t.text]
            joined = "".join(chunks)
            if joined:
                paragraphs.append(joined)
    return paragraphs


def _is_documented_veryhidden_dep(case_id: str, allow_flag: object, dep: dict) -> bool:
    return (
        case_id == "OOXML-ADV-XLSX-VERYHIDDEN"
        and bool(allow_flag)
        and (dep.get("sheet"), dep.get("cell"), dep.get("formula"), dep.get("missing_sheet"))
        == ("Summary", "A1", "Rates!B1*10", "Rates")
    )


def _inspect_xlsx_visible_and_formulas(zf: zipfile.ZipFile) -> dict:
    names = set(zf.namelist())
    if "xl/workbook.xml" not in names or "xl/_rels/workbook.xml.rels" not in names:
        missing_parts = [p for p in ("xl/workbook.xml", "xl/_rels/workbook.xml.rels") if p not in names]
        return {
            "visible_texts": [],
            "formulas": [],
            "visible_formula_map": {},
            "broken_formula_dependencies": [],
            "dangling_sheet_declarations": [f"missing:{p}" for p in missing_parts],
            "unresolved_formula_cells": [f"missing:{p}" for p in missing_parts],
            "full_calc_on_load": False,
        }

    wb = ET.fromstring(zf.read("xl/workbook.xml"))
    wb_rels = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
    worksheet_rel_map: dict[str, str] = {}
    for rel in wb_rels.findall(f"{{{p2.OPC_REL_NS}}}Relationship"):
        rid = rel.attrib.get("Id")
        target = rel.attrib.get("Target")
        rel_type = rel.attrib.get("Type")
        if (
            rid
            and target
            and rel.attrib.get("TargetMode") in (None, "Internal")
            and rel_type == WORKSHEET_REL_TYPE
        ):
            worksheet_rel_map[rid] = p2._resolve_opc_rel_target("xl/_rels/workbook.xml.rels", target)

    calc_pr = wb.find(f"{{{SML_NS}}}calcPr")
    full_calc_on_load = (
        calc_pr is not None and (calc_pr.attrib.get("fullCalcOnLoad") or "").strip().lower() in ("1", "true")
    )

    shared_strings: list[str] = []
    if "xl/sharedStrings.xml" in names:
        sst = ET.fromstring(zf.read("xl/sharedStrings.xml"))
        for si in sst.findall(f"{{{SML_NS}}}si"):
            shared_strings.append("".join(t.text or "" for t in si.iter(f"{{{SML_NS}}}t")))

    resolved_sheet_names_lower: set[str] = set()
    dangling_sheet_declarations: list[str] = []
    visible_sheets: list[tuple[str, str]] = []
    for sh in wb.findall(f".//{{{SML_NS}}}sheet"):
        sh_name = sh.attrib.get("name") or ""
        sh_state = (sh.attrib.get("state") or "visible").strip()
        rid = sh.attrib.get(f"{{{R_NS}}}id") or ""
        part_name = worksheet_rel_map.get(rid)
        if not part_name or part_name not in names:
            dangling_sheet_declarations.append(sh_name or rid or "<unnamed>")
            continue
        try:
            ws_root = ET.fromstring(zf.read(part_name))
        except ET.ParseError:
            dangling_sheet_declarations.append(sh_name or rid or "<unnamed>")
            continue
        if ws_root.tag != f"{{{SML_NS}}}worksheet":
            dangling_sheet_declarations.append(sh_name or rid or "<unnamed>")
            continue
        if sh_name:
            resolved_sheet_names_lower.add(sh_name.lower())
        if sh_state == "visible":
            visible_sheets.append((sh_name, part_name))

    visible_texts: list[str] = []
    formulas: list[str] = []
    visible_formula_map: dict[str, str] = {}
    broken_deps: list[dict] = []
    unresolved_formula_cells: list[str] = []

    for sh_name, part_name in visible_sheets:
        ws = ET.fromstring(zf.read(part_name))
        all_cells = ws.findall(f".//{{{SML_NS}}}c")
        # Pass 1: collect shared-formula master expressions by si across all <f> children
        shared_masters: dict[str, str] = {}
        accounted_f_count = 0
        for cell in all_cells:
            for f_el in cell.findall(f"{{{SML_NS}}}f"):
                f_type = (f_el.attrib.get("t") or "normal").strip()
                f_si = (f_el.attrib.get("si") or "").strip()
                raw_txt = (f_el.text or "").strip()
                if f_type == "shared" and f_si and raw_txt:
                    shared_masters[f_si] = raw_txt

        # Pass 2: account for EVERY <f> element (inline, shared master/follower, array, dataTable, multi-<f>, or empty)
        for idx, cell in enumerate(all_cells):
            cell_ref = (cell.attrib.get("r") or "").strip() or f"__unnamed_{idx}"
            cell_type = cell.attrib.get("t") or ""
            f_els = cell.findall(f"{{{SML_NS}}}f")
            if f_els:
                accounted_f_count += len(f_els)
                cell_key = f"{sh_name}!{cell_ref}"
                if cell_key in visible_formula_map:
                    cell_key = f"{sh_name}!{cell_ref}#dup{idx}"

                if len(f_els) > 1:
                    visible_formula_map[cell_key] = f"multiple_formula_elements(count={len(f_els)})"
                    unresolved_formula_cells.append(cell_key)
                    for f_el in f_els:
                        f_type = (f_el.attrib.get("t") or "normal").strip()
                        f_si = (f_el.attrib.get("si") or "").strip()
                        raw_txt = (f_el.text or "").strip()
                        expr_for_deps = raw_txt or (shared_masters.get(f_si, "") if f_type == "shared" and f_si else "")
                        if expr_for_deps:
                            for ref_sheet in _extract_excel_formula_sheet_refs(expr_for_deps):
                                if ref_sheet.lower() not in resolved_sheet_names_lower:
                                    broken_deps.append({
                                        "sheet": sh_name,
                                        "cell": cell_ref,
                                        "formula": expr_for_deps,
                                        "missing_sheet": ref_sheet,
                                    })
                    continue

                f_el = f_els[0]
                f_type = (f_el.attrib.get("t") or "normal").strip()
                f_si = (f_el.attrib.get("si") or "").strip()
                f_ref = (f_el.attrib.get("ref") or "").strip()
                raw_txt = (f_el.text or "").strip()

                if raw_txt:
                    formulas.append(raw_txt)
                    if f_type == "normal" and not f_si and not f_ref:
                        visible_formula_map[cell_key] = raw_txt
                    else:
                        visible_formula_map[cell_key] = f"{f_type}(si={f_si},ref={f_ref}):{raw_txt}"
                    expr_for_deps = raw_txt
                elif f_type == "shared" and f_si and f_si in shared_masters:
                    master_template = shared_masters[f_si]
                    visible_formula_map[cell_key] = f"shared_follower(si={f_si},master_template={master_template})"
                    unresolved_formula_cells.append(cell_key)
                    expr_for_deps = master_template
                else:
                    visible_formula_map[cell_key] = f"unresolved_formula(t={f_type},si={f_si})"
                    unresolved_formula_cells.append(cell_key)
                    expr_for_deps = ""

                if expr_for_deps:
                    for ref_sheet in _extract_excel_formula_sheet_refs(expr_for_deps):
                        if ref_sheet.lower() not in resolved_sheet_names_lower:
                            broken_deps.append({
                                "sheet": sh_name,
                                "cell": cell_ref,
                                "formula": expr_for_deps,
                                "missing_sheet": ref_sheet,
                            })
                continue  # Never treat a formula's cached <v> alone as standalone visible text

            if cell_type == "inlineStr":
                txt = "".join(t.text or "" for t in cell.iter(f"{{{SML_NS}}}t"))
                if txt:
                    visible_texts.append(txt)
            elif cell_type == "s":
                v_el = cell.find(f"{{{SML_NS}}}v")
                if v_el is not None and (v_el.text or "").isdigit():
                    ss_idx = int(v_el.text)
                    if 0 <= ss_idx < len(shared_strings):
                        visible_texts.append(shared_strings[ss_idx])
            else:
                v_el = cell.find(f"{{{SML_NS}}}v")
                if v_el is not None and v_el.text:
                    visible_texts.append(v_el.text)

        total_ws_f_count = len(ws.findall(f".//{{{SML_NS}}}f"))
        if total_ws_f_count != accounted_f_count:
            stray_key = f"{sh_name}!__stray_formula_elements"
            visible_formula_map[stray_key] = f"stray_formula_elements(extra={total_ws_f_count - accounted_f_count})"
            unresolved_formula_cells.append(stray_key)

    return {
        "visible_texts": visible_texts,
        "formulas": formulas,
        "visible_formula_map": visible_formula_map,
        "broken_formula_dependencies": broken_deps,
        "dangling_sheet_declarations": dangling_sheet_declarations,
        "unresolved_formula_cells": unresolved_formula_cells,
        "full_calc_on_load": full_calc_on_load,
    }


def _inspect_ooxml_visible_content_and_formulas(
    ooxml_path: Path,
    ext: str,
    required_visible_texts: tuple[str, ...],
    required_formulas: tuple[str, ...],
    baseline_formula_map: dict[str, str] | None = None,
) -> dict:
    """Inspect visible text and Excel formula elements strictly from parsed XML elements (never XML comments)."""
    with zipfile.ZipFile(ooxml_path, "r") as zf:
        if ext == "docx":
            visible_texts = _extract_docx_visible_paragraphs(zf)
            formulas: list[str] = []
            visible_formula_map: dict[str, str] = {}
            broken_deps: list[dict] = []
            dangling_sheets: list[str] = []
            unresolved_formulas: list[str] = []
            full_calc_on_load = False
        elif ext == "pptx":
            visible_texts = _extract_pptx_visible_paragraphs(zf)
            formulas = []
            visible_formula_map = {}
            broken_deps = []
            dangling_sheets = []
            unresolved_formulas = []
            full_calc_on_load = False
        elif ext == "xlsx":
            xlsx_info = _inspect_xlsx_visible_and_formulas(zf)
            visible_texts = xlsx_info["visible_texts"]
            formulas = xlsx_info["formulas"]
            visible_formula_map = xlsx_info["visible_formula_map"]
            broken_deps = xlsx_info["broken_formula_dependencies"]
            dangling_sheets = xlsx_info["dangling_sheet_declarations"]
            unresolved_formulas = xlsx_info["unresolved_formula_cells"]
            full_calc_on_load = xlsx_info["full_calc_on_load"]
        else:
            raise ValueError(f"Unsupported OOXML format: {ext!r}")

    joined_visible = "\n".join(visible_texts)
    missing_visible = [s for s in required_visible_texts if s not in joined_visible]
    formula_set = set(formulas)
    missing_formulas = [f for f in required_formulas if f not in formula_set]
    baseline_formula_diffs: list[str] = []
    if baseline_formula_map is not None:
        for cell_key in sorted(set(baseline_formula_map.keys()) | set(visible_formula_map.keys())):
            expected_expr = baseline_formula_map.get(cell_key)
            got_expr = visible_formula_map.get(cell_key)
            if got_expr != expected_expr:
                baseline_formula_diffs.append(f"{cell_key}: expected {expected_expr!r}, got {got_expr!r}")

    formulas_present = (
        len(missing_formulas) == 0
        and len(baseline_formula_diffs) == 0
        and len(unresolved_formulas) == 0
    )
    return {
        "visible_text_preserved": len(missing_visible) == 0,
        "missing_visible_texts": missing_visible,
        "visible_formula_map": visible_formula_map,
        "formulas_present": formulas_present,
        "missing_formulas": missing_formulas,
        "baseline_formula_diffs": baseline_formula_diffs,
        "unresolved_formula_cells": unresolved_formulas,
        "broken_formula_dependencies": broken_deps,
        "dangling_sheet_declarations": dangling_sheets,
        "formulas_executable_intact": (formulas_present and len(broken_deps) == 0 and len(dangling_sheets) == 0),
        "full_calc_on_load": full_calc_on_load,
    }


def _collect_node_sanitize_provenance(node_san_bin: Path, node_aud_bin: Path) -> dict:
    san_resolved = _validate_node_sanitize_entrypoint(node_san_bin)
    aud_resolved = p2._validate_node_ooxml_entrypoint(node_aud_bin)
    if san_resolved.parent.parent != aud_resolved.parent.parent:
        raise RuntimeError("Node sanitize and audit entrypoints must belong to the same sophon-mcp checkout")
    ver_proc = subprocess.run(["node", str(san_resolved), "--version"], capture_output=True, text=True, check=False)
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"Node sanitize CLI --version failed: {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    repo_root = san_resolved.parent.parent
    manifest = [(rel, repo_root / rel) for rel in NODE_SANITIZE_MANIFEST]
    h = hashlib.sha256()
    for label, fp in manifest:
        h.update(label.encode("utf-8") + b"\0" + fp.read_bytes() + b"\0")
    source_tree_sha256_12 = h.hexdigest()[:12]
    worktree_root, git_commit, git_short, git_dirty = p2._git_provenance(san_resolved.parent)
    tracked_head_verified = p2._verify_files_match_tracked_head(worktree_root, git_commit, manifest)

    return {
        "entrypoint_name": f"{san_resolved.parent.name}/{san_resolved.name}",
        "audit_entrypoint_name": f"{aud_resolved.parent.name}/{aud_resolved.name}",
        "cli_version": cli_version,
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_short,
        "git_dirty": git_dirty,
        "tracked_head_verified": tracked_head_verified,
    }


def _collect_python_sanitize_provenance(python_src_dir: Path) -> dict:
    resolved = python_src_dir.resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    ver_proc = _run_python_sanitize_cli(resolved, ["--version"])
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"Python sanitize CLI --version failed: {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    py_files = sorted(
        (p for p in pkg_dir.rglob("*.py") if "__pycache__" not in p.parts),
        key=lambda p: p.relative_to(pkg_dir).as_posix(),
    )
    present_names = {p.name for p in py_files}
    missing = sorted({"ooxml_sanitize.py", "ooxml.py", "_cli_meta.py"} - present_names)
    if missing:
        raise RuntimeError(f"Expected Python OOXML sanitize file(s) missing: {', '.join(missing)}")
    h = hashlib.sha256()
    for tf in py_files:
        rel = tf.relative_to(pkg_dir).as_posix()
        h.update(rel.encode("utf-8") + b"\0" + tf.read_bytes() + b"\0")
    source_tree_sha256_12 = h.hexdigest()[:12]

    worktree_root, git_commit, git_short, git_dirty = p2._git_provenance(resolved)
    canonical_py_manifest = [(f"python/sophon_pdf_audit/{tf.relative_to(pkg_dir).as_posix()}", tf) for tf in py_files]
    tracked_head_verified = p2._verify_files_match_tracked_head(
        worktree_root,
        git_commit,
        canonical_py_manifest,
        expected_tree_prefix="python/sophon_pdf_audit",
    )

    return {
        "module_name": "sophon_pdf_audit.ooxml_sanitize",
        "cli_version": cli_version,
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_short,
        "git_dirty": git_dirty,
        "tracked_head_verified": tracked_head_verified,
    }


def _evaluate_remediation_runtime(cases: list[dict], runtime_key: str) -> dict:
    leak_rows = [c for c in cases if c["group"] != "clean_control"]
    clean_rows = [c for c in cases if c["group"] == "clean_control"]
    canary_rows = [c for c in cases if c.get("expected_canary") is not None]
    doc_slide_rows = [c for c in cases if c["format"] in ("docx", "pptx")]
    xlsx_rows = [c for c in cases if c["format"] == "xlsx"]
    non_hidden_xlsx_rows = [c for c in xlsx_rows if not c.get("allow_hidden_sheet_dep_loss")]

    baseline_class_failed: list[str] = []
    expect_changed_failed: list[str] = []
    for c in cases:
        rt = c[runtime_key]
        if c["group"] == "clean_control":
            if rt["before_risk_level"] != "clean" or rt["before_findings_count"] != 0:
                baseline_class_failed.append(c["id"])
        else:
            if rt["before_risk_level"] == "clean" or rt["before_findings_count"] <= 0:
                baseline_class_failed.append(c["id"])
        if rt["changed"] is not c["expect_changed"]:
            expect_changed_failed.append(c["id"])

    clean_after_failed = [
        c["id"]
        for c in cases
        if c[runtime_key]["after_risk_level"] != "clean" or c[runtime_key]["after_findings_count"] != 0
    ]
    opc_failed = [c["id"] for c in cases if c[runtime_key]["after_opc_xml_status"] != "ok"]
    canary_survived = [
        c["id"]
        for c in canary_rows
        if c[runtime_key]["before_canary_found"] is not True or c[runtime_key]["after_canary_found"] is not False
    ]
    raw_secret_failed = [
        c["id"]
        for c in leak_rows
        if c[runtime_key].get("baseline_forbidden_markers_present") is not True
        or c[runtime_key]["raw_xml_secrets_purged"] is not True
    ]
    doc_slide_visible_lost = [
        c["id"] for c in doc_slide_rows if c[runtime_key]["visible_text_preserved"] is not True
    ]
    xlsx_baseline_formula_failed = [
        c["id"] for c in xlsx_rows if c[runtime_key]["before_formulas_executable_intact"] is not True
    ]
    xlsx_formula_elements_missing_ids = [
        c["id"]
        for c in xlsx_rows
        if c[runtime_key]["after_formulas_present"] is not True
        or bool(c[runtime_key].get("after_dangling_sheet_declarations"))
    ]
    non_hidden_xlsx_formula_failed = [
        c["id"]
        for c in non_hidden_xlsx_rows
        if c[runtime_key]["after_formulas_executable_intact"] is not True
    ]
    xlsx_unexpected_dep_loss_ids: list[str] = []
    for c in xlsx_rows:
        deps = c[runtime_key].get("after_broken_formula_dependencies") or []
        for d in deps:
            if not _is_documented_veryhidden_dep(c["id"], c.get("allow_hidden_sheet_dep_loss"), d):
                xlsx_unexpected_dep_loss_ids.append(c["id"])
                break
    xlsx_broken_dep_after_ids = [
        c["id"]
        for c in xlsx_rows
        if c[runtime_key]["after_formulas_executable_intact"] is not True
    ]
    clean_ctrl_mutated = [
        c["id"]
        for c in clean_rows
        if c[runtime_key]["changed"] is not False
        or c[runtime_key]["after_risk_level"] != "clean"
        or c[runtime_key]["after_findings_count"] != 0
        or c[runtime_key]["decompressed_package_content_unchanged"] is not True
    ]

    return {
        "total_cases": len(cases),
        "baseline_classification_matched_count": len(cases) - len(baseline_class_failed),
        "baseline_classification_failed_ids": baseline_class_failed,
        "all_12_baseline_classifications_matched": (
            len(cases) == EXPECTED_TOTAL_REMEDIATION_FIXTURES and len(baseline_class_failed) == 0
        ),
        "expect_changed_matched_count": len(cases) - len(expect_changed_failed),
        "expect_changed_failed_ids": expect_changed_failed,
        "all_12_expect_changed_matched": (
            len(cases) == EXPECTED_TOTAL_REMEDIATION_FIXTURES and len(expect_changed_failed) == 0
        ),
        "after_clean_count": len(cases) - len(clean_after_failed),
        "after_clean_failed_ids": clean_after_failed,
        "all_12_clean_after": len(cases) == EXPECTED_TOTAL_REMEDIATION_FIXTURES and len(clean_after_failed) == 0,
        "opc_valid_count": len(cases) - len(opc_failed),
        "opc_failed_ids": opc_failed,
        "all_12_opc_valid": len(cases) == EXPECTED_TOTAL_REMEDIATION_FIXTURES and len(opc_failed) == 0,
        "canaries_purged_count": len(canary_rows) - len(canary_survived),
        "canary_total": len(canary_rows),
        "canary_survived_ids": canary_survived,
        "all_4_canaries_purged": len(canary_rows) == EXPECTED_CANARY_FIXTURES and len(canary_survived) == 0,
        "raw_xml_purged_count": len(leak_rows) - len(raw_secret_failed),
        "leak_total": len(leak_rows),
        "raw_xml_failed_ids": raw_secret_failed,
        "all_10_raw_secrets_purged": len(leak_rows) == EXPECTED_LEAK_FIXTURES and len(raw_secret_failed) == 0,
        "doc_slide_visible_preserved_count": len(doc_slide_rows) - len(doc_slide_visible_lost),
        "doc_slide_total": len(doc_slide_rows),
        "doc_slide_visible_lost_ids": doc_slide_visible_lost,
        "all_9_doc_slide_visible_text_preserved": (
            len(doc_slide_rows) == EXPECTED_DOC_SLIDE_FIXTURES and len(doc_slide_visible_lost) == 0
        ),
        "xlsx_total": len(xlsx_rows),
        "xlsx_baseline_formulas_intact_count": len(xlsx_rows) - len(xlsx_baseline_formula_failed),
        "xlsx_baseline_formula_failed_ids": xlsx_baseline_formula_failed,
        "all_3_xlsx_baseline_formulas_intact": (
            len(xlsx_rows) == EXPECTED_XLSX_FIXTURES and len(xlsx_baseline_formula_failed) == 0
        ),
        "xlsx_formulas_present_after_count": len(xlsx_rows) - len(xlsx_formula_elements_missing_ids),
        "xlsx_formula_elements_missing_ids": xlsx_formula_elements_missing_ids,
        "all_3_xlsx_formula_elements_preserved": (
            len(xlsx_rows) == EXPECTED_XLSX_FIXTURES
            and len(xlsx_formula_elements_missing_ids) == 0
            and len(xlsx_unexpected_dep_loss_ids) == 0
        ),
        "xlsx_unexpected_dep_loss_ids": xlsx_unexpected_dep_loss_ids,
        "non_hidden_xlsx_formulas_intact_count": len(non_hidden_xlsx_rows) - len(non_hidden_xlsx_formula_failed),
        "non_hidden_xlsx_total": len(non_hidden_xlsx_rows),
        "non_hidden_xlsx_formula_failed_ids": non_hidden_xlsx_formula_failed,
        "all_2_non_hidden_xlsx_formulas_intact": (
            len(non_hidden_xlsx_rows) == EXPECTED_NON_HIDDEN_XLSX_FIXTURES and len(non_hidden_xlsx_formula_failed) == 0
        ),
        "xlsx_formulas_intact_after_count": len(xlsx_rows) - len(xlsx_broken_dep_after_ids),
        "xlsx_broken_formula_dependency_ids": xlsx_broken_dep_after_ids,
        "clean_controls_content_unchanged_count": len(clean_rows) - len(clean_ctrl_mutated),
        "clean_control_total": len(clean_rows),
        "clean_control_mutated_ids": clean_ctrl_mutated,
        "all_2_clean_controls_content_unchanged": (
            len(clean_rows) == EXPECTED_CLEAN_CONTROLS and len(clean_ctrl_mutated) == 0
        ),
    }


def build_ooxml_remediation_summary(
    case_rows: list[dict],
    node_prov: dict,
    py_prov: dict,
) -> tuple[dict, bool]:
    total = len(case_rows)
    seen_ids = [r["id"] for r in case_rows]
    corpus_complete = (
        total == EXPECTED_TOTAL_REMEDIATION_FIXTURES
        and len(set(seen_ids)) == EXPECTED_TOTAL_REMEDIATION_FIXTURES
        and set(seen_ids) == EXPECTED_REMEDIATION_IDS
    )

    bit_exact_matches = sum(1 for r in case_rows if r["bit_exact_output_parity"])
    divergent_output_ids = [r["id"] for r in case_rows if not r["bit_exact_output_parity"]]
    warnings_divergent_ids = [r["id"] for r in case_rows if r["node"].get("warnings") != r["python"].get("warnings")]

    node_inv = _evaluate_remediation_runtime(case_rows, "node")
    py_inv = _evaluate_remediation_runtime(case_rows, "python")

    same_git_commit = bool(
        node_prov.get("git_commit")
        and py_prov.get("git_commit")
        and node_prov.get("git_commit") == py_prov.get("git_commit")
    )
    clean_git_checkouts = node_prov.get("git_dirty") is False and py_prov.get("git_dirty") is False
    tracked_head_sources = (
        node_prov.get("tracked_head_verified") is True and py_prov.get("tracked_head_verified") is True
    )

    gate_keys = (
        "all_12_baseline_classifications_matched",
        "all_12_expect_changed_matched",
        "all_12_clean_after",
        "all_12_opc_valid",
        "all_4_canaries_purged",
        "all_10_raw_secrets_purged",
        "all_9_doc_slide_visible_text_preserved",
        "all_3_xlsx_baseline_formulas_intact",
        "all_3_xlsx_formula_elements_preserved",
        "all_2_non_hidden_xlsx_formulas_intact",
        "all_2_clean_controls_content_unchanged",
    )
    node_gate_ok = all(node_inv[k] for k in gate_keys)
    py_gate_ok = all(py_inv[k] for k in gate_keys)

    verification_checks = {
        "expected_12_fixture_corpus_complete": corpus_complete,
        "same_git_commit": same_git_commit,
        "clean_git_checkouts": clean_git_checkouts,
        "tracked_head_sources_verified": tracked_head_sources,
        "all_12_bit_exact_zip_parity": corpus_complete and bit_exact_matches == EXPECTED_TOTAL_REMEDIATION_FIXTURES,
        "node_all_remediation_invariants_passed": node_gate_ok,
        "python_all_remediation_invariants_passed": py_gate_ok,
    }
    verification_passed = all(verification_checks.values())

    summary = {
        "preset": SANITIZE_PRESET,
        "total_fixtures": total,
        "leak_fixtures": sum(1 for r in case_rows if r["group"] != "clean_control"),
        "clean_control_fixtures": sum(1 for r in case_rows if r["group"] == "clean_control"),
        "bit_exact_output_matches": bit_exact_matches,
        "bit_exact_output_rate": f"{bit_exact_matches}/{total}",
        "divergent_output_ids": divergent_output_ids,
        "warnings_divergent_ids": warnings_divergent_ids,
        "node_invariants": node_inv,
        "python_invariants": py_inv,
        "verification_checks": verification_checks,
        "verification_passed": verification_passed,
    }
    return summary, same_git_commit


def _run_runtime_sanitize_case(
    runtime: str,
    in_path: Path,
    out_path: Path,
    ext: str,
    in_bytes: int,
    in_sha256: str,
    in_member_map: dict[str, bytes],
    baseline_forbidden_present: bool,
    before_content_check: dict,
    canary: str | None,
    forbidden_substrings: tuple[str, ...],
    required_visible_texts: tuple[str, ...],
    required_formulas: tuple[str, ...],
    node_san_bin: Path,
    node_aud_bin: Path,
    py_src_dir: Path,
) -> tuple[dict, bytes]:
    # 1. Pre-sanitization independent audit
    if runtime == "node":
        before_struct = p2._run_node_ooxml_audit_raw(in_path, node_aud_bin, ext, canary=None, expected_bytes=in_bytes)
        before_canary = (
            p2._run_node_ooxml_audit_raw(in_path, node_aud_bin, ext, canary=canary, expected_bytes=in_bytes)["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )
        san_proc = subprocess.run(
            ["node", str(node_san_bin), "--preset", SANITIZE_PRESET, "--json", "--out", str(out_path), str(in_path)],
            capture_output=True,
            text=True,
            check=False,
        )
    elif runtime == "python":
        before_struct = p2._run_python_ooxml_audit_raw(in_path, py_src_dir, ext, canary=None, expected_bytes=in_bytes)
        before_canary = (
            p2._run_python_ooxml_audit_raw(in_path, py_src_dir, ext, canary=canary, expected_bytes=in_bytes)["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )
        san_proc = _run_python_sanitize_cli(
            py_src_dir,
            ["--preset", SANITIZE_PRESET, "--json", "--out", str(out_path), str(in_path)],
        )
    else:
        raise ValueError(f"Unsupported runtime: {runtime!r}")

    if san_proc.returncode != 0:
        raise RuntimeError(f"{runtime} sanitize CLI exited {san_proc.returncode} on {in_path.name}: {san_proc.stderr.strip()}")
    try:
        san_data = json.loads(san_proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{runtime} sanitize CLI returned invalid JSON on {in_path.name}: {exc}") from exc

    san_validated = _validate_sanitize_payload(san_data, in_path, out_path, ext, in_bytes, in_sha256)
    out_bytes = out_path.read_bytes()
    out_sha256 = hashlib.sha256(out_bytes).hexdigest()

    # 2. Fresh OPC/XML integrity check on sanitized output (format-bound)
    after_opc_status = p2.verify_ooxml_opc_integrity(out_path, expected_format=ext)

    # 3. Independent post-sanitization re-audit
    if runtime == "node":
        after_struct = p2._run_node_ooxml_audit_raw(out_path, node_aud_bin, ext, canary=None, expected_bytes=len(out_bytes))
        after_canary = (
            p2._run_node_ooxml_audit_raw(out_path, node_aud_bin, ext, canary=canary, expected_bytes=len(out_bytes))["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )
    else:
        after_struct = p2._run_python_ooxml_audit_raw(out_path, py_src_dir, ext, canary=None, expected_bytes=len(out_bytes))
        after_canary = (
            p2._run_python_ooxml_audit_raw(out_path, py_src_dir, ext, canary=canary, expected_bytes=len(out_bytes))["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )

    # 4. Independent raw XML/rels scan for purged baseline secrets
    leaked_found = _scan_raw_ooxml_markers(out_path, forbidden_substrings)
    purged_ok = baseline_forbidden_present and (len(leaked_found) == 0)

    # 5. Independent XML-element-aware visible text & Excel formula/dependency verification (full baseline formula map diff)
    after_content = _inspect_ooxml_visible_content_and_formulas(
        out_path,
        ext,
        required_visible_texts,
        required_formulas,
        baseline_formula_map=before_content_check.get("visible_formula_map") if ext == "xlsx" else None,
    )

    # 6. Independent decompressed ZIP member-map equality (for clean-control verification)
    out_member_map = _read_zip_member_map(out_path)
    decompressed_unchanged = out_member_map == in_member_map

    return (
        {
            "changed": san_validated["changed"],
            "decompressed_package_content_unchanged": decompressed_unchanged,
            "bytes_before": in_bytes,
            "bytes_after": len(out_bytes),
            "bytes_delta": len(out_bytes) - in_bytes,
            "after_sha256_12": out_sha256[:12],
            "before_risk_level": before_struct["risk_level"],
            "before_findings_count": len(before_struct["findings"]),
            "before_canary_found": before_canary,
            "after_risk_level": after_struct["risk_level"],
            "after_findings_count": len(after_struct["findings"]),
            "after_findings": list(after_struct["findings"]),
            "after_canary_found": after_canary,
            "after_opc_xml_status": after_opc_status,
            "baseline_forbidden_markers_present": baseline_forbidden_present,
            "raw_xml_secrets_purged": purged_ok,
            "raw_xml_leaked_substrings": leaked_found,
            "visible_text_preserved": after_content["visible_text_preserved"],
            "missing_visible_texts": after_content["missing_visible_texts"],
            "before_visible_formulas_count": len(before_content_check.get("visible_formula_map") or {}),
            "after_visible_formulas_count": len(after_content.get("visible_formula_map") or {}),
            "before_formulas_executable_intact": before_content_check["formulas_executable_intact"],
            "after_formulas_present": after_content["formulas_present"],
            "after_missing_formulas": after_content["missing_formulas"],
            "after_baseline_formula_diffs": after_content["baseline_formula_diffs"],
            "after_broken_formula_dependencies": after_content["broken_formula_dependencies"],
            "after_dangling_sheet_declarations": after_content["dangling_sheet_declarations"],
            "after_formulas_executable_intact": after_content["formulas_executable_intact"],
            "after_full_calc_on_load": after_content["full_calc_on_load"],
            "operations_applied": dict(san_validated["operations_applied"]),
            "parts_removed": list(san_validated["parts_removed"]),
            "warnings": list(san_validated["warnings"]),
        },
        out_bytes,
    )


def run_ooxml_remediation_study(
    node_sanitize_bin: str | Path,
    node_audit_bin: str | Path,
    python_src_dir: str | Path,
    candidate_ref: str,
    fixtures_jsonl_path: Path = p2.FIXTURES_JSONL_PATH,
    corpus_dir: Path = p2.CORPUS_DIR,
    write_reports: bool = True,
) -> dict:
    if not shutil.which("node"):
        raise RuntimeError("node must be installed to run OOXML remediation study")

    spec_ids = [s[0] for s in REMEDIATION_SPECS]
    if (
        len(spec_ids) != EXPECTED_TOTAL_REMEDIATION_FIXTURES
        or len(set(spec_ids)) != EXPECTED_TOTAL_REMEDIATION_FIXTURES
        or set(spec_ids) != EXPECTED_REMEDIATION_IDS
    ):
        raise RuntimeError(
            f"REMEDIATION_SPECS must match the {EXPECTED_TOTAL_REMEDIATION_FIXTURES} canonical remediation IDs "
            f"({sorted(EXPECTED_REMEDIATION_IDS)!r}), got {spec_ids!r}"
        )
    for spec in REMEDIATION_SPECS:
        cid, _suite, _ext, group, expect_changed, _can, forbidden, _vis, _form, _allow_loss = spec
        if group == "clean_control" and (expect_changed or len(forbidden) != 0):
            raise RuntimeError(f"Clean control {cid} must declare expect_changed=False and zero forbidden markers")
        if group != "clean_control" and (not expect_changed or len(forbidden) == 0):
            raise RuntimeError(f"Leak fixture {cid} must declare expect_changed=True and >=1 forbidden marker")

    archived_rows, _ = p2._load_archived_ooxml_corpus(fixtures_jsonl_path=fixtures_jsonl_path, corpus_dir=corpus_dir)
    archived_by_id = {r["id"]: r for r in archived_rows}
    adv_blobs = p2.generate_adversarial_ooxml_blobs(corpus_dir=corpus_dir)

    node_san_resolved = _validate_node_sanitize_entrypoint(node_sanitize_bin)
    node_aud_resolved = p2._validate_node_ooxml_entrypoint(node_audit_bin)
    py_dir = Path(python_src_dir).resolve(strict=True)

    node_prov = _collect_node_sanitize_provenance(node_san_resolved, node_aud_resolved)
    py_prov = _collect_python_sanitize_provenance(py_dir)

    case_rows: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for (
            cid,
            suite,
            ext,
            group,
            expect_changed,
            canary,
            forbidden,
            required_vis,
            required_formulas,
            allow_hidden_dep_loss,
        ) in REMEDIATION_SPECS:
            if suite == "archived_corpus":
                in_path = archived_by_id[cid]["path"]
                in_raw = in_path.read_bytes()
            else:
                in_raw = adv_blobs[cid]
                in_path = td_path / f"{cid}.{ext}"
                in_path.write_bytes(in_raw)

            in_sha = hashlib.sha256(in_raw).hexdigest()
            in_opc = p2.verify_ooxml_opc_integrity(in_path, expected_format=ext)
            if in_opc != "ok":
                raise RuntimeError(f"Input fixture {cid} failed OPC/XML check: {in_opc}")

            # P1-1: Mandatory baseline check — every configured forbidden marker MUST exist before sanitization
            baseline_forbidden_present = _verify_baseline_markers(in_path, cid, forbidden)

            # P1-2: Baseline XML-element visible text & formula dependency verification
            before_content = _inspect_ooxml_visible_content_and_formulas(
                in_path, ext, required_vis, required_formulas
            )
            if not before_content["visible_text_preserved"]:
                raise RuntimeError(
                    f"Baseline fixture {cid} missing required visible text(s): {before_content['missing_visible_texts']!r}"
                )
            if not before_content["formulas_executable_intact"]:
                raise RuntimeError(
                    f"Baseline fixture {cid} failed baseline formula integrity: "
                    f"missing={before_content['missing_formulas']!r}, broken={before_content['broken_formula_dependencies']!r}"
                )

            in_member_map = _read_zip_member_map(in_path)
            out_node = td_path / f"{cid}.sanitized.node.{ext}"
            out_py = td_path / f"{cid}.sanitized.py.{ext}"

            node_res, node_bytes = _run_runtime_sanitize_case(
                "node",
                in_path,
                out_node,
                ext,
                len(in_raw),
                in_sha,
                in_member_map,
                baseline_forbidden_present,
                before_content,
                canary,
                forbidden,
                required_vis,
                required_formulas,
                node_san_resolved,
                node_aud_resolved,
                py_dir,
            )
            py_res, py_bytes = _run_runtime_sanitize_case(
                "python",
                in_path,
                out_py,
                ext,
                len(in_raw),
                in_sha,
                in_member_map,
                baseline_forbidden_present,
                before_content,
                canary,
                forbidden,
                required_vis,
                required_formulas,
                node_san_resolved,
                node_aud_resolved,
                py_dir,
            )

            bit_exact = node_bytes == py_bytes
            case_rows.append({
                "id": cid,
                "suite": suite,
                "format": ext,
                "group": group,
                "expect_changed": expect_changed,
                "allow_hidden_sheet_dep_loss": allow_hidden_dep_loss,
                "expected_canary": canary,
                "before_bytes": len(in_raw),
                "before_sha256_12": in_sha[:12],
                "bit_exact_output_parity": bit_exact,
                "node": node_res,
                "python": py_res,
            })

    summary, same_git_commit = build_ooxml_remediation_summary(case_rows, node_prov, py_prov)
    report = {
        "study": "Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study",
        "methodology_boundary": (
            "100% deterministic, zero-PII synthetic OOXML corpus (5 archived DOCX/XLSX/PPTX corpus fixtures verified "
            "against data/fixtures.jsonl + 7 Phase 2 adversarial/control fixtures). Runs both zero-dependency sanitizers "
            "(Node.js ESM bin/sophon-ooxml-sanitize.mjs and isolated Python 3 stdlib sophon_pdf_audit.ooxml_sanitize) "
            f"under --preset {SANITIZE_PRESET}, then independently verifies bit-exact output ZIP parity between runtimes, "
            "format-bound OPC/XML integrity, baseline risk/change classification, post-sanitization security re-audit + "
            "explicit --canary purge, baseline-confirmed raw XML/rels secret purge, XML-element-aware visible text & "
            "formula/cross-sheet dependency integrity (explicitly reporting hidden-sheet formula dependency loss), and "
            "decompressed package-content equality on clean controls."
        ),
        "candidate_label": candidate_ref,
        "node_provenance": node_prov,
        "python_provenance": py_prov,
        "same_git_commit": same_git_commit,
        "host_tool_versions": p2._host_tool_versions(),
        "summary": summary,
        "cases": case_rows,
    }

    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_ooxml_remediation_markdown(report), encoding="utf-8")
    return report


def _format_remediation_metrics(inv: dict) -> str:
    return (
        f"`{inv['baseline_classification_matched_count']}/{inv['total_cases']}` baseline class, "
        f"`{inv['expect_changed_matched_count']}/{inv['total_cases']}` change status, "
        f"`{inv['after_clean_count']}/{inv['total_cases']}` clean after, "
        f"`{inv['opc_valid_count']}/{inv['total_cases']}` OPC ok, "
        f"`{inv['canaries_purged_count']}/{inv['canary_total']}` canaries purged, "
        f"`{inv['raw_xml_purged_count']}/{inv['leak_total']}` baseline-verified raw XML purged, "
        f"`{inv['doc_slide_visible_preserved_count']}/{inv['doc_slide_total']}` DOCX/PPTX visible text, "
        f"`{inv['xlsx_formulas_intact_after_count']}/{inv['xlsx_total']}` XLSX formulas intact "
        f"(`{inv['non_hidden_xlsx_formulas_intact_count']}/{inv['non_hidden_xlsx_total']}` non-hidden-sheet), "
        f"`{inv['clean_controls_content_unchanged_count']}/{inv['clean_control_total']}` clean controls package-content unchanged"
    )


def render_ooxml_remediation_markdown(report: dict) -> str:
    s = report["summary"]
    checks = s.get("verification_checks") or {}
    np = report.get("node_provenance") or {}
    pp = report.get("python_provenance") or {}
    tools = report.get("host_tool_versions") or {}
    gate_badge = "**PASS**" if s.get("verification_passed") else "**FAIL**"
    div_list = ", ".join(f"`{cid}`" for cid in s.get("divergent_output_ids", [])) or "none"

    node_commit = np.get("git_commit")
    py_commit = pp.get("git_commit")
    same_commit = bool(report.get("same_git_commit"))
    tool_summary = ", ".join(f"`{k}`: `{v}`" for k, v in tools.items())
    node_dirty_note = ", dirty=true" if np.get("git_dirty") else ""
    py_dirty_note = ", dirty=true" if pp.get("git_dirty") else ""
    commit_alignment = "same Git commit" if same_commit else "different/unverified Git commits"

    provenance_gate_ok = bool(
        checks.get("same_git_commit")
        and checks.get("clean_git_checkouts")
        and checks.get("tracked_head_sources_verified")
    )
    provenance_heading = "Verified Dual-Runtime Provenance" if provenance_gate_ok else "Unverified Dual-Runtime Provenance"
    node_digest_label = "7-file HEAD-verified digest" if np.get("tracked_head_verified") is True else "7-file unverified digest"
    py_digest_label = "HEAD-verified package digest" if pp.get("tracked_head_verified") is True else "unverified package digest"

    ni = s["node_invariants"]
    if s["bit_exact_output_matches"] == s["total_fixtures"] and s.get("verification_passed"):
        dep_note = (
            f"; `{ni['xlsx_formulas_intact_after_count']}/{ni['xlsx_total']}` XLSX workbooks retain fully intact "
            f"executable formulas (`{', '.join(ni['xlsx_broken_formula_dependency_ids'])}` loses its cross-sheet "
            "dependency when its referenced `veryHidden` worksheet is deleted under `strict_clean`, documented below)"
            if ni.get("xlsx_broken_formula_dependency_ids")
            else f", and `{ni['xlsx_formulas_intact_after_count']}/{ni['xlsx_total']}` XLSX workbooks retain intact executable formulas"
        )
        lead = (
            f"All **{s['bit_exact_output_rate']}** sanitized OOXML archives (DOCX, XLSX, PPTX) produced **byte-for-byte identical ZIP output** "
            f"across the zero-dependency Node.js ESM and Python 3 stdlib sanitizers (`--preset {s['preset']}`), reducing all "
            f"**{s['leak_fixtures']}/{s['leak_fixtures']}** leak-bearing fixtures to `clean (0 findings)` with "
            f"`{ni['canaries_purged_count']}/{ni['canary_total']}` canaries purged, "
            f"`{ni['raw_xml_purged_count']}/{ni['leak_total']}` baseline-confirmed raw XML markers purged, "
            f"`{ni['opc_valid_count']}/{s['total_fixtures']}` format-bound OPC/XML-valid outputs, "
            f"`{ni['doc_slide_visible_preserved_count']}/{ni['doc_slide_total']}` DOCX/PPTX visible text elements preserved, "
            f"and `{ni['clean_controls_content_unchanged_count']}/{ni['clean_control_total']}` clean controls with unchanged "
            f"decompressed package content (`changed=false`){dep_note}."
        )
    elif s["bit_exact_output_matches"] == s["total_fixtures"]:
        failed_gates = [k for k, v in checks.items() if not v]
        lead = (
            f"**VERIFICATION FAILED**: Both runtimes produced byte-identical archives on **{s['bit_exact_output_rate']}** fixtures, "
            f"but verification gate(s) failed: `{'`, `'.join(failed_gates) or 'unknown'}`."
        )
    else:
        lead = (
            f"**OUTPUT PARITY MISMATCH DETECTED**: Only **{s['bit_exact_output_rate']}** sanitized OOXML outputs were byte-identical "
            f"between Node.js and Python (`{div_list}` diverged)."
        )

    lines = [
        "# Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study",
        "",
        f"> **{provenance_heading} ({commit_alignment})**: Candidate label **`{report['candidate_label']}`** · "
        f"Node CLI `--version`: `{np.get('cli_version', 'unknown')}` ({node_digest_label} `{np.get('source_tree_sha256_12', 'n/a')}`, "
        f"Git HEAD `{node_commit or 'n/a'}`{node_dirty_note}) · Python CLI `--version`: `{pp.get('cli_version', 'unknown')}` "
        f"({py_digest_label} `{pp.get('source_tree_sha256_12', 'n/a')}`, Git HEAD `{py_commit or 'n/a'}`{py_dirty_note}). "
        f"Machine-readable data: [`ooxml-remediation-study.json`](ooxml-remediation-study.json).",
        "",
        lead,
        "",
        f"## 1. Remediation Summary ({s['total_fixtures']} Deterministic Synthetic OOXML Fixtures · `--preset {s['preset']}`)",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total fixtures sanitized (`{s['leak_fixtures']}` leak-bearing + `{s['clean_control_fixtures']}` clean controls; expected `{EXPECTED_TOTAL_REMEDIATION_FIXTURES}`) | **`{s['total_fixtures']}`** (`{'PASS' if checks.get('expected_12_fixture_corpus_complete') else 'FAIL'}`) |",
        f"| Same clean tracked Git HEAD (`node` == `python`, `dirty=false`, HEAD bytes verified) | `{'PASS' if provenance_gate_ok else 'FAIL'}` |",
        f"| Bit-exact sanitized ZIP archive parity (Node SHA-256 == Python SHA-256) | **`{s['bit_exact_output_rate']}`** |",
        f"| Divergent sanitized outputs (Node vs. Python) | {div_list} |",
        f"| Node CLI measured remediation ({_format_remediation_metrics(s['node_invariants'])}) | `{'PASS' if checks.get('node_all_remediation_invariants_passed') else 'FAIL'}` |",
        f"| Python stdlib CLI measured remediation ({_format_remediation_metrics(s['python_invariants'])}) | `{'PASS' if checks.get('python_all_remediation_invariants_passed') else 'FAIL'}` |",
        f"| Overall OOXML remediation verification gate | {gate_badge} |",
        "",
        f"## 2. Before-vs-After Sanitization Matrix ({s['total_fixtures']} Fixtures)",
        "",
        "| Case ID | Format · Group | Before (`risk` / `findings`) | After (`risk` / `findings`) | Canary (Before → After) | Bytes (Before → After) | Content, Formula & OPC | Bit-Exact ZIP Parity |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in report["cases"]:
        n = r["node"]
        p = r["python"]
        before_cell = (
            f"`{n['before_risk_level']}` ({n['before_findings_count']})"
            if (n["before_risk_level"] == p["before_risk_level"] and n["before_findings_count"] == p["before_findings_count"])
            else f"N:`{n['before_risk_level']}`({n['before_findings_count']}) / P:`{p['before_risk_level']}`({p['before_findings_count']})"
        )
        after_cell = (
            f"`{n['after_risk_level']}` ({n['after_findings_count']})"
            if (n["after_risk_level"] == p["after_risk_level"] and n["after_findings_count"] == p["after_findings_count"])
            else f"N:`{n['after_risk_level']}`({n['after_findings_count']}) / P:`{p['after_risk_level']}`({p['after_findings_count']})"
        )
        if r["expected_canary"] is None:
            can_cell = "`n/a`"
        else:
            b_c = "hit" if (n["before_canary_found"] and p["before_canary_found"]) else "miss"
            a_c = "purged" if (n["after_canary_found"] is False and p["after_canary_found"] is False) else "**SURVIVED**"
            can_cell = f"`{b_c}` → `{a_c}`"
        delta = n["bytes_delta"]
        sign = "+" if delta > 0 else ""
        bytes_cell = f"`{r['before_bytes']}` → `{n['bytes_after']}` ({sign}{delta})"

        opc_ok = n["after_opc_xml_status"] == "ok" and p["after_opc_xml_status"] == "ok"
        purge_ok = (
            n.get("baseline_forbidden_markers_present") is True
            and p.get("baseline_forbidden_markers_present") is True
            and n["raw_xml_secrets_purged"]
            and p["raw_xml_secrets_purged"]
        )
        if r["format"] in ("docx", "pptx"):
            content_ok = n["visible_text_preserved"] and p["visible_text_preserved"]
            extra_ok = (
                n["decompressed_package_content_unchanged"] and p["decompressed_package_content_unchanged"]
                if r["group"] == "clean_control"
                else True
            )
            if opc_ok and purge_ok and content_ok and extra_ok:
                vis_cell = "**OK** (pkg unchanged)" if r["group"] == "clean_control" else "**OK**"
            else:
                vis_cell = "**FAIL**"
        else:
            # XLSX
            broken_n = n.get("after_broken_formula_dependencies") or []
            broken_p = p.get("after_broken_formula_dependencies") or []
            extra_ok = (
                n["decompressed_package_content_unchanged"] and p["decompressed_package_content_unchanged"]
                if r["group"] == "clean_control"
                else True
            )
            if opc_ok and purge_ok and extra_ok and n["after_formulas_executable_intact"] and p["after_formulas_executable_intact"]:
                vis_cell = "**OK** (pkg unchanged)" if r["group"] == "clean_control" else "**OK**"
            elif (
                opc_ok
                and purge_ok
                and n["after_formulas_present"]
                and p["after_formulas_present"]
                and not (n.get("after_dangling_sheet_declarations") or p.get("after_dangling_sheet_declarations"))
                and r.get("allow_hidden_sheet_dep_loss")
                and (broken_n or broken_p)
            ):
                miss_sheets = sorted({d["missing_sheet"] for d in (broken_n + broken_p)})
                vis_cell = f"**OPC OK · DEP LOST** (`{', '.join(miss_sheets)}`)"
            else:
                vis_cell = "**FAIL**"

        par_cell = f"**BIT-EXACT** (`{n['after_sha256_12']}`)" if r["bit_exact_output_parity"] else f"**DIFF** (`{n['after_sha256_12']}` vs `{p['after_sha256_12']}`)"
        lines.append(
            f"| `{r['id']}` | `{r['format']}` · `{r['group']}` | {before_cell} | {after_cell} | {can_cell} | {bytes_cell} | {vis_cell} | {par_cell} |"
        )

    # Documented remediation trade-offs, clean-control container normalization, and sanitizer warnings
    lines.extend([
        "",
        "## 3. Documented Remediation Trade-Offs, Warnings & Measurement Boundaries",
        "",
    ])
    missing_formula_cases = [
        r for r in report["cases"]
        if r["format"] == "xlsx"
        and (
            not r["node"].get("after_formulas_present")
            or not r["python"].get("after_formulas_present")
            or bool(r["node"].get("after_dangling_sheet_declarations"))
            or bool(r["python"].get("after_dangling_sheet_declarations"))
        )
    ]
    dep_loss_cases = [
        r for r in report["cases"]
        if (r["node"].get("after_broken_formula_dependencies") or r["python"].get("after_broken_formula_dependencies"))
    ]
    if missing_formula_cases:
        details: list[str] = []
        for r in missing_formula_cases:
            diffs = sorted(
                set(r["node"].get("after_baseline_formula_diffs") or [])
                | set(r["python"].get("after_baseline_formula_diffs") or [])
            )
            dangling = sorted(
                set(r["node"].get("after_dangling_sheet_declarations") or [])
                | set(r["python"].get("after_dangling_sheet_declarations") or [])
            )
            parts: list[str] = []
            if diffs:
                parts.append("formula map diffs: " + "; ".join(f"`{d}`" for d in diffs))
            if dangling:
                parts.append("dangling `<sheet>` declarations: " + ", ".join(f"`{s_name}`" for s_name in dangling))
            if not parts:
                parts.append("missing or unresolved `<f>` formula element(s)")
            details.append(f"`{r['id']}` ({', '.join(parts)})")
        lines.append(
            "- **Formula preservation failure**: " + "; ".join(details) + "."
        )
    if dep_loss_cases:
        def _fmt_dep(d: dict, verb: str) -> str:
            return f"`{d['sheet']}!{d['cell']}` formula `{d['formula']}` → {verb} `{d['missing_sheet']}`"

        for r in dep_loss_cases:
            n_deps = r["node"].get("after_broken_formula_dependencies") or []
            p_deps = r["python"].get("after_broken_formula_dependencies") or []
            all_deps = n_deps + p_deps
            is_documented_vh_only = bool(all_deps) and all(
                _is_documented_veryhidden_dep(r["id"], r.get("allow_hidden_sheet_dep_loss"), d)
                for d in all_deps
            )
            n_fcol = bool(r["node"].get("after_full_calc_on_load"))
            p_fcol = bool(r["python"].get("after_full_calc_on_load"))
            fcol_desc = (
                f"`fullCalcOnLoad={str(n_fcol).lower()}`"
                if n_fcol == p_fcol
                else f"`fullCalcOnLoad` Node=`{str(n_fcol).lower()}` / Python=`{str(p_fcol).lower()}`"
            )
            n_warn_cnt = len(r["node"].get("warnings") or [])
            p_warn_cnt = len(r["python"].get("warnings") or [])
            warn_desc = (
                f"`{n_warn_cnt}` sanitizer warning(s)"
                if n_warn_cnt == p_warn_cnt
                else f"Node `{n_warn_cnt}` / Python `{p_warn_cnt}` sanitizer warning(s)"
            )
            if is_documented_vh_only:
                seen_keys: set[tuple] = set()
                uniq_deps: list[dict] = []
                for d in all_deps:
                    k = (d.get("sheet"), d.get("cell"), d.get("formula"), d.get("missing_sheet"))
                    if k not in seen_keys:
                        seen_keys.add(k)
                        uniq_deps.append(d)
                dep_desc = "; ".join(_fmt_dep(d, "deleted sheet") for d in uniq_deps)
                lines.append(
                    f"- **Cross-sheet formula dependency loss (`{r['id']}`)**: Removing the `veryHidden` worksheet under `--preset {s['preset']}` "
                    f"eliminates the hidden canary and produces an OPC-valid workbook, but leaves dangling formula dependency {dep_desc} "
                    f"(with {fcol_desc} and {warn_desc} emitted). Spreadsheet engines recalculate "
                    "this cell to `#REF!` on open; the cached `<v>` value alone does not establish live formula continuity."
                )
            else:
                if n_deps == p_deps:
                    seen_keys = set()
                    uniq_deps = []
                    for d in n_deps:
                        k = (d.get("sheet"), d.get("cell"), d.get("formula"), d.get("missing_sheet"))
                        if k not in seen_keys:
                            seen_keys.add(k)
                            uniq_deps.append(d)
                    dep_desc = "; ".join(_fmt_dep(d, "missing sheet") for d in uniq_deps)
                else:
                    n_str = "; ".join(_fmt_dep(d, "missing sheet") for d in n_deps) or "`none`"
                    p_str = "; ".join(_fmt_dep(d, "missing sheet") for d in p_deps) or "`none`"
                    dep_desc = f"Node: {n_str} · Python: {p_str}"
                lines.append(
                    f"- **Unexpected broken formula dependency (`{r['id']}`)**: Measured unresolved worksheet reference(s) {dep_desc} "
                    f"(with {fcol_desc} and {warn_desc} emitted)."
                )
    elif not missing_formula_cases:
        lines.append("- **Cross-sheet formula dependencies**: All 3/3 XLSX workbooks retained intact formula dependencies after sanitization.")

    warn_cases = [r for r in report["cases"] if r["node"].get("warnings") or r["python"].get("warnings")]
    for r in warn_cases:
        nw = list(r["node"].get("warnings") or [])
        pw = list(r["python"].get("warnings") or [])
        if nw == pw:
            lines.append(
                f"- **Sanitizer warning (`{r['id']}`)**: " + " | ".join(f"`{w}`" for w in nw)
            )
        else:
            n_str = " | ".join(f"`{w}`" for w in nw) or "`none`"
            p_str = " | ".join(f"`{w}`" for w in pw) or "`none`"
            lines.append(
                f"- **Sanitizer warning mismatch (`{r['id']}`)**: Node: {n_str} · Python: {p_str}"
            )

    clean_ok_both = (
        s["node_invariants"].get("all_2_clean_controls_content_unchanged") is True
        and s["python_invariants"].get("all_2_clean_controls_content_unchanged") is True
    )
    if clean_ok_both:
        lines.append(
            "- **Clean-control container normalization (`XLSX-01`, `OOXML-ADV-DOCX-CLEAN-STRIPPED`)**: Both clean controls report `changed=false` "
            "and preserve **100% identical decompressed ZIP member names and byte contents** before vs. after sanitization; container ZIP headers/timestamps "
            "are deterministically normalized on rewrite so output archive bytes differ from the input archive while remaining **bit-exact** between Node.js and Python."
        )
    else:
        n_mut = s["node_invariants"].get("clean_control_mutated_ids") or []
        p_mut = s["python_invariants"].get("clean_control_mutated_ids") or []
        mut_all = sorted(set(n_mut) | set(p_mut))
        mut_desc = ", ".join(f"`{cid}`" for cid in mut_all) or "unknown"
        lines.append(
            f"- **Clean-control verification failed ({mut_desc})**: One or more clean controls violated `changed=false`, "
            "`clean (0 findings)`, or decompressed ZIP package-content equality."
        )

    lines.extend([
        "",
        "## 4. Reproduce Locally",
        "",
        f"Recorded host environment: {tool_summary}." if tool_summary else "Requires `python3` and `node` on `PATH`.",
        "",
        "```bash",
    ])
    if same_commit and node_commit:
        lines.extend([
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate",
            f"git -C /tmp/sophon-mcp-candidate checkout {node_commit}",
            "",
            "python3 scripts/run_ooxml_remediation_study.py \\",
            "  --node-sanitize-bin /tmp/sophon-mcp-candidate/bin/sophon-ooxml-sanitize.mjs \\",
            "  --node-audit-bin /tmp/sophon-mcp-candidate/bin/audit-ooxml.mjs \\",
            "  --python-src-dir /tmp/sophon-mcp-candidate/python \\",
            f"  --candidate-ref \"{report['candidate_label']}\"",
        ])
    else:
        lines.extend([
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-node",
            f"git -C /tmp/sophon-mcp-node checkout {node_commit or '<NODE_COMMIT_SHA>'}",
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-python",
            f"git -C /tmp/sophon-mcp-python checkout {py_commit or '<PYTHON_COMMIT_SHA>'}",
            "",
            "python3 scripts/run_ooxml_remediation_study.py \\",
            "  --node-sanitize-bin /tmp/sophon-mcp-node/bin/sophon-ooxml-sanitize.mjs \\",
            "  --node-audit-bin /tmp/sophon-mcp-node/bin/audit-ooxml.mjs \\",
            "  --python-src-dir /tmp/sophon-mcp-python/python \\",
            f"  --candidate-ref \"{report['candidate_label']}\"",
        ])
    lines.extend(["```", ""])
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run 12-fixture OOXML sanitization remediation & bit-exact parity study")
    ap.add_argument("--node-sanitize-bin", required=True, help="Path to canonical bin/sophon-ooxml-sanitize.mjs")
    ap.add_argument("--node-audit-bin", required=True, help="Path to canonical bin/audit-ooxml.mjs")
    ap.add_argument("--python-src-dir", required=True, help="Path to Python package root containing sophon_pdf_audit/")
    ap.add_argument("--candidate-ref", required=True, help="Caller-supplied label for candidate checkout")
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON/Markdown artifacts")
    args = ap.parse_args()
    rep = run_ooxml_remediation_study(
        node_sanitize_bin=args.node_sanitize_bin,
        node_audit_bin=args.node_audit_bin,
        python_src_dir=args.python_src_dir,
        candidate_ref=args.candidate_ref,
        write_reports=not args.no_write,
    )
    print(json.dumps(rep["summary"], indent=2))
    sys.exit(0 if rep["summary"]["verification_passed"] else 1)


if __name__ == "__main__":
    main()
