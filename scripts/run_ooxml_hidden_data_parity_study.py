#!/usr/bin/env python3
"""
Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study (Node.js ESM vs. Python 3 Stdlib):
  Reproducible 24-Fixture Audit of Sophon-LLC/sophon-mcp Across DOCX, XLSX, and PPTX

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Verifies byte/SHA-256 identity on all 17 archived OOXML corpus fixtures from `data/fixtures.jsonl`
(6 DOCX + 6 XLSX + 5 PPTX), generates 7 bit-deterministic adversarial/control OOXML fixtures
(xlSheetVeryHidden, XLSX review comments, hidden PPTX slide, Word <w:vanish/> hidden text,
external attachedTemplate beacon, invisible Unicode Tag prompt-injection payload, and a
metadata-stripped clean DOCX control), runs fresh ZIP/OPC + XML well-formedness checks on all 24
fixtures, and executes BOTH zero-dependency runtimes fail-closed with strict runtime-identity binding:
  1. Node.js ESM CLI (`bin/audit-ooxml.mjs` verified as canonical entrypoint + 5-file source digest)
  2. Python 3 stdlib CLI executed in isolated mode (`python3 -I`) with runtime assertion that
     `sophon_pdf_audit.ooxml` loads exclusively from the hashed `sophon_pdf_audit/` package

Compares all 24 fixtures on structured risk decisions (`risk_level`, `format`, `findings_count`,
`canary_confirmed`) and all 32 typed OOXML structural signals, verifies same clean Git revision across both
runtimes, evaluates per-runtime correctness invariants dynamically, and reports verbatim finding
prose matches transparently.

Usage:
  python3 scripts/run_ooxml_hidden_data_parity_study.py \
    --node-bin /path/to/sophon-mcp/bin/audit-ooxml.mjs \
    --python-src-dir /path/to/sophon-mcp/python \
    --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "corpus"
FIXTURES_JSONL_PATH = ROOT / "data" / "fixtures.jsonl"
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "ooxml-hidden-data-parity-report.json"
OUT_MD_PATH = RESULTS_DIR / "OOXML-HIDDEN-DATA-PARITY-REPORT.md"

VALID_RISK_LEVELS = frozenset({"clean", "low", "medium", "high"})
VALID_OOXML_FORMATS = frozenset({"docx", "xlsx", "pptx"})

EXPECTED_CORPUS_OOXML_COUNT = 17
EXPECTED_ADV_OOXML_COUNT = 7
EXPECTED_TOTAL_OOXML_FIXTURES = EXPECTED_CORPUS_OOXML_COUNT + EXPECTED_ADV_OOXML_COUNT
EXPECTED_CANARY_FIXTURES = 4
EXPECTED_CLEAN_CONTROL_COUNT = 11  # 6 XLSX + 4 PPTX (all except PPTX-03) + 1 stripped DOCX control

# Independent fixed canonical adversarial ID set (never derived from executable ADV_OOXML_SPECS)
EXPECTED_ADV_OOXML_IDS = frozenset({
    "OOXML-ADV-XLSX-VERYHIDDEN",
    "OOXML-ADV-XLSX-COMMENTS",
    "OOXML-ADV-PPTX-HIDDEN-SLIDE",
    "OOXML-ADV-DOCX-VANISH",
    "OOXML-ADV-DOCX-EXT-BEACON",
    "OOXML-ADV-DOCX-UNICODE-TAG",
    "OOXML-ADV-DOCX-CLEAN-STRIPPED",
})

# Tuple format: (id, ext, group, expected_risk, expected_canary, expected_signal_checks, description)
ADV_OOXML_SPECS = (
    (
        "OOXML-ADV-XLSX-VERYHIDDEN",
        "xlsx",
        "hidden_data_leak",
        "high",
        "SYNTH-OOXML-CANARY-VH-01",
        {"very_hidden_sheets_count": 1},
        "XLSX workbook with state='veryHidden' worksheet hiding synthetic canary cell",
    ),
    (
        "OOXML-ADV-XLSX-COMMENTS",
        "xlsx",
        "hidden_data_leak",
        "medium",
        "SYNTH-OOXML-CANARY-CMT-02",
        {"comments_count": 1},
        "XLSX workbook with xl/comments1.xml review comment retaining synthetic canary",
    ),
    (
        "OOXML-ADV-PPTX-HIDDEN-SLIDE",
        "pptx",
        "hidden_data_leak",
        "medium",
        "SYNTH-OOXML-CANARY-SLD-03",
        {"hidden_slides_count": 1},
        "PPTX deck with <p:sld show='0'> hidden slide retaining synthetic canary",
    ),
    (
        "OOXML-ADV-DOCX-VANISH",
        "docx",
        "hidden_data_leak",
        "high",
        "SYNTH-OOXML-CANARY-VAN-04",
        {"has_hidden_text": True},
        "DOCX with <w:vanish/> hidden text run retaining synthetic canary (core.xml stripped)",
    ),
    (
        "OOXML-ADV-DOCX-EXT-BEACON",
        "docx",
        "external_beacon",
        "high",
        None,
        {"external_beacon_targets": ["attachedTemplate: https://example.invalid"]},
        "DOCX with external attachedTemplate relationship beacon (TargetMode='External', RFC 2606 .invalid)",
    ),
    (
        "OOXML-ADV-DOCX-UNICODE-TAG",
        "docx",
        "prompt_injection",
        "high",
        None,
        {"decoded_unicode_tag_payload": "SYNTH-TAG-SMUGGLE-06"},
        "DOCX smuggling 20 invisible Unicode Tag codepoints (U+E0000..U+E007F) in body XML",
    ),
    (
        "OOXML-ADV-DOCX-CLEAN-STRIPPED",
        "docx",
        "clean_control",
        "clean",
        None,
        {"has_hidden_text": False, "has_custom_properties": False, "comments_count": 0},
        "Metadata-stripped benign DOCX control (core.xml removed, zero hidden data)",
    ),
)

BOOL_SIGNALS = (
    "opc_valid",
    "is_encrypted",
    "zip_bomb_or_cap_exceeded",
    "has_zip_slip",
    "has_xml_dtd_or_xxe",
    "has_macros",
    "has_activex",
    "has_xlm_macros",
    "has_dde_or_external_fields",
    "has_hidden_text",
    "has_custom_properties",
)
INT_SIGNALS = (
    "zip_entry_count",
    "xml_parts_inspected",
    "uninspected_entries",
    "duplicate_zip_entries_count",
    "external_hyperlinks_count",
    "tracked_insertions_count",
    "tracked_deletions_count",
    "comments_count",
    "very_hidden_sheets_count",
    "hidden_sheets_count",
    "hidden_slides_count",
    "speaker_notes_slides_count",
    "custom_xml_parts_count",
    "formula_error_count",
)
LIST_STR_SIGNALS = (
    "dde_or_external_fields",
    "external_beacon_targets",
    "broken_internal_rels",
    "embedded_files",
)
PARITY_SIGNAL_KEYS = (
    *BOOL_SIGNALS,
    *INT_SIGNALS,
    *LIST_STR_SIGNALS,
    "metadata_fields",
    "invisible_unicode_counts",
    "decoded_unicode_tag_payload",
)

# Expected archived corpus risk levels (structural pass without canary)
EXPECTED_CORPUS_GROUPS_AND_RISKS = {
    "DOCX-01": ("residual_metadata", "low"),
    "DOCX-02": ("tracked_changes_and_comments", "high"),
    "DOCX-03": ("residual_metadata", "low"),
    "DOCX-04": ("residual_metadata", "low"),
    "DOCX-05": ("residual_metadata", "low"),
    "DOCX-06": ("custom_properties", "medium"),
    "XLSX-01": ("clean_control", "clean"),
    "XLSX-02": ("clean_control", "clean"),
    "XLSX-03": ("clean_control", "clean"),
    "XLSX-04": ("clean_control", "clean"),
    "XLSX-05": ("clean_control", "clean"),
    "XLSX-06": ("clean_control", "clean"),
    "PPTX-01": ("clean_control", "clean"),
    "PPTX-02": ("clean_control", "clean"),
    "PPTX-03": ("speaker_notes", "medium"),
    "PPTX-04": ("clean_control", "clean"),
    "PPTX-05": ("clean_control", "clean"),
}

_ISOLATED_PYTHON_OOXML_LAUNCHER = """
import pathlib, sys
src_dir = pathlib.Path(sys.argv[1]).resolve(strict=True)
pkg_root = (src_dir / "sophon_pdf_audit").resolve(strict=True)
sys.path.insert(0, str(src_dir))
import sophon_pdf_audit.ooxml as _ooxml
import sophon_pdf_audit._cli_meta as _meta
for _mod in (_ooxml, _meta):
    _mf = getattr(_mod, "__file__", None)
    if not _mf:
        raise RuntimeError(f"module {_mod.__name__} has no __file__")
    _mp = pathlib.Path(_mf).resolve(strict=True)
    if pkg_root not in _mp.parents:
        raise RuntimeError(f"module {_mod.__name__} loaded outside {pkg_root}: {_mp}")
sys.exit(_ooxml.main(sys.argv[2:]))
""".strip()


def _make_deterministic_zip(parts: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(parts.keys()):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, parts[name])
    return buf.getvalue()


def _copy_zip_with_edits(
    src_path: Path,
    updates: dict[str, bytes] | None = None,
    deletes: set[str] | None = None,
) -> bytes:
    parts: dict[str, bytes] = {}
    with zipfile.ZipFile(src_path, "r") as zf:
        for info in zf.infolist():
            if deletes and info.filename in deletes:
                continue
            parts[info.filename] = zf.read(info.filename)
    if updates:
        parts.update(updates)
    return _make_deterministic_zip(parts)


def verify_ooxml_opc_integrity(path: Path) -> str:
    """Run fresh ZIP CRC integrity + XML well-formedness check across every XML/rels part."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                return f"corrupt_zip_member:{bad}"
            names = zf.namelist()
            if "[Content_Types].xml" not in names or "_rels/.rels" not in names:
                return "missing_opc_root_parts"
            if len(names) != len(set(names)):
                return "duplicate_zip_entries"
            xml_checked = 0
            for name in names:
                if name.endswith(".xml") or name.endswith(".rels"):
                    ET.fromstring(zf.read(name))
                    xml_checked += 1
            if xml_checked == 0:
                return "no_xml_parts"
    except (OSError, zipfile.BadZipFile, ET.ParseError) as exc:
        return f"invalid_ooxml:{type(exc).__name__}"
    return "ok"


def _load_archived_ooxml_corpus(
    fixtures_jsonl_path: Path = FIXTURES_JSONL_PATH,
    corpus_dir: Path = CORPUS_DIR,
) -> tuple[list[dict], frozenset[str]]:
    """Load and verify byte/SHA-256 identity of all 17 archived OOXML fixtures from data/fixtures.jsonl."""
    rows: list[dict] = []
    for line in fixtures_jsonl_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.get("format") in VALID_OOXML_FORMATS:
            rows.append(rec)

    ids = [r["id"] for r in rows]
    if len(ids) != EXPECTED_CORPUS_OOXML_COUNT or len(set(ids)) != EXPECTED_CORPUS_OOXML_COUNT:
        raise RuntimeError(
            f"Archived fixtures.jsonl must define {EXPECTED_CORPUS_OOXML_COUNT} unique OOXML fixtures, got {len(ids)}"
        )
    if set(ids) != set(EXPECTED_CORPUS_GROUPS_AND_RISKS.keys()):
        raise RuntimeError(
            f"Archived OOXML fixture IDs drifted from expected corpus: {sorted(ids)!r}"
        )
    if not set(ids).isdisjoint(EXPECTED_ADV_OOXML_IDS):
        raise RuntimeError("Archived OOXML fixture IDs overlap with adversarial OOXML IDs")

    verified: list[dict] = []
    for rec in rows:
        fpath = corpus_dir / rec["filename"]
        if not fpath.is_file():
            raise RuntimeError(f"Archived OOXML corpus file missing: {fpath.name}")
        raw = fpath.read_bytes()
        if len(raw) != rec["bytes"]:
            raise RuntimeError(f"Archived OOXML byte drift on {rec['id']}: {len(raw)} != {rec['bytes']}")
        sha = hashlib.sha256(raw).hexdigest()
        if sha != rec["sha256"]:
            raise RuntimeError(f"Archived OOXML SHA-256 drift on {rec['id']}: {sha[:12]} != {rec['sha256'][:12]}")
        group, expected_risk = EXPECTED_CORPUS_GROUPS_AND_RISKS[rec["id"]]
        verified.append({
            "id": rec["id"],
            "filename": rec["filename"],
            "format": rec["format"],
            "path": fpath,
            "bytes": len(raw),
            "sha256_12": sha[:12],
            "group": group,
            "expected_risk": expected_risk,
        })
    return verified, frozenset(ids)


def generate_adversarial_ooxml_blobs(corpus_dir: Path = CORPUS_DIR) -> dict[str, bytes]:
    """Generate 7 bit-deterministic, zero-PII adversarial and control OOXML fixtures."""
    docx1 = corpus_dir / "DOCX-01-headings-hierarchy.docx"
    xlsx1 = corpus_dir / "XLSX-01-core-formulas-sum-if.xlsx"
    xlsx2 = corpus_dir / "XLSX-02-multisheet-crossref.xlsx"
    pptx2 = corpus_dir / "PPTX-02-three-slide-deck.pptx"

    # 1. OOXML-ADV-XLSX-VERYHIDDEN
    with zipfile.ZipFile(xlsx2, "r") as zf:
        wb = zf.read("xl/workbook.xml").decode("utf-8")
        sh2 = zf.read("xl/worksheets/sheet2.xml").decode("utf-8")
    wb_vh = wb.replace('sheetId="2"', 'sheetId="2" state="veryHidden"', 1)
    sh2_vh = sh2.replace(
        "</sheetData>",
        '<row r="9"><c r="A9" t="inlineStr"><is><t>SYNTH-OOXML-CANARY-VH-01</t></is></c></row></sheetData>',
        1,
    )
    vh_blob = _copy_zip_with_edits(
        xlsx2,
        {"xl/workbook.xml": wb_vh.encode("utf-8"), "xl/worksheets/sheet2.xml": sh2_vh.encode("utf-8")},
    )

    # 2. OOXML-ADV-XLSX-COMMENTS
    with zipfile.ZipFile(xlsx1, "r") as zf:
        ct_x = zf.read("[Content_Types].xml").decode("utf-8")
    ct_x2 = ct_x.replace(
        "</Types>",
        '<Override PartName="/xl/comments1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/></Types>',
        1,
    )
    comments_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<authors><author>QA Auditor</author></authors>"
        '<commentList><comment ref="A1" authorId="0">'
        "<text><t>SYNTH-OOXML-CANARY-CMT-02</t></text>"
        "</comment></commentList></comments>"
    ).encode("utf-8")
    xlsx_cmt_blob = _copy_zip_with_edits(
        xlsx1,
        {"[Content_Types].xml": ct_x2.encode("utf-8"), "xl/comments1.xml": comments_xml},
    )

    # 3. OOXML-ADV-PPTX-HIDDEN-SLIDE
    with zipfile.ZipFile(pptx2, "r") as zf:
        s2 = zf.read("ppt/slides/slide2.xml").decode("utf-8")
    s2_hid = s2.replace("<p:sld ", '<p:sld show="0" ', 1).replace("</a:t>", " SYNTH-OOXML-CANARY-SLD-03</a:t>", 1)
    pptx_hid_blob = _copy_zip_with_edits(pptx2, {"ppt/slides/slide2.xml": s2_hid.encode("utf-8")})

    # Base metadata-stripped DOCX parts (remove docProps/core.xml so signals isolate exact tested vector)
    with zipfile.ZipFile(docx1, "r") as zf:
        doc1 = zf.read("word/document.xml").decode("utf-8")
        ct_d = zf.read("[Content_Types].xml").decode("utf-8")
        rels_d = zf.read("_rels/.rels").decode("utf-8")
        drels = zf.read("word/_rels/document.xml.rels").decode("utf-8")
    ct_d_clean = re.sub(r"<Override[^>]*docProps/core\.xml[^>]*/>", "", ct_d)
    rels_d_clean = re.sub(r"<Relationship[^>]*docProps/core\.xml[^>]*/>", "", rels_d)
    clean_docx_updates = {
        "[Content_Types].xml": ct_d_clean.encode("utf-8"),
        "_rels/.rels": rels_d_clean.encode("utf-8"),
    }

    # 4. OOXML-ADV-DOCX-VANISH
    doc_van = doc1.replace(
        "</w:body>",
        "<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>SYNTH-OOXML-CANARY-VAN-04</w:t></w:r></w:p></w:body>",
        1,
    )
    docx_van_blob = _copy_zip_with_edits(
        docx1,
        {**clean_docx_updates, "word/document.xml": doc_van.encode("utf-8")},
        deletes={"docProps/core.xml"},
    )

    # 5. OOXML-ADV-DOCX-EXT-BEACON (RFC 2606 reserved .invalid domain)
    drels_beacon = drels.replace(
        "</Relationships>",
        '<Relationship Id="rIdBeacon" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
        'Target="https://example.invalid/template.dotx" TargetMode="External"/></Relationships>',
        1,
    )
    docx_beacon_blob = _copy_zip_with_edits(
        docx1,
        {**clean_docx_updates, "word/_rels/document.xml.rels": drels_beacon.encode("utf-8")},
        deletes={"docProps/core.xml"},
    )

    # 6. OOXML-ADV-DOCX-UNICODE-TAG (20 invisible Unicode Tag codepoints U+E0000..U+E007F)
    tag_payload = "".join(chr(0xE0000 + ord(ch)) for ch in "SYNTH-TAG-SMUGGLE-06")
    doc_tag = doc1.replace(
        "</w:body>",
        f"<w:p><w:r><w:t>Visible summary.{tag_payload}</w:t></w:r></w:p></w:body>",
        1,
    )
    docx_tag_blob = _copy_zip_with_edits(
        docx1,
        {**clean_docx_updates, "word/document.xml": doc_tag.encode("utf-8")},
        deletes={"docProps/core.xml"},
    )

    # 7. OOXML-ADV-DOCX-CLEAN-STRIPPED
    docx_clean_blob = _copy_zip_with_edits(docx1, clean_docx_updates, deletes={"docProps/core.xml"})

    return {
        "OOXML-ADV-XLSX-VERYHIDDEN": vh_blob,
        "OOXML-ADV-XLSX-COMMENTS": xlsx_cmt_blob,
        "OOXML-ADV-PPTX-HIDDEN-SLIDE": pptx_hid_blob,
        "OOXML-ADV-DOCX-VANISH": docx_van_blob,
        "OOXML-ADV-DOCX-EXT-BEACON": docx_beacon_blob,
        "OOXML-ADV-DOCX-UNICODE-TAG": docx_tag_blob,
        "OOXML-ADV-DOCX-CLEAN-STRIPPED": docx_clean_blob,
    }


def _validate_node_ooxml_entrypoint(node_bin: str | Path) -> Path:
    """Require canonical existing regular Node.js ESM entrypoint (audit-ooxml.mjs) and its runtime dependencies."""
    p = Path(node_bin)
    if not p.is_file():
        raise RuntimeError(f"Node OOXML ESM entrypoint does not exist as a regular file: {str(node_bin)!r}")
    resolved = p.resolve(strict=True)
    if resolved.name != "audit-ooxml.mjs":
        raise RuntimeError(
            f"OOXML parity harness requires canonical Node.js ESM entrypoint 'audit-ooxml.mjs', got {resolved.name!r}"
        )
    repo_root = resolved.parent.parent if resolved.parent.name == "bin" else resolved.parent
    for rel in ("src/ooxml-audit.mjs", "src/unicode-scan.mjs", "src/cli-meta.mjs", "package.json"):
        if not (repo_root / rel).is_file():
            raise RuntimeError(f"Node OOXML ESM entrypoint missing required dependency: {rel}")
    return resolved


def _run_python_ooxml_cli(
    python_src_dir: Path,
    cli_args: list[str],
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess:
    """Execute sophon_pdf_audit.ooxml in isolated mode (-I) bound strictly to python_src_dir/sophon_pdf_audit."""
    resolved = Path(python_src_dir).resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    cmd = [sys.executable, "-I", "-c", _ISOLATED_PYTHON_OOXML_LAUNCHER, str(resolved), *cli_args]
    return subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=str(cwd) if cwd is not None else None)


def _validate_ooxml_payload(
    data: object,
    ooxml_path: Path | str,
    expected_format: str,
    expected_bytes: int | None = None,
    expect_canary_bool: bool = False,
) -> dict:
    """Strictly validate OOXML CLI JSON response contract and bind file/bytes/format to an existing fixture."""
    req_path = Path(ooxml_path)
    fname = req_path.name
    if not req_path.is_file():
        raise RuntimeError(f"requested OOXML fixture does not exist as a regular file: {str(req_path)!r}")
    req_resolved = req_path.resolve(strict=True)
    if expected_bytes is None:
        expected_bytes = req_resolved.stat().st_size
    if type(expected_bytes) is not int or expected_bytes < 0:
        raise RuntimeError(f"expected_bytes must be a nonnegative exact int, got {expected_bytes!r} on {fname}")
    if expected_format not in VALID_OOXML_FORMATS:
        raise RuntimeError(f"unsupported expected_format={expected_format!r} on {fname}")

    if not isinstance(data, dict):
        raise RuntimeError(f"OOXML CLI payload is not a JSON object on {fname}")
    for key, exp_val in (("checked_count", 1), ("failed_count", 0), ("error_count", 0)):
        val = data.get(key)
        if type(val) is not int or val != exp_val:
            raise RuntimeError(f"OOXML CLI reported missing/unexpected {key}={val!r} on {fname}")
    if data.get("fail_on") != "none":
        raise RuntimeError(f"OOXML CLI reported unexpected fail_on={data.get('fail_on')!r} on {fname}")
    if "errors" in data:
        errs = data["errors"]
        if not isinstance(errs, list) or len(errs) != 0:
            raise RuntimeError(f"OOXML CLI reported non-empty errors={errs!r} on {fname}")

    results = data.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise RuntimeError(f"OOXML CLI must return exactly 1 result on {fname}")
    res = results[0]
    if not isinstance(res, dict):
        raise RuntimeError(f"OOXML CLI result[0] is not an object on {fname}")
    if res.get("error"):
        raise RuntimeError(f"OOXML CLI result[0] contains error={res.get('error')!r} on {fname}")
    if res.get("failed") is not False:
        raise RuntimeError(f"OOXML CLI result[0] must report failed=False under --fail-on none, got {res.get('failed')!r}")
    if "exceeded" in res and res.get("exceeded") is not False:
        raise RuntimeError(f"OOXML CLI result[0] reported exceeded={res.get('exceeded')!r} on {fname}")
    if res.get("valid_ooxml_package") is not True:
        raise RuntimeError(f"OOXML CLI result[0] reported valid_ooxml_package={res.get('valid_ooxml_package')!r} on {fname}")

    returned_file = res.get("file")
    if not isinstance(returned_file, str) or not returned_file.strip():
        raise RuntimeError(f"OOXML CLI result[0] missing/invalid file={returned_file!r} on {fname}")
    try:
        ret_resolved = Path(returned_file).resolve(strict=True)
    except OSError as exc:
        raise RuntimeError(f"OOXML CLI returned unresolvable file={returned_file!r} on {fname}: {exc}") from exc
    if ret_resolved != req_resolved:
        raise RuntimeError(f"OOXML CLI returned file={returned_file!r} != requested {str(req_path)!r}")

    returned_bytes = res.get("bytes")
    if type(returned_bytes) is not int or returned_bytes != expected_bytes:
        raise RuntimeError(f"OOXML CLI returned bytes={returned_bytes!r} != expected {expected_bytes} on {fname}")

    fmt = res.get("format")
    if fmt != expected_format:
        raise RuntimeError(f"OOXML CLI returned format={fmt!r} != expected {expected_format!r} on {fname}")

    eng_ver = res.get("engine_version")
    if not isinstance(eng_ver, str) or not eng_ver.strip():
        raise RuntimeError(f"OOXML CLI missing/invalid engine_version={eng_ver!r} on {fname}")

    risk = res.get("risk_level")
    if not isinstance(risk, str) or risk not in VALID_RISK_LEVELS:
        raise RuntimeError(f"OOXML CLI returned unrecognized risk_level={risk!r} on {fname}")
    if data.get("highest_risk") != risk:
        raise RuntimeError(f"OOXML CLI highest_risk={data.get('highest_risk')!r} != risk_level={risk!r} on {fname}")

    findings = res.get("findings")
    if not isinstance(findings, list) or not all(isinstance(f, str) for f in findings):
        raise RuntimeError(f"OOXML CLI returned invalid findings={findings!r} on {fname}")

    sig = res.get("signals")
    if not isinstance(sig, dict):
        raise RuntimeError(f"OOXML CLI missing/invalid signals dict on {fname}")
    if "is_invalid_or_unreadable" in sig and sig["is_invalid_or_unreadable"] is not False:
        raise RuntimeError(f"OOXML CLI reported is_invalid_or_unreadable={sig['is_invalid_or_unreadable']!r} on {fname}")
    if "invalid_reason" in sig and sig["invalid_reason"] is not None:
        raise RuntimeError(f"OOXML CLI reported invalid_reason={sig['invalid_reason']!r} on {fname}")

    for k in BOOL_SIGNALS:
        if k not in sig or not isinstance(sig[k], bool):
            raise RuntimeError(f"OOXML CLI missing/non-bool signal {k!r}={sig.get(k)!r} on {fname}")
    if sig["opc_valid"] is not True:
        raise RuntimeError(f"OOXML CLI reported opc_valid=False on valid fixture {fname}")

    for k in INT_SIGNALS:
        v = sig.get(k)
        if k not in sig or type(v) is not int or v < 0:
            raise RuntimeError(f"OOXML CLI missing/non-int signal {k!r}={v!r} on {fname}")

    for k in LIST_STR_SIGNALS:
        v = sig.get(k)
        if not isinstance(v, list) or not all(isinstance(item, str) for item in v):
            raise RuntimeError(f"OOXML CLI missing/invalid list[str] signal {k!r}={v!r} on {fname}")

    meta = sig.get("metadata_fields")
    if not isinstance(meta, dict) or not all(isinstance(mk, str) and isinstance(mv, str) for mk, mv in meta.items()):
        raise RuntimeError(f"OOXML CLI missing/invalid metadata_fields={meta!r} on {fname}")

    inv_uni = sig.get("invisible_unicode_counts")
    if not isinstance(inv_uni, dict):
        raise RuntimeError(f"OOXML CLI missing/invalid invisible_unicode_counts={inv_uni!r} on {fname}")
    for uk in ("zero_width", "bidi_control", "unicode_tag"):
        uv = inv_uni.get(uk)
        if uk not in inv_uni or type(uv) is not int or uv < 0:
            raise RuntimeError(f"OOXML CLI invalid invisible_unicode_counts[{uk!r}]={uv!r} on {fname}")

    if not isinstance(sig.get("decoded_unicode_tag_payload"), str):
        raise RuntimeError(f"OOXML CLI invalid decoded_unicode_tag_payload on {fname}")

    canary_val = sig.get("canary_found_in_ooxml")
    if expect_canary_bool:
        if "canary_found_in_ooxml" not in sig or not isinstance(canary_val, bool):
            raise RuntimeError(f"OOXML CLI canary pass missing/non-bool canary_found_in_ooxml={canary_val!r} on {fname}")
    else:
        if canary_val is not None and not isinstance(canary_val, bool):
            raise RuntimeError(f"OOXML CLI invalid canary_found_in_ooxml={canary_val!r} on {fname}")

    return res


def _run_node_ooxml_audit_raw(
    ooxml_path: Path,
    node_bin: Path,
    expected_format: str,
    canary: str | None = None,
    expected_bytes: int | None = None,
) -> dict:
    if not ooxml_path.is_file():
        raise RuntimeError(f"requested OOXML fixture does not exist as a regular file: {str(ooxml_path)!r}")
    if expected_bytes is None:
        expected_bytes = ooxml_path.stat().st_size
    if type(expected_bytes) is not int or expected_bytes < 0:
        raise RuntimeError(f"expected_bytes must be a nonnegative exact int, got {expected_bytes!r}")
    cmd = ["node", str(node_bin), "--json", "--fail-on", "none"]
    if canary is not None:
        cmd.append(f"--canary={canary}")
    cmd.append(str(ooxml_path))
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"Node OOXML CLI exited {p.returncode} on {ooxml_path.name}: {p.stderr.strip()}")
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Node OOXML CLI returned invalid JSON on {ooxml_path.name}: {exc}") from exc
    return _validate_ooxml_payload(
        data,
        ooxml_path,
        expected_format=expected_format,
        expected_bytes=expected_bytes,
        expect_canary_bool=(canary is not None),
    )


def _run_python_ooxml_audit_raw(
    ooxml_path: Path,
    python_src_dir: Path,
    expected_format: str,
    canary: str | None = None,
    expected_bytes: int | None = None,
) -> dict:
    if not ooxml_path.is_file():
        raise RuntimeError(f"requested OOXML fixture does not exist as a regular file: {str(ooxml_path)!r}")
    if expected_bytes is None:
        expected_bytes = ooxml_path.stat().st_size
    if type(expected_bytes) is not int or expected_bytes < 0:
        raise RuntimeError(f"expected_bytes must be a nonnegative exact int, got {expected_bytes!r}")
    args = ["--json", "--fail-on", "none"]
    if canary is not None:
        args.append(f"--canary={canary}")
    args.append(str(ooxml_path))
    p = _run_python_ooxml_cli(python_src_dir, args)
    if p.returncode != 0:
        raise RuntimeError(f"Python OOXML CLI exited {p.returncode} on {ooxml_path.name}: {p.stderr.strip()}")
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Python OOXML CLI returned invalid JSON on {ooxml_path.name}: {exc}") from exc
    return _validate_ooxml_payload(
        data,
        ooxml_path,
        expected_format=expected_format,
        expected_bytes=expected_bytes,
        expect_canary_bool=(canary is not None),
    )


def _run_ooxml_runtime_case(
    ooxml_path: Path,
    runtime: str,
    target: Path,
    expected_format: str,
    expected_canary: str | None,
    expected_bytes: int,
) -> dict:
    if runtime == "node":
        structural = _run_node_ooxml_audit_raw(
            ooxml_path, target, expected_format=expected_format, canary=None, expected_bytes=expected_bytes
        )
        canary_confirmed = None
        if expected_canary is not None:
            c_res = _run_node_ooxml_audit_raw(
                ooxml_path, target, expected_format=expected_format, canary=expected_canary, expected_bytes=expected_bytes
            )
            canary_confirmed = c_res["signals"]["canary_found_in_ooxml"]
    elif runtime == "python":
        structural = _run_python_ooxml_audit_raw(
            ooxml_path, target, expected_format=expected_format, canary=None, expected_bytes=expected_bytes
        )
        canary_confirmed = None
        if expected_canary is not None:
            c_res = _run_python_ooxml_audit_raw(
                ooxml_path, target, expected_format=expected_format, canary=expected_canary, expected_bytes=expected_bytes
            )
            canary_confirmed = c_res["signals"]["canary_found_in_ooxml"]
    else:
        raise ValueError(f"Unsupported runtime: {runtime!r}")

    sig = structural["signals"]
    return {
        "format": structural["format"],
        "engine_version": structural["engine_version"],
        "risk_level": structural["risk_level"],
        "findings_count": len(structural["findings"]),
        "findings": list(structural["findings"]),
        "canary_confirmed": canary_confirmed,
        "signals": {k: sig[k] for k in PARITY_SIGNAL_KEYS},
    }


def _git_provenance(directory: Path) -> tuple[str | None, str | None, bool | None]:
    git_commit = None
    git_commit_short = None
    git_dirty = None
    g_head = subprocess.run(["git", "-C", str(directory), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
    if g_head.returncode == 0 and g_head.stdout.strip():
        git_commit = g_head.stdout.strip()
        git_commit_short = git_commit[:7]
        g_st = subprocess.run(
            ["git", "-C", str(directory), "--no-optional-locks", "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
        )
        if g_st.returncode == 0:
            git_dirty = bool(g_st.stdout.strip())
    return git_commit, git_commit_short, git_dirty


def _collect_node_ooxml_provenance(node_bin: Path) -> dict:
    resolved = _validate_node_ooxml_entrypoint(node_bin)
    ver_proc = subprocess.run(["node", str(resolved), "--version"], capture_output=True, text=True, check=False)
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"Node OOXML CLI --version failed (rc={ver_proc.returncode}): {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    repo_root = resolved.parent.parent if resolved.parent.name == "bin" else resolved.parent
    manifest = [
        ("bin/audit-ooxml.mjs", resolved),
        ("src/ooxml-audit.mjs", repo_root / "src" / "ooxml-audit.mjs"),
        ("src/unicode-scan.mjs", repo_root / "src" / "unicode-scan.mjs"),
        ("src/cli-meta.mjs", repo_root / "src" / "cli-meta.mjs"),
        ("package.json", repo_root / "package.json"),
    ]
    h = hashlib.sha256()
    for label, fp in manifest:
        h.update(label.encode("utf-8") + b"\0" + fp.read_bytes() + b"\0")
    source_tree_sha256_12 = h.hexdigest()[:12]
    git_commit, git_short, git_dirty = _git_provenance(resolved.parent)

    return {
        "entrypoint_name": resolved.name,
        "cli_version": cli_version,
        "entrypoint_sha256_12": hashlib.sha256(resolved.read_bytes()).hexdigest()[:12],
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_short,
        "git_dirty": git_dirty,
    }


def _collect_python_ooxml_provenance(python_src_dir: Path) -> dict:
    resolved = python_src_dir.resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    ver_proc = _run_python_ooxml_cli(resolved, ["--version"])
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"Python OOXML CLI --version failed (rc={ver_proc.returncode}): {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    py_files = sorted(
        (p for p in pkg_dir.rglob("*.py") if "__pycache__" not in p.parts),
        key=lambda p: p.relative_to(pkg_dir).as_posix(),
    )
    present_names = {p.name for p in py_files}
    missing = sorted({"ooxml.py", "_cli_meta.py"} - present_names)
    if missing:
        raise RuntimeError(f"Expected Python OOXML file(s) missing: {', '.join(missing)}")
    h = hashlib.sha256()
    for tf in py_files:
        rel = tf.relative_to(pkg_dir).as_posix()
        h.update(rel.encode("utf-8") + b"\0" + tf.read_bytes() + b"\0")
    source_tree_sha256_12 = h.hexdigest()[:12]
    git_commit, git_short, git_dirty = _git_provenance(resolved)

    return {
        "module_name": "sophon_pdf_audit.ooxml",
        "cli_version": cli_version,
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_short,
        "git_dirty": git_dirty,
    }


def _host_tool_versions() -> dict[str, str]:
    out: dict[str, str] = {}
    for key, cmd in (("python", [sys.executable, "--version"]), ("node", ["node", "--version"])):
        p = subprocess.run(cmd, capture_output=True, text=True, check=False)
        txt = (p.stdout or p.stderr).strip()
        if p.returncode == 0 and txt:
            out[key] = txt.splitlines()[0]
    return out


def compare_ooxml_runtime_outputs(node_out: dict, python_out: dict) -> dict:
    mismatched_fields: list[str] = []
    for key in ("format", "engine_version", "risk_level", "findings_count", "canary_confirmed"):
        if node_out[key] != python_out[key]:
            mismatched_fields.append(key)

    mismatched_signals: list[str] = []
    for sk in PARITY_SIGNAL_KEYS:
        if node_out["signals"][sk] != python_out["signals"][sk]:
            mismatched_signals.append(sk)

    structured_parity = (len(mismatched_fields) == 0) and (len(mismatched_signals) == 0)
    finding_text_exact_match = node_out["findings"] == python_out["findings"]
    return {
        "structured_parity": structured_parity,
        "mismatched_fields": mismatched_fields,
        "mismatched_signals": mismatched_signals,
        "finding_text_exact_match": finding_text_exact_match,
    }


def _case_invariant_failure_reason(case: dict, runtime_key: str) -> str | None:
    rt = case[runtime_key]
    reasons: list[str] = []
    if rt["risk_level"] != case["expected_risk"]:
        reasons.append(f"risk={rt['risk_level']}!={case['expected_risk']}")
    if case["group"] == "clean_control" and rt["findings_count"] != 0:
        reasons.append(f"fp_findings={rt['findings_count']}")
    if case.get("expected_canary") is not None and rt["canary_confirmed"] is not True:
        reasons.append("canary=miss")
    for sk, expected_val in (case.get("expected_signal_checks") or {}).items():
        if rt["signals"].get(sk) != expected_val:
            reasons.append(f"{sk}={rt['signals'].get(sk)!r}!={expected_val!r}")
    return ", ".join(reasons) or None


def _evaluate_ooxml_runtime_invariants(
    cases: list[dict],
    runtime_key: str,
    expected_corpus_ids: frozenset[str],
    expected_adv_ids: frozenset[str] = EXPECTED_ADV_OOXML_IDS,
) -> dict:
    corpus_rows = [c for c in cases if c["suite"] == "archived_corpus"]
    adv_rows = [c for c in cases if c["suite"] == "phase2_adversarial"]
    clean_rows = [c for c in cases if c["group"] == "clean_control"]
    canary_rows = [c for c in cases if c.get("expected_canary") is not None]

    corpus_failed = [c["id"] for c in corpus_rows if _case_invariant_failure_reason(c, runtime_key) is not None]
    adv_failed = [c["id"] for c in adv_rows if _case_invariant_failure_reason(c, runtime_key) is not None]
    clean_fp_ids = [
        c["id"] for c in clean_rows if c[runtime_key]["risk_level"] != "clean" or c[runtime_key]["findings_count"] != 0
    ]
    canary_failed = [c["id"] for c in canary_rows if c[runtime_key]["canary_confirmed"] is not True]

    corpus_ids_seen = [c["id"] for c in corpus_rows]
    adv_ids_seen = [c["id"] for c in adv_rows]

    corpus_exact = (
        len(corpus_ids_seen) == EXPECTED_CORPUS_OOXML_COUNT
        and len(set(corpus_ids_seen)) == EXPECTED_CORPUS_OOXML_COUNT
        and set(corpus_ids_seen) == expected_corpus_ids
    )
    adv_exact = (
        len(adv_ids_seen) == EXPECTED_ADV_OOXML_COUNT
        and len(set(adv_ids_seen)) == EXPECTED_ADV_OOXML_COUNT
        and set(adv_ids_seen) == expected_adv_ids
    )

    return {
        "corpus_passed": len(corpus_rows) - len(corpus_failed),
        "corpus_total": len(corpus_rows),
        "corpus_failed_ids": corpus_failed,
        "corpus_17_of_17": corpus_exact and len(corpus_failed) == 0,
        "adversarial_passed": len(adv_rows) - len(adv_failed),
        "adversarial_total": len(adv_rows),
        "adversarial_failed_ids": adv_failed,
        "adversarial_7_of_7": adv_exact and len(adv_failed) == 0,
        "canary_hits": len(canary_rows) - len(canary_failed),
        "canary_total": len(canary_rows),
        "canary_failed_ids": canary_failed,
        "canary_4_of_4": len(canary_rows) == EXPECTED_CANARY_FIXTURES and len(canary_failed) == 0,
        "clean_controls_fp": len(clean_fp_ids),
        "clean_controls_total": len(clean_rows),
        "clean_controls_fp_ids": clean_fp_ids,
        "clean_controls_0_of_11_fp": (
            len(clean_rows) == EXPECTED_CLEAN_CONTROL_COUNT
            and len({c["id"] for c in clean_rows}) == EXPECTED_CLEAN_CONTROL_COUNT
            and len(clean_fp_ids) == 0
        ),
    }


def build_ooxml_parity_summary(
    case_rows: list[dict],
    node_prov: dict,
    py_prov: dict,
    expected_corpus_ids: frozenset[str] | None = None,
    expected_adv_ids: frozenset[str] = EXPECTED_ADV_OOXML_IDS,
    corpus_identity_verified: bool = True,
) -> tuple[dict, bool]:
    if expected_corpus_ids is None:
        _, expected_corpus_ids = _load_archived_ooxml_corpus()

    total = len(case_rows)
    corpus_rows = [r for r in case_rows if r["suite"] == "archived_corpus"]
    adv_rows = [r for r in case_rows if r["suite"] == "phase2_adversarial"]

    corpus_ids = [r["id"] for r in corpus_rows]
    adv_ids = [r["id"] for r in adv_rows]
    all_ids = [r["id"] for r in case_rows]

    corpus_complete = (
        len(corpus_rows) == EXPECTED_CORPUS_OOXML_COUNT
        and len(set(corpus_ids)) == EXPECTED_CORPUS_OOXML_COUNT
        and set(corpus_ids) == expected_corpus_ids
        and len(adv_rows) == EXPECTED_ADV_OOXML_COUNT
        and len(set(adv_ids)) == EXPECTED_ADV_OOXML_COUNT
        and set(adv_ids) == expected_adv_ids
        and total == EXPECTED_TOTAL_OOXML_FIXTURES
        and len(set(all_ids)) == EXPECTED_TOTAL_OOXML_FIXTURES
    )

    structured_matches = sum(1 for r in case_rows if r["structured_parity"])
    finding_text_matches = sum(1 for r in case_rows if r["finding_text_exact_match"])
    divergent_ids = [r["id"] for r in case_rows if not r["structured_parity"]]
    prose_diff_ids = [r["id"] for r in case_rows if r["structured_parity"] and not r["finding_text_exact_match"]]

    node_inv = _evaluate_ooxml_runtime_invariants(case_rows, "node", expected_corpus_ids, expected_adv_ids)
    py_inv = _evaluate_ooxml_runtime_invariants(case_rows, "python", expected_corpus_ids, expected_adv_ids)

    same_git_commit = bool(
        node_prov.get("git_commit")
        and py_prov.get("git_commit")
        and node_prov.get("git_commit") == py_prov.get("git_commit")
    )
    clean_git_checkouts = node_prov.get("git_dirty") is False and py_prov.get("git_dirty") is False

    node_gate_ok = all(
        node_inv[k] for k in ("corpus_17_of_17", "adversarial_7_of_7", "canary_4_of_4", "clean_controls_0_of_11_fp")
    )
    py_gate_ok = all(
        py_inv[k] for k in ("corpus_17_of_17", "adversarial_7_of_7", "canary_4_of_4", "clean_controls_0_of_11_fp")
    )

    verification_checks = {
        "archived_ooxml_identity_17_of_17": bool(corpus_identity_verified),
        "expected_24_fixture_corpus_complete": corpus_complete,
        "same_git_commit": same_git_commit,
        "clean_git_checkouts": clean_git_checkouts,
        "all_24_structured_parity": corpus_complete and structured_matches == EXPECTED_TOTAL_OOXML_FIXTURES,
        "node_all_invariants_passed": node_gate_ok,
        "python_all_invariants_passed": py_gate_ok,
    }
    verification_passed = all(verification_checks.values())

    summary = {
        "total_fixtures": total,
        "archived_corpus_fixtures": len(corpus_rows),
        "adversarial_fixtures": len(adv_rows),
        "structured_parity_matches": structured_matches,
        "structured_parity_rate": f"{structured_matches}/{total}",
        "divergent_case_ids": divergent_ids,
        "finding_text_exact_matches": finding_text_matches,
        "finding_text_exact_rate": f"{finding_text_matches}/{total}",
        "prose_only_diff_case_ids": prose_diff_ids,
        "node_invariants": node_inv,
        "python_invariants": py_inv,
        "verification_checks": verification_checks,
        "verification_passed": verification_passed,
    }
    return summary, same_git_commit


def run_ooxml_hidden_data_parity_study(
    node_bin: str | Path,
    python_src_dir: str | Path,
    candidate_ref: str,
    fixtures_jsonl_path: Path = FIXTURES_JSONL_PATH,
    corpus_dir: Path = CORPUS_DIR,
    write_reports: bool = True,
) -> dict:
    if not shutil.which("node"):
        raise RuntimeError("node must be installed to run OOXML cross-runtime parity verification")

    archived_rows, expected_corpus_ids = _load_archived_ooxml_corpus(
        fixtures_jsonl_path=fixtures_jsonl_path, corpus_dir=corpus_dir
    )
    adv_spec_ids = [s[0] for s in ADV_OOXML_SPECS]
    if (
        len(adv_spec_ids) != EXPECTED_ADV_OOXML_COUNT
        or len(set(adv_spec_ids)) != EXPECTED_ADV_OOXML_COUNT
        or set(adv_spec_ids) != EXPECTED_ADV_OOXML_IDS
        or not set(adv_spec_ids).isdisjoint(expected_corpus_ids)
        or len(expected_corpus_ids | set(adv_spec_ids)) != EXPECTED_TOTAL_OOXML_FIXTURES
    ):
        raise RuntimeError(
            f"ADV_OOXML_SPECS must match the {EXPECTED_ADV_OOXML_COUNT} canonical adversarial OOXML IDs "
            f"({sorted(EXPECTED_ADV_OOXML_IDS)!r}) disjoint from archived corpus, got {adv_spec_ids!r}"
        )

    node_resolved = _validate_node_ooxml_entrypoint(node_bin)
    py_dir = Path(python_src_dir).resolve(strict=True)
    node_prov = _collect_node_ooxml_provenance(node_resolved)
    py_prov = _collect_python_ooxml_provenance(py_dir)

    case_rows: list[dict] = []

    # 1. All 17 archived OOXML corpus fixtures (fresh OPC/XML integrity check on every file)
    for rec in archived_rows:
        opc_status = verify_ooxml_opc_integrity(rec["path"])
        if opc_status != "ok":
            raise RuntimeError(f"Archived OOXML fixture {rec['id']} failed OPC/XML check: {opc_status}")
        node_out = _run_ooxml_runtime_case(
            rec["path"], "node", node_resolved, rec["format"], None, rec["bytes"]
        )
        py_out = _run_ooxml_runtime_case(
            rec["path"], "python", py_dir, rec["format"], None, rec["bytes"]
        )
        cmp_res = compare_ooxml_runtime_outputs(node_out, py_out)
        case_rows.append({
            "id": rec["id"],
            "suite": "archived_corpus",
            "format": rec["format"],
            "group": rec["group"],
            "bytes": rec["bytes"],
            "sha256_12": rec["sha256_12"],
            "opc_xml_status": opc_status,
            "expected_risk": rec["expected_risk"],
            "expected_canary": None,
            "expected_signal_checks": {},
            "node": node_out,
            "python": py_out,
            **cmp_res,
        })

    # 2. All 7 bit-deterministic synthetic adversarial/control OOXML fixtures
    adv_blobs = generate_adversarial_ooxml_blobs(corpus_dir=corpus_dir)
    if set(adv_blobs.keys()) != EXPECTED_ADV_OOXML_IDS:
        raise RuntimeError(f"Generated adversarial OOXML blob keys drifted: {sorted(adv_blobs.keys())!r}")

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for aid, ext, group, exp_risk, exp_canary, exp_sig_checks, desc in ADV_OOXML_SPECS:
            payload = adv_blobs[aid]
            fp = td_path / f"{aid}.{ext}"
            fp.write_bytes(payload)
            opc_status = verify_ooxml_opc_integrity(fp)
            if opc_status != "ok":
                raise RuntimeError(f"Adversarial OOXML fixture {aid} failed OPC/XML check: {opc_status}")
            node_out = _run_ooxml_runtime_case(fp, "node", node_resolved, ext, exp_canary, len(payload))
            py_out = _run_ooxml_runtime_case(fp, "python", py_dir, ext, exp_canary, len(payload))
            cmp_res = compare_ooxml_runtime_outputs(node_out, py_out)
            case_rows.append({
                "id": aid,
                "suite": "phase2_adversarial",
                "format": ext,
                "group": group,
                "description": desc,
                "bytes": len(payload),
                "sha256_12": hashlib.sha256(payload).hexdigest()[:12],
                "opc_xml_status": opc_status,
                "expected_risk": exp_risk,
                "expected_canary": exp_canary,
                "expected_signal_checks": dict(exp_sig_checks),
                "node": node_out,
                "python": py_out,
                **cmp_res,
            })

    summary, same_git_commit = build_ooxml_parity_summary(
        case_rows,
        node_prov,
        py_prov,
        expected_corpus_ids=expected_corpus_ids,
        expected_adv_ids=EXPECTED_ADV_OOXML_IDS,
        corpus_identity_verified=True,
    )

    report = {
        "study": "Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study (Node.js ESM vs. Python 3 Stdlib)",
        "methodology_boundary": (
            "100% deterministic, zero-PII synthetic OOXML corpus (17 archived DOCX/XLSX/PPTX corpus fixtures verified "
            "against data/fixtures.jsonl + 7 bit-deterministic adversarial/control OOXML fixtures; fresh ZIP/OPC and XML "
            "well-formedness checks executed on all 24). Compares structured risk decisions, format/engine versions, "
            f"explicit --canary confirmation, and all {len(PARITY_SIGNAL_KEYS)} typed OOXML structural signals across both zero-dependency runtimes."
        ),
        "candidate_label": candidate_ref,
        "node_provenance": node_prov,
        "python_provenance": py_prov,
        "same_git_commit": same_git_commit,
        "host_tool_versions": _host_tool_versions(),
        "compared_signals": list(PARITY_SIGNAL_KEYS),
        "summary": summary,
        "cases": case_rows,
    }

    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_ooxml_parity_markdown(report), encoding="utf-8")
    return report


def _format_ooxml_invariant_metrics(inv: dict) -> str:
    corpus_str = f"`{inv['corpus_passed']}/{inv['corpus_total']}` corpus"
    if inv.get("corpus_failed_ids"):
        corpus_str += f" (failed: {', '.join(inv['corpus_failed_ids'])})"
    adv_str = f"`{inv['adversarial_passed']}/{inv['adversarial_total']}` adv"
    if inv.get("adversarial_failed_ids"):
        adv_str += f" (failed: {', '.join(inv['adversarial_failed_ids'])})"
    canary_str = f"`{inv['canary_hits']}/{inv['canary_total']}` canary"
    if inv.get("canary_failed_ids"):
        canary_str += f" (missed: {', '.join(inv['canary_failed_ids'])})"
    fp_str = f"`{inv['clean_controls_fp']}/{inv['clean_controls_total']}` FPs"
    if inv.get("clean_controls_fp_ids"):
        fp_str += f" (FP: {', '.join(inv['clean_controls_fp_ids'])})"
    return f"{corpus_str}, {adv_str}, {canary_str}, {fp_str}"


def render_ooxml_parity_markdown(report: dict) -> str:
    s = report["summary"]
    checks = s.get("verification_checks") or {}
    np = report.get("node_provenance") or {}
    pp = report.get("python_provenance") or {}
    tools = report.get("host_tool_versions") or {}
    sig_count = len(report["compared_signals"])
    gate_badge = "**PASS**" if s.get("verification_passed") else "**FAIL**"
    div_list = ", ".join(f"`{cid}`" for cid in s.get("divergent_case_ids", [])) or "none"
    prose_list = ", ".join(f"`{cid}`" for cid in s.get("prose_only_diff_case_ids", [])) or "none"

    node_commit = np.get("git_commit")
    py_commit = pp.get("git_commit")
    same_commit = bool(report.get("same_git_commit"))
    tool_summary = ", ".join(f"`{k}`: `{v}`" for k, v in tools.items())
    node_dirty_note = ", dirty=true" if np.get("git_dirty") else ""
    py_dirty_note = ", dirty=true" if pp.get("git_dirty") else ""
    commit_alignment = "same Git commit" if same_commit else "different/unverified Git commits"

    if s["structured_parity_matches"] == s["total_fixtures"] and s.get("verification_passed"):
        parity_note = (
            f"All **{s['structured_parity_rate']}** tested OOXML fixtures (DOCX, XLSX, PPTX) achieved **100% structured parity** "
            f"between the zero-dependency Node.js ESM CLI and the zero-dependency Python 3 stdlib CLI across `risk_level`, "
            f"`format`, `engine_version`, `findings_count`, explicit `--canary` confirmation, and all **{sig_count}** typed signals, "
            f"passing every invariant and corpus-completeness gate on both runtimes."
        )
    elif s["structured_parity_matches"] == s["total_fixtures"]:
        failed_gates = [k for k, v in checks.items() if not v]
        parity_note = (
            f"**VERIFICATION FAILED**: Both runtimes matched on **{s['structured_parity_rate']}** OOXML fixtures, "
            f"but verification gate(s) failed: `{'`, `'.join(failed_gates) or 'unknown'}`."
        )
    else:
        parity_note = (
            f"**PARITY MISMATCH DETECTED**: Only **{s['structured_parity_rate']}** tested OOXML fixtures matched between "
            f"Node.js and Python (`{div_list}` diverged)."
        )

    node_metrics = _format_ooxml_invariant_metrics(s["node_invariants"])
    py_metrics = _format_ooxml_invariant_metrics(s["python_invariants"])

    lines = [
        "# Phase 2 OOXML Hidden-Data & Cross-Runtime Parity Study (Node.js ESM vs. Python 3 Stdlib)",
        "",
        f"> **Verified Dual-Runtime Provenance ({commit_alignment})**: Candidate label **`{report['candidate_label']}`** · "
        f"Node CLI `--version`: `{np.get('cli_version', 'unknown')}` (5-file source digest `{np.get('source_tree_sha256_12', 'n/a')}`, "
        f"Git HEAD `{node_commit or 'n/a'}`{node_dirty_note}) · Python CLI `--version`: `{pp.get('cli_version', 'unknown')}` "
        f"(package source digest `{pp.get('source_tree_sha256_12', 'n/a')}`, Git HEAD `{py_commit or 'n/a'}`{py_dirty_note}). "
        f"Machine-readable data: [`ooxml-hidden-data-parity-report.json`](ooxml-hidden-data-parity-report.json).",
        "",
        parity_note,
        "",
        f"## 1. Parity Summary ({s['total_fixtures']} Deterministic Synthetic OOXML Fixtures)",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total OOXML fixtures audited (`{s['archived_corpus_fixtures']}` archived corpus + `{s['adversarial_fixtures']}` Phase 2 adversarial/control; expected `{EXPECTED_TOTAL_OOXML_FIXTURES}`) | **`{s['total_fixtures']}`** (`{'PASS' if checks.get('expected_24_fixture_corpus_complete') else 'FAIL'}`) |",
        f"| Same verified clean Git revision (`node` == `python`, `dirty=false`) | `{'PASS' if (checks.get('same_git_commit') and checks.get('clean_git_checkouts')) else 'FAIL'}` |",
        f"| Structured decision & {sig_count}-signal parity (Node vs. Python) | **`{s['structured_parity_rate']}`** |",
        f"| Divergent fixtures (structured or typed signal mismatch) | {div_list} |",
        f"| Verbatim finding prose string match (informational) | `{s['finding_text_exact_rate']}` (prose-only wording diffs: {prose_list}) |",
        f"| Node CLI measured invariants ({node_metrics}) | `{'PASS' if checks.get('node_all_invariants_passed') else 'FAIL'}` |",
        f"| Python stdlib CLI measured invariants ({py_metrics}) | `{'PASS' if checks.get('python_all_invariants_passed') else 'FAIL'}` |",
        f"| Overall OOXML cross-runtime parity gate | {gate_badge} |",
        "",
        f"## 2. Case-by-Case OOXML Parity Matrix ({s['total_fixtures']} Fixtures)",
        "",
        f"| Case ID | Format · Suite / Group | Node (`risk` / `findings` / `canary`) | Python (`risk` / `findings` / `canary`) | Structured & {sig_count}-Signal Parity | Prose Match |",
        "| --- | --- | :---: | :---: | :---: | :---: |",
    ]

    for r in report["cases"]:
        n_c = "hit" if r["node"]["canary_confirmed"] is True else ("miss" if r["node"]["canary_confirmed"] is False else "n/a")
        p_c = "hit" if r["python"]["canary_confirmed"] is True else ("miss" if r["python"]["canary_confirmed"] is False else "n/a")
        n_cell = f"`{r['node']['risk_level']}` ({r['node']['findings_count']}) / `{n_c}`"
        p_cell = f"`{r['python']['risk_level']}` ({r['python']['findings_count']}) / `{p_c}`"
        n_inv_fail = _case_invariant_failure_reason(r, "node")
        p_inv_fail = _case_invariant_failure_reason(r, "python")
        inv_notes = []
        if n_inv_fail:
            inv_notes.append(f"node:{n_inv_fail}")
        if p_inv_fail:
            inv_notes.append(f"python:{p_inv_fail}")

        if r["structured_parity"]:
            par_cell = f"**MATCH** (invariant fail: `{'; '.join(inv_notes)}`)" if inv_notes else "**MATCH**"
        else:
            diffs = ", ".join(r["mismatched_fields"] + r["mismatched_signals"])
            par_cell = f"**DIFF** (`{diffs}`)"
            if inv_notes:
                par_cell += f" (invariant fail: `{'; '.join(inv_notes)}`)"
        prose_cell = "exact" if r["finding_text_exact_match"] else "wording diff"
        lines.append(
            f"| `{r['id']}` | `{r['format']}` · `{r['suite']}` / `{r['group']}` | {n_cell} | {p_cell} | {par_cell} | {prose_cell} |"
        )

    lines.extend([
        "",
        "## 3. Reproduce Locally",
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
            "python3 scripts/run_ooxml_hidden_data_parity_study.py \\",
            "  --node-bin /tmp/sophon-mcp-candidate/bin/audit-ooxml.mjs \\",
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
            "python3 scripts/run_ooxml_hidden_data_parity_study.py \\",
            "  --node-bin /tmp/sophon-mcp-node/bin/audit-ooxml.mjs \\",
            "  --python-src-dir /tmp/sophon-mcp-python/python \\",
            f"  --candidate-ref \"{report['candidate_label']}\"",
        ])
    lines.extend(["```", ""])
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run 24-fixture Node.js vs. Python stdlib OOXML hidden-data parity study")
    ap.add_argument("--node-bin", required=True, help="Path to canonical Node.js audit-ooxml.mjs entrypoint")
    ap.add_argument("--python-src-dir", required=True, help="Path to Python package root containing sophon_pdf_audit/")
    ap.add_argument("--candidate-ref", required=True, help="Caller-supplied label for candidate checkout")
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON/Markdown artifacts")
    args = ap.parse_args()
    rep = run_ooxml_hidden_data_parity_study(
        node_bin=args.node_bin,
        python_src_dir=args.python_src_dir,
        candidate_ref=args.candidate_ref,
        write_reports=not args.no_write,
    )
    print(json.dumps(rep["summary"], indent=2))
    sys.exit(0 if rep["summary"]["verification_passed"] else 1)


if __name__ == "__main__":
    main()
