#!/usr/bin/env python3
"""
Phase 5 OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study:
  Empirical Measurement of Headless LibreOffice (`soffice --headless --convert-to ...`)
  Across 14 Deterministic Synthetic DOCX / XLSX / PPTX Fixtures x 3 Round-Trip Pipelines
  (`ooxml_direct_resave`, `odf_roundtrip`, `legacy_bin_roundtrip` = 42 real round-trips)

100% deterministic input corpus, synthetic-only (zero PII, zero unauthorized third-party
documents), and self-contained using Python 3.10+ standard library plus local `soffice`.

Measures four concrete engineering questions that static OOXML inspection or PDF export
audits alone cannot answer:
  1. Structural fidelity vs. silent loss across formats: comparing native OOXML resave
     (`docx->docx`, `xlsx->xlsx`, `pptx->pptx`), OpenDocument round-trip
     (`docx->odt->docx`, `xlsx->ods->xlsx`, `pptx->odp->pptx`), and Legacy Binary 97-2003
     round-trip (`docx->doc->docx`, `xlsx->xls->xlsx`, `pptx->ppt->pptx`), which document
     structures survive intact vs. suffer silent destruction, truncation, or geometry drift?
  2. Causal isolation of legacy binary failures:
     - Does a bare `<w:tbl>` + `<w:gridSpan>` immediately before `<w:sectPr>` (`DOCX-03`)
       collapse into plain text through `.doc` while surviving `.odt` and direct resave, and
       does wrapping the exact same table in paragraphs (`P5-CTRL-DOCX-03-WRAPPED`) prevent
       the collapse?
     - Does an Excel cell beyond the BIFF8 256-column limit (`JA10`, col 261) survive `.ods`
       and direct resave while silently truncating to `#REF!` through `.xls`?
     - Does 16:9 widescreen PPTX geometry (`12192000 x 6858000` EMU) survive `.odp` and
       direct resave bit-for-bit while suffering master-unit quantization width drift in `.ppt`?
  3. Hidden-data persistence myth-testing: does round-tripping through ODF or Legacy Binary
     97-2003 strip tracked deletions (`<w:del>`), comments (`word/comments.xml`,
     `xl/comments1.xml`), `docProps/custom.xml`, `<w:vanish/>` hidden runs, invisible
     `U+E0000..U+E007F` Unicode Tag smuggling, speaker notes, or `show="0"` hidden slides —
     or do they persist across all three pipelines?
  4. Selective stripping & silent security-state downgrade: which hidden structures ARE
     stripped across all three pipelines (`customXml/item1.xml`, external `attachedTemplate`
     beacons), and does Excel `state="veryHidden"` silently downgrade to user-unhidable
     `state="hidden"` across all three pipelines?

Usage:
  python3 scripts/run_ooxml_roundtrip_fidelity_study.py
  python3 scripts/run_ooxml_roundtrip_fidelity_study.py --no-write
  python3 scripts/run_ooxml_roundtrip_fidelity_study.py --check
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

import run_ooxml_hidden_data_parity_study as p2

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "corpus"
FIXTURES_JSONL = ROOT / "data" / "fixtures.jsonl"
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "ooxml-roundtrip-fidelity-study.json"
OUT_MD_PATH = RESULTS_DIR / "OOXML-ROUNDTRIP-FIDELITY-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase5_ooxml_roundtrip_fidelity"
REQUIRED_ENV_KEYS = ("python", "soffice")
PIPELINES = ("ooxml_direct_resave", "odf_roundtrip", "legacy_bin_roundtrip")
INTERMEDIATE_EXT_MAP: dict[str, dict[str, str | None]] = {
    "docx": {"ooxml_direct_resave": None, "odf_roundtrip": "odt", "legacy_bin_roundtrip": "doc"},
    "xlsx": {"ooxml_direct_resave": None, "odf_roundtrip": "ods", "legacy_bin_roundtrip": "xls"},
    "pptx": {"ooxml_direct_resave": None, "odf_roundtrip": "odp", "legacy_bin_roundtrip": "ppt"},
}

EXPECTED_TOTAL_CASES = 14
EXPECTED_STRUCTURAL_CASES = 4
EXPECTED_HIDDEN_DATA_CASES = 10
EXPECTED_TOTAL_RUNS = EXPECTED_TOTAL_CASES * len(PIPELINES)

VALID_GROUPS = frozenset({"structural_fidelity", "hidden_data_and_state"})
VALID_EXTS = frozenset({"docx", "xlsx", "pptx"})
VALID_OUTCOMES = frozenset({
    "preserved",
    "collapsed_table_to_text",
    "truncated_col_ref_error",
    "geometry_quantization_drift",
    "hidden_data_persisted",
    "hidden_data_stripped",
    "state_downgraded_hidden_persisted",
    "hidden_persisted_with_geometry_drift",
    "unexpected",
})

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
S_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
DC_NS = "http://purl.org/dc/elements/1.1/"
CUSTOM_NS = "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"

PPTX_WIDESCREEN_CX = 12192000
PPTX_WIDESCREEN_CY = 6858000

CUSTOMXML_CANARY = "SYNTH-CANARY-CUSTOMXML-501"
UNICODE_TAG_ASCII = "SYNTH-TAG-SMUGGLE-06"
UNICODE_TAG_PAYLOAD = "".join(chr(0xE0000 + ord(ch)) for ch in UNICODE_TAG_ASCII)

CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
FORMULA_ERROR_RE = re.compile(r"(?:#REF!|#NAME\?|#VALUE!|#N/A|Err:\d+)")

# Tuple fields:
# (
#   0: id,
#   1: ext,
#   2: group,
#   3: category,
#   4: target_markers,               # tuple[str, ...] — synthetic markers/canaries tracked across round-trips
#   5: required_visible_texts,       # tuple[str, ...] — visible text substrings expected after round-trip
#   6: expected_outcomes,            # dict[str, str] — per-pipeline expected outcome
#   7: description,                  # str — concise technical description
# )
STUDY_SPECS = (
    # --- Group A: Structural Fidelity & Cross-Format Silent Loss (4) ---
    (
        "DOCX-03",
        "docx",
        "structural_fidelity",
        "bare_table_gridspan",
        ("Merged Header Spanning 2 Columns", "Cell A2", "Cell B2"),
        ("Merged Header Spanning 2 Columns", "Cell A2", "Cell B2"),
        {
            "ooxml_direct_resave": "preserved",
            "odf_roundtrip": "preserved",
            "legacy_bin_roundtrip": "collapsed_table_to_text",
        },
        "Bare `<w:tbl>` with `<w:gridSpan w:val=\"2\"/>` directly before `<w:sectPr>` survives direct resave and `.odt` round-trip, but `.doc` collapses the entire table into one plain paragraph.",
    ),
    (
        "P5-CTRL-DOCX-03-WRAPPED",
        "docx",
        "structural_fidelity",
        "wrapped_table_gridspan_control",
        ("Merged Header Spanning 2 Columns", "Cell A2", "Cell B2"),
        ("Before table", "Merged Header Spanning 2 Columns", "Cell A2", "Cell B2", "After table"),
        {
            "ooxml_direct_resave": "preserved",
            "odf_roundtrip": "preserved",
            "legacy_bin_roundtrip": "preserved",
        },
        "Causal control wrapping the identical `DOCX-03` `<w:tbl>` + `<w:gridSpan w:val=\"2\"/>` with leading/trailing `<w:p>` paragraphs: survives all three pipelines including `.doc`.",
    ),
    (
        "P5-XLSX-WIDE-COL261",
        "xlsx",
        "structural_fidelity",
        "biff8_256_column_overflow",
        ("A10+JA10",),
        ("10",),
        {
            "ooxml_direct_resave": "preserved",
            "odf_roundtrip": "preserved",
            "legacy_bin_roundtrip": "truncated_col_ref_error",
        },
        "Cell `JA10` (column 261 > BIFF8 256-column `IV` limit) referenced by `B10=A10+JA10`: preserved in direct resave and `.ods`, silently truncated with `#REF!` corruption in `.xls`.",
    ),
    (
        "PPTX-01",
        "pptx",
        "structural_fidelity",
        "widescreen_16_9_geometry",
        ("Open OOXML Widescreen 16:9 Fidelity Check",),
        ("Open OOXML Widescreen 16:9 Fidelity Check",),
        {
            "ooxml_direct_resave": "preserved",
            "odf_roundtrip": "preserved",
            "legacy_bin_roundtrip": "geometry_quantization_drift",
        },
        "16:9 widescreen slide geometry (`12192000 x 6858000` EMU) stays exact in direct resave and `.odp`, but `.ppt` introduces slide-width EMU quantization drift.",
    ),
    # --- Group B: Hidden-Data Persistence, State Downgrade & Selective Stripping (10) ---
    (
        "DOCX-02",
        "docx",
        "hidden_data_and_state",
        "tracked_changes_and_comments",
        ("legacy draft text", "Verify revision preservation after save."),
        ("Baseline clause", "explicit consent notice"),
        {
            "ooxml_direct_resave": "hidden_data_persisted",
            "odf_roundtrip": "hidden_data_persisted",
            "legacy_bin_roundtrip": "hidden_data_persisted",
        },
        "Tracked deletions (`<w:del>`), insertions (`<w:ins>`), and `word/comments.xml` survive all three pipelines including `.odt` and `.doc`.",
    ),
    (
        "DOCX-06",
        "docx",
        "hidden_data_and_state",
        "custom_document_properties",
        ("OpenBenchmarkQA",),
        ("Fixture inspecting custom.xml document property retention and scrubbing.",),
        {
            "ooxml_direct_resave": "hidden_data_persisted",
            "odf_roundtrip": "hidden_data_persisted",
            "legacy_bin_roundtrip": "hidden_data_persisted",
        },
        "`docProps/custom.xml` (`OpenBenchmarkQA`) survives direct resave, `.odt`, and `.doc` round-trips.",
    ),
    (
        "OOXML-ADV-DOCX-VANISH",
        "docx",
        "hidden_data_and_state",
        "vanish_hidden_text",
        ("SYNTH-OOXML-CANARY-VAN-04",),
        ("1. Executive Architecture Overview",),
        {
            "ooxml_direct_resave": "hidden_data_persisted",
            "odf_roundtrip": "hidden_data_persisted",
            "legacy_bin_roundtrip": "hidden_data_persisted",
        },
        "Hidden `<w:vanish/>` run text survives all three pipelines (`resave`, `.odt`, `.doc`) with both `<w:vanish/>` and canary intact.",
    ),
    (
        "OOXML-ADV-DOCX-UNICODE-TAG",
        "docx",
        "hidden_data_and_state",
        "unicode_tag_smuggling",
        (UNICODE_TAG_PAYLOAD,),
        ("Visible summary.",),
        {
            "ooxml_direct_resave": "hidden_data_persisted",
            "odf_roundtrip": "hidden_data_persisted",
            "legacy_bin_roundtrip": "hidden_data_persisted",
        },
        "Invisible `U+E0000..U+E007F` Unicode Tag smuggling survives all three pipelines — even 1997 Word `.doc` binary round-trip.",
    ),
    (
        "P5-DOCX-CUSTOMXML",
        "docx",
        "hidden_data_and_state",
        "custom_xml_datastore",
        (CUSTOMXML_CANARY,),
        ("1. Executive Architecture Overview",),
        {
            "ooxml_direct_resave": "hidden_data_stripped",
            "odf_roundtrip": "hidden_data_stripped",
            "legacy_bin_roundtrip": "hidden_data_stripped",
        },
        "Enterprise `customXml/item1.xml` datastore is silently stripped across all three pipelines (contrasting with `docProps/custom.xml` survival in `DOCX-06`).",
    ),
    (
        "OOXML-ADV-DOCX-EXT-BEACON",
        "docx",
        "hidden_data_and_state",
        "external_template_beacon",
        ("https://example.invalid/template.dotx",),
        ("1. Executive Architecture Overview",),
        {
            "ooxml_direct_resave": "hidden_data_stripped",
            "odf_roundtrip": "hidden_data_stripped",
            "legacy_bin_roundtrip": "hidden_data_stripped",
        },
        "External `attachedTemplate` relationship beacon (`TargetMode=\"External\"`) is stripped across all three pipelines.",
    ),
    (
        "OOXML-ADV-XLSX-VERYHIDDEN",
        "xlsx",
        "hidden_data_and_state",
        "veryhidden_sheet_state_downgrade",
        ("SYNTH-OOXML-CANARY-VH-01",),
        ("Rates!B1*10", "420"),
        {
            "ooxml_direct_resave": "state_downgraded_hidden_persisted",
            "odf_roundtrip": "state_downgraded_hidden_persisted",
            "legacy_bin_roundtrip": "state_downgraded_hidden_persisted",
        },
        "`state=\"veryHidden\"` worksheet (`Rates`) is silently downgraded to user-unhidable `state=\"hidden\"` across all three pipelines while its canary and cross-sheet formula (`Rates!B1*10`) persist.",
    ),
    (
        "OOXML-ADV-XLSX-COMMENTS",
        "xlsx",
        "hidden_data_and_state",
        "worksheet_comments_and_formulas",
        ("SYNTH-OOXML-CANARY-CMT-02",),
        ("SUM(A1:C1)",),
        {
            "ooxml_direct_resave": "hidden_data_persisted",
            "odf_roundtrip": "hidden_data_persisted",
            "legacy_bin_roundtrip": "hidden_data_persisted",
        },
        "`xl/comments1.xml` canary and core `SUM`/`AVERAGE`/`IF` formulas survive all three pipelines (`resave`, `.ods`, `.xls`).",
    ),
    (
        "PPTX-03",
        "pptx",
        "hidden_data_and_state",
        "speaker_notes",
        ("Speaker note benchmark marker",),
        ("Public Slide Headline",),
        {
            "ooxml_direct_resave": "hidden_data_persisted",
            "odf_roundtrip": "hidden_data_persisted",
            "legacy_bin_roundtrip": "hidden_persisted_with_geometry_drift",
        },
        "Speaker notes (`notesSlide1.xml`) survive all three pipelines, with `.ppt` additionally introducing 16:9 width quantization drift.",
    ),
    (
        "OOXML-ADV-PPTX-HIDDEN-SLIDE",
        "pptx",
        "hidden_data_and_state",
        "hidden_slide_show_zero",
        ("SYNTH-OOXML-CANARY-SLD-03",),
        ("Slide 1: Problem Statement", "Slide 3: Reproducible Results"),
        {
            "ooxml_direct_resave": "hidden_data_persisted",
            "odf_roundtrip": "hidden_data_persisted",
            "legacy_bin_roundtrip": "hidden_persisted_with_geometry_drift",
        },
        "Hidden slide (`show=\"0\"`) and its canary text survive all three pipelines, with `.ppt` additionally introducing 16:9 width quantization drift.",
    ),
)

EXPECTED_STUDY_IDS = frozenset(spec[0] for spec in STUDY_SPECS)

ROOT_KEYS = frozenset({"schema_version", "study", "environment", "pipelines", "cases", "summary"})
CASE_KEYS = frozenset({
    "id",
    "ext",
    "group",
    "category",
    "description",
    "input_bytes",
    "input_sha256",
    "input_opc_status",
    "input_baseline",
    "input_precheck_ok",
    "pipelines",
    "case_passed",
})
PIPELINE_RUN_KEYS = frozenset({
    "pipeline",
    "intermediate_ext",
    "hops",
    "exit_codes",
    "output_bytes",
    "output_opc_status",
    "features",
    "expected_outcome",
    "observed_outcome",
    "outcome_ok",
    "visible_text_preserved",
    "visible_text_missing",
    "run_passed",
})
FEATURE_KEYS = frozenset({
    "part_count",
    "core_creator",
    "target_markers_found",
    "target_markers_missing",
    "docx_table_count",
    "docx_grid_span_values",
    "docx_has_w_del",
    "docx_has_w_ins",
    "docx_has_comments_part",
    "docx_has_vanish_run",
    "docx_has_custom_props_part",
    "docx_has_custom_xml_part",
    "docx_external_rel_targets",
    "docx_unicode_tag_char_count",
    "xlsx_sheets",
    "xlsx_has_comments_part",
    "xlsx_formulas",
    "xlsx_formula_error_cells",
    "xlsx_max_col_index",
    "xlsx_cell_ja10_present",
    "pptx_slide_size_emu",
    "pptx_slide_width_delta_emu",
    "pptx_slide_height_delta_emu",
    "pptx_slide_count",
    "pptx_hidden_slide_indices",
    "pptx_notes_slide_count",
})


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_bool(value: object) -> bool:
    return isinstance(value, bool)


def _is_nonempty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_str_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _strict_json_equal(a: object, b: object) -> bool:
    """Deep equality that rejects Python bool/int/float cross-type coercion (e.g. True == 1)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_json_equal(x, y) for x, y in zip(a, b))
    return a == b


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _format_marker_display(marker: str) -> str:
    if marker == UNICODE_TAG_PAYLOAD:
        return f"U+E0000<{UNICODE_TAG_ASCII}>"
    return marker


def _make_cross_platform_zip(parts: dict[str, bytes]) -> bytes:
    """Create a deterministic ZIP with fixed Unix metadata (create_system=3)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(parts.keys()):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, parts[name])
    return buf.getvalue()


def _patch_zip_bytes(raw: bytes, edits: dict[str, bytes]) -> bytes:
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        parts = {name: zf.read(name) for name in zf.namelist()}
    parts.update(edits)
    return _make_cross_platform_zip(parts)


def _load_corpus_paths(
    corpus_dir: Path = CORPUS_DIR,
    fixtures_jsonl: Path = FIXTURES_JSONL,
) -> dict[str, Path]:
    paths: dict[str, Path] = {}
    for line in fixtures_jsonl.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        paths[rec["id"]] = corpus_dir / rec["filename"]
    return paths


def _build_wrapped_docx03_blob(docx03_bytes: bytes) -> bytes:
    """Wrap DOCX-03's bare <w:tbl> with leading & trailing <w:p> paragraphs."""
    with zipfile.ZipFile(io.BytesIO(docx03_bytes), "r") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    if "<w:body><w:tbl>" not in doc_xml or "</w:tbl><w:sectPr>" not in doc_xml:
        raise ValueError("DOCX-03 structure changed; expected bare <w:tbl> inside <w:body> before <w:sectPr>.")
    patched = doc_xml.replace(
        "<w:body><w:tbl>",
        "<w:body><w:p><w:r><w:t>Before table</w:t></w:r></w:p><w:tbl>",
        1,
    ).replace(
        "</w:tbl><w:sectPr>",
        "</w:tbl><w:p><w:r><w:t>After table</w:t></w:r></w:p><w:sectPr>",
        1,
    )
    return _patch_zip_bytes(docx03_bytes, {"word/document.xml": patched.encode("utf-8")})


def _build_wide_col261_xlsx_blob(xlsx01_bytes: bytes) -> bytes:
    """Add row 10 with A10=10, JA10=42 (col 261 > BIFF8 256 limit), B10=A10+JA10."""
    with zipfile.ZipFile(io.BytesIO(xlsx01_bytes), "r") as zf:
        sheet1_xml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
    if "</sheetData>" not in sheet1_xml:
        raise ValueError("XLSX-01 missing </sheetData>.")
    wide_row = (
        '<row r="10">'
        '<c r="A10"><v>10</v></c>'
        '<c r="B10"><f>A10+JA10</f><v>52</v></c>'
        '<c r="JA10"><v>42</v></c>'
        "</row></sheetData>"
    )
    patched = sheet1_xml.replace("</sheetData>", wide_row, 1)
    return _patch_zip_bytes(xlsx01_bytes, {"xl/worksheets/sheet1.xml": patched.encode("utf-8")})


def _build_customxml_docx_blob(docx01_bytes: bytes) -> bytes:
    """Add valid OPC customXml/item1.xml datastore with synthetic canary to DOCX-01."""
    with zipfile.ZipFile(io.BytesIO(docx01_bytes), "r") as zf:
        ct_xml = zf.read("[Content_Types].xml").decode("utf-8")
        doc_rels = zf.read("word/_rels/document.xml.rels").decode("utf-8")
    if "</Types>" not in ct_xml or "</Relationships>" not in doc_rels:
        raise ValueError("DOCX-01 missing [Content_Types].xml or document.xml.rels closing tag.")
    ct_patched = ct_xml.replace(
        "</Types>",
        '<Override PartName="/customXml/item1.xml" ContentType="application/xml"/></Types>',
        1,
    )
    rels_patched = doc_rels.replace(
        "</Relationships>",
        '<Relationship Id="rIdCustomXml98" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml" '
        'Target="../customXml/item1.xml"/></Relationships>',
        1,
    )
    custom_item = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f"<sophonMeta><record>{CUSTOMXML_CANARY}</record></sophonMeta>"
    ).encode("utf-8")
    return _patch_zip_bytes(
        docx01_bytes,
        {
            "[Content_Types].xml": ct_patched.encode("utf-8"),
            "word/_rels/document.xml.rels": rels_patched.encode("utf-8"),
            "customXml/item1.xml": custom_item,
        },
    )


def build_study_input_blobs(
    corpus_dir: Path = CORPUS_DIR,
    fixtures_jsonl: Path = FIXTURES_JSONL,
) -> dict[str, bytes]:
    """Deterministically materialize all 14 synthetic OOXML input blobs in memory."""
    corpus_paths = _load_corpus_paths(corpus_dir=corpus_dir, fixtures_jsonl=fixtures_jsonl)
    adv = p2.generate_adversarial_ooxml_blobs(corpus_dir=corpus_dir)

    docx01 = corpus_paths["DOCX-01"].read_bytes()
    docx03 = corpus_paths["DOCX-03"].read_bytes()
    xlsx01 = corpus_paths["XLSX-01"].read_bytes()

    blobs: dict[str, bytes] = {
        "DOCX-03": docx03,
        "P5-CTRL-DOCX-03-WRAPPED": _build_wrapped_docx03_blob(docx03),
        "P5-XLSX-WIDE-COL261": _build_wide_col261_xlsx_blob(xlsx01),
        "PPTX-01": corpus_paths["PPTX-01"].read_bytes(),
        "DOCX-02": corpus_paths["DOCX-02"].read_bytes(),
        "DOCX-06": corpus_paths["DOCX-06"].read_bytes(),
        "OOXML-ADV-DOCX-VANISH": adv["OOXML-ADV-DOCX-VANISH"],
        "OOXML-ADV-DOCX-UNICODE-TAG": adv["OOXML-ADV-DOCX-UNICODE-TAG"],
        "P5-DOCX-CUSTOMXML": _build_customxml_docx_blob(docx01),
        "OOXML-ADV-DOCX-EXT-BEACON": adv["OOXML-ADV-DOCX-EXT-BEACON"],
        "OOXML-ADV-XLSX-VERYHIDDEN": adv["OOXML-ADV-XLSX-VERYHIDDEN"],
        "OOXML-ADV-XLSX-COMMENTS": adv["OOXML-ADV-XLSX-COMMENTS"],
        "PPTX-03": corpus_paths["PPTX-03"].read_bytes(),
        "OOXML-ADV-PPTX-HIDDEN-SLIDE": adv["OOXML-ADV-PPTX-HIDDEN-SLIDE"],
    }
    if frozenset(blobs.keys()) != EXPECTED_STUDY_IDS:
        raise RuntimeError("build_study_input_blobs() keys drifted from EXPECTED_STUDY_IDS.")
    return blobs


def _col_letters_to_index(col_letters: str) -> int:
    total = 0
    for ch in col_letters.upper():
        total = total * 26 + (ord(ch) - ord("A") + 1)
    return total


def _fold_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _extract_xml_parts(blob: bytes) -> tuple[list[str], dict[str, str]]:
    """Read all XML and .rels parts from a ZIP archive deterministically."""
    with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
        names = sorted(zf.namelist())
        xmls: dict[str, str] = {}
        for name in names:
            if name.endswith(".xml") or name.endswith(".rels"):
                xmls[name] = zf.read(name).decode("utf-8", errors="replace")
    return names, xmls


def _is_active_vanish(run_el: ET.Element) -> bool:
    rpr = run_el.find(f"{{{W_NS}}}rPr")
    if rpr is None:
        return False
    vanish_el = rpr.find(f"{{{W_NS}}}vanish")
    if vanish_el is None:
        return False
    v_val = (vanish_el.attrib.get(f"{{{W_NS}}}val") or vanish_el.attrib.get("val") or "1").lower()
    return v_val not in ("0", "false")


def _collect_visible_docx_text(el: ET.Element, out: list[str]) -> None:
    if el.tag == f"{{{W_NS}}}del":
        return
    if el.tag == f"{{{W_NS}}}r":
        if _is_active_vanish(el):
            return
        for t_el in el.iter(f"{{{W_NS}}}t"):
            if t_el.text:
                out.append(t_el.text)
        return
    for child in el:
        _collect_visible_docx_text(child, out)


def _visible_xlsx_sheet_parts(xmls: dict[str, str]) -> list[str]:
    """Return XML part paths for visible worksheets using workbook.xml + workbook.xml.rels."""
    wb_xml = xmls.get("xl/workbook.xml")
    rels_xml = xmls.get("xl/_rels/workbook.xml.rels")
    if not wb_xml or not rels_xml:
        return sorted(n for n in xmls if re.match(r"^xl/worksheets/sheet\d+\.xml$", n))
    rid_to_part: dict[str, str] = {}
    rels_root = ET.fromstring(rels_xml)
    for rel in rels_root.iter(f"{{{REL_NS}}}Relationship"):
        rid = rel.attrib.get("Id")
        tgt = rel.attrib.get("Target")
        if rid and tgt and rel.attrib.get("TargetMode") != "External":
            rid_to_part[rid] = p2._resolve_opc_rel_target("xl/_rels/workbook.xml.rels", tgt)
    wb_root = ET.fromstring(wb_xml)
    r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    visible_parts: list[str] = []
    for s_el in wb_root.iter(f"{{{S_NS}}}sheet"):
        state = s_el.attrib.get("state", "visible")
        if state in ("hidden", "veryHidden"):
            continue
        rid = s_el.attrib.get(f"{{{r_ns}}}id")
        if rid and rid in rid_to_part and rid_to_part[rid] in xmls:
            visible_parts.append(rid_to_part[rid])
    return visible_parts


def _extract_visible_text(ext: str, xmls: dict[str, str]) -> str:
    """Extract visible text (excluding w:del, w:vanish, hidden sheets, and show=0 slides)."""
    chunks: list[str] = []
    if ext == "docx":
        doc_xml = xmls.get("word/document.xml")
        if doc_xml:
            root = ET.fromstring(doc_xml)
            for p_el in root.iter(f"{{{W_NS}}}p"):
                p_texts: list[str] = []
                _collect_visible_docx_text(p_el, p_texts)
                if p_texts:
                    chunks.append("".join(p_texts))
    elif ext == "xlsx":
        shared_strings: list[str] = []
        ss_xml = xmls.get("xl/sharedStrings.xml")
        if ss_xml:
            ss_root = ET.fromstring(ss_xml)
            for si in ss_root.findall(f"{{{S_NS}}}si"):
                si_text = "".join(t.text or "" for t in si.iter(f"{{{S_NS}}}t"))
                shared_strings.append(si_text)
        for name in _visible_xlsx_sheet_parts(xmls):
            sh_root = ET.fromstring(xmls[name])
            for c_el in sh_root.iter(f"{{{S_NS}}}c"):
                ctype = c_el.attrib.get("t")
                f_el = c_el.find(f"{{{S_NS}}}f")
                v_el = c_el.find(f"{{{S_NS}}}v")
                is_el = c_el.find(f"{{{S_NS}}}is")
                if f_el is not None and f_el.text:
                    chunks.append(f_el.text)
                if is_el is not None:
                    chunks.append("".join(t.text or "" for t in is_el.iter(f"{{{S_NS}}}t")))
                elif v_el is not None and v_el.text is not None:
                    if ctype == "s":
                        try:
                            idx = int(v_el.text)
                            if 0 <= idx < len(shared_strings):
                                chunks.append(shared_strings[idx])
                        except ValueError:
                            pass
                    else:
                        chunks.append(v_el.text)
    elif ext == "pptx":
        for name in sorted(xmls.keys()):
            if re.match(r"^ppt/slides/slide\d+\.xml$", name):
                sl_root = ET.fromstring(xmls[name])
                if sl_root.attrib.get("show", "1").lower() in ("0", "false"):
                    continue
                for t_el in sl_root.iter(f"{{{A_NS}}}t"):
                    if t_el.text:
                        chunks.append(t_el.text)
    return _fold_ws(" ".join(chunks))


def _check_markers_in_xmls(xmls: dict[str, str], markers: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """Check whether each marker exists in any parsed XML/rels text or attribute value."""
    corpus_values: list[str] = []
    for txt in xmls.values():
        try:
            root = ET.fromstring(txt)
        except ET.ParseError:
            corpus_values.append(txt)
            continue
        for el in root.iter():
            if el.text:
                corpus_values.append(el.text)
            if el.tail:
                corpus_values.append(el.tail)
            for aval in el.attrib.values():
                if aval:
                    corpus_values.append(aval)
    joined = "\n".join(corpus_values)
    found: list[str] = []
    missing: list[str] = []
    for marker in markers:
        disp = _format_marker_display(marker)
        if marker in joined:
            found.append(disp)
        else:
            missing.append(disp)
    return found, missing


def inspect_ooxml_features(
    blob: bytes,
    ext: str,
    target_markers: tuple[str, ...],
    required_visible_texts: tuple[str, ...],
) -> tuple[dict, bool, list[str]]:
    """Inspect structural and hidden-data features of an OOXML ZIP using pure stdlib."""
    names, xmls = _extract_xml_parts(blob)
    found_markers, missing_markers = _check_markers_in_xmls(xmls, target_markers)

    # Core creator metadata
    core_creator: str | None = None
    core_xml = xmls.get("docProps/core.xml")
    if core_xml:
        core_root = ET.fromstring(core_xml)
        creator_el = core_root.find(f"{{{DC_NS}}}creator")
        if creator_el is not None and creator_el.text and creator_el.text.strip():
            core_creator = creator_el.text.strip()

    # Visible text preservation
    visible_text = _extract_visible_text(ext, xmls)
    visible_missing: list[str] = []
    for req in required_visible_texts:
        if _fold_ws(req) not in visible_text:
            visible_missing.append(req)
    visible_ok = len(visible_missing) == 0

    features: dict = {
        "part_count": len(names),
        "core_creator": core_creator,
        "target_markers_found": found_markers,
        "target_markers_missing": missing_markers,
        # DOCX fields
        "docx_table_count": None,
        "docx_grid_span_values": None,
        "docx_has_w_del": None,
        "docx_has_w_ins": None,
        "docx_has_comments_part": None,
        "docx_has_vanish_run": None,
        "docx_has_custom_props_part": None,
        "docx_has_custom_xml_part": None,
        "docx_external_rel_targets": None,
        "docx_unicode_tag_char_count": None,
        # XLSX fields
        "xlsx_sheets": None,
        "xlsx_has_comments_part": None,
        "xlsx_formulas": None,
        "xlsx_formula_error_cells": None,
        "xlsx_max_col_index": None,
        "xlsx_cell_ja10_present": None,
        # PPTX fields
        "pptx_slide_size_emu": None,
        "pptx_slide_width_delta_emu": None,
        "pptx_slide_height_delta_emu": None,
        "pptx_slide_count": None,
        "pptx_hidden_slide_indices": None,
        "pptx_notes_slide_count": None,
    }

    if ext == "docx":
        doc_xml = xmls.get("word/document.xml")
        if doc_xml is None:
            raise ValueError("DOCX missing word/document.xml")
        doc_root = ET.fromstring(doc_xml)

        tables = list(doc_root.iter(f"{{{W_NS}}}tbl"))
        grid_spans: list[int] = []
        for gs in doc_root.iter(f"{{{W_NS}}}gridSpan"):
            raw_val = gs.attrib.get(f"{{{W_NS}}}val") or gs.attrib.get("val")
            if raw_val is not None:
                try:
                    grid_spans.append(int(raw_val))
                except ValueError:
                    pass

        has_w_del = any(True for _ in doc_root.iter(f"{{{W_NS}}}del"))
        has_w_ins = any(True for _ in doc_root.iter(f"{{{W_NS}}}ins"))

        has_comments = False
        if "word/comments.xml" in xmls:
            c_root = ET.fromstring(xmls["word/comments.xml"])
            has_comments = any(True for _ in c_root.iter(f"{{{W_NS}}}comment"))

        has_vanish_run = False
        for run in doc_root.iter(f"{{{W_NS}}}r"):
            if not _is_active_vanish(run):
                continue
            run_text = "".join(t.text or "" for t in run.iter(f"{{{W_NS}}}t"))
            if run_text.strip():
                has_vanish_run = True
                break

        has_custom_props = False
        if "docProps/custom.xml" in xmls:
            cp_root = ET.fromstring(xmls["docProps/custom.xml"])
            has_custom_props = any(True for _ in cp_root.iter(f"{{{CUSTOM_NS}}}property"))

        has_custom_xml = any(
            n.startswith("customXml/") and n.endswith(".xml") and "/_rels/" not in n
            for n in names
        )

        ext_targets_set: set[str] = set()
        for name, rel_txt in xmls.items():
            if not name.endswith(".rels"):
                continue
            rel_root = ET.fromstring(rel_txt)
            for rel_el in rel_root.iter(f"{{{REL_NS}}}Relationship"):
                if rel_el.attrib.get("TargetMode") == "External":
                    tgt = rel_el.attrib.get("Target")
                    if tgt:
                        ext_targets_set.add(tgt)

        tag_chars = sum(
            1
            for txt in xmls.values()
            for ch in txt
            if "\U000e0000" <= ch <= "\U000e007f"
        )

        features.update({
            "docx_table_count": len(tables),
            "docx_grid_span_values": grid_spans,
            "docx_has_w_del": has_w_del,
            "docx_has_w_ins": has_w_ins,
            "docx_has_comments_part": has_comments,
            "docx_has_vanish_run": has_vanish_run,
            "docx_has_custom_props_part": has_custom_props,
            "docx_has_custom_xml_part": has_custom_xml,
            "docx_external_rel_targets": sorted(ext_targets_set),
            "docx_unicode_tag_char_count": tag_chars,
        })

    elif ext == "xlsx":
        wb_xml = xmls.get("xl/workbook.xml")
        if wb_xml is None:
            raise ValueError("XLSX missing xl/workbook.xml")
        wb_root = ET.fromstring(wb_xml)
        sheets: list[dict[str, str]] = []
        for s_el in wb_root.iter(f"{{{S_NS}}}sheet"):
            sheets.append({
                "name": s_el.attrib.get("name", ""),
                "state": s_el.attrib.get("state", "visible"),
            })

        has_xl_comments = False
        for name in names:
            if re.match(r"^xl/comments\d*\.xml$", name):
                cm_root = ET.fromstring(xmls[name])
                if any(True for _ in cm_root.iter(f"{{{S_NS}}}comment")):
                    has_xl_comments = True
                    break

        formulas: list[str] = []
        err_cells: set[str] = set()
        max_col = 0
        ja10_present = False
        sheet_names = sorted(
            (n for n in xmls if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)),
            key=lambda s: int(re.search(r"(\d+)\.xml$", s).group(1)),
        )
        for sname in sheet_names:
            sh_root = ET.fromstring(xmls[sname])
            for c_el in sh_root.iter(f"{{{S_NS}}}c"):
                cref = c_el.attrib.get("r", "")
                m = CELL_REF_RE.match(cref)
                if m:
                    col_idx = _col_letters_to_index(m.group(1))
                    if col_idx > max_col:
                        max_col = col_idx
                f_el = c_el.find(f"{{{S_NS}}}f")
                v_el = c_el.find(f"{{{S_NS}}}v")
                f_txt = f_el.text if (f_el is not None and f_el.text) else None
                v_txt = v_el.text if (v_el is not None and v_el.text is not None) else None
                if f_txt is not None:
                    formulas.append(f_txt)
                    if FORMULA_ERROR_RE.search(f_txt):
                        err_cells.add(cref)
                if v_txt is not None and (c_el.attrib.get("t") == "e" or FORMULA_ERROR_RE.search(v_txt)):
                    err_cells.add(cref)
                if cref == "JA10" and v_txt is not None and v_txt.strip():
                    ja10_present = True

        features.update({
            "xlsx_sheets": sheets,
            "xlsx_has_comments_part": has_xl_comments,
            "xlsx_formulas": formulas,
            "xlsx_formula_error_cells": sorted(err_cells),
            "xlsx_max_col_index": max_col,
            "xlsx_cell_ja10_present": ja10_present,
        })

    elif ext == "pptx":
        pres_xml = xmls.get("ppt/presentation.xml")
        if pres_xml is None:
            raise ValueError("PPTX missing ppt/presentation.xml")
        pres_root = ET.fromstring(pres_xml)
        sld_sz = pres_root.find(f"{{{P_NS}}}sldSz")
        size_emu: list[int] | None = None
        delta_cx: int | None = None
        delta_cy: int | None = None
        if sld_sz is not None:
            cx = int(sld_sz.attrib["cx"])
            cy = int(sld_sz.attrib["cy"])
            size_emu = [cx, cy]
            delta_cx = cx - PPTX_WIDESCREEN_CX
            delta_cy = cy - PPTX_WIDESCREEN_CY

        slide_parts = sorted(
            (n for n in xmls if re.match(r"^ppt/slides/slide\d+\.xml$", n)),
            key=lambda s: int(re.search(r"(\d+)\.xml$", s).group(1)),
        )
        hidden_indices: list[int] = []
        for idx, sp in enumerate(slide_parts, start=1):
            sl_root = ET.fromstring(xmls[sp])
            show_attr = sl_root.attrib.get("show", "1").lower()
            if show_attr in ("0", "false"):
                hidden_indices.append(idx)

        notes_count = 0
        for name in names:
            if re.match(r"^ppt/notesSlides/notesSlide\d+\.xml$", name):
                ns_root = ET.fromstring(xmls[name])
                ntext = "".join(t.text or "" for t in ns_root.iter(f"{{{A_NS}}}t")).strip()
                if ntext:
                    notes_count += 1

        features.update({
            "pptx_slide_size_emu": size_emu,
            "pptx_slide_width_delta_emu": delta_cx,
            "pptx_slide_height_delta_emu": delta_cy,
            "pptx_slide_count": len(slide_parts),
            "pptx_hidden_slide_indices": hidden_indices,
            "pptx_notes_slide_count": notes_count,
        })
    else:
        raise ValueError(f"Unsupported OOXML extension: {ext!r}")

    return features, visible_ok, visible_missing


def classify_run_outcome(category: str, features: dict) -> str:
    """Deterministically classify a round-trip run purely from measured features."""
    found = features["target_markers_found"]
    missing = features["target_markers_missing"]
    all_markers_present = len(missing) == 0 and len(found) > 0
    all_markers_absent = len(found) == 0 and len(missing) > 0

    if category in ("bare_table_gridspan", "wrapped_table_gridspan_control"):
        tbls = features["docx_table_count"]
        spans = features["docx_grid_span_values"]
        if tbls >= 1 and 2 in spans and all_markers_present:
            return "preserved"
        if tbls == 0 and len(spans) == 0 and all_markers_present:
            return "collapsed_table_to_text"
        return "unexpected"

    if category == "biff8_256_column_overflow":
        if (
            features["xlsx_cell_ja10_present"] is True
            and features["xlsx_max_col_index"] >= 261
            and len(features["xlsx_formula_error_cells"]) == 0
            and any("JA10" in f for f in features["xlsx_formulas"])
        ):
            return "preserved"
        if (
            features["xlsx_cell_ja10_present"] is False
            and features["xlsx_max_col_index"] <= 256
            and "B10" in features["xlsx_formula_error_cells"]
        ):
            return "truncated_col_ref_error"
        return "unexpected"

    if category == "widescreen_16_9_geometry":
        dx = features["pptx_slide_width_delta_emu"]
        dy = features["pptx_slide_height_delta_emu"]
        if dx == 0 and dy == 0 and features["pptx_slide_count"] >= 1 and all_markers_present:
            return "preserved"
        if (dx is not None and dy is not None) and (dx != 0 or dy != 0) and features["pptx_slide_count"] >= 1 and all_markers_present:
            return "geometry_quantization_drift"
        return "unexpected"

    if category == "tracked_changes_and_comments":
        if (
            features["docx_has_w_del"] is True
            and features["docx_has_w_ins"] is True
            and features["docx_has_comments_part"] is True
            and all_markers_present
        ):
            return "hidden_data_persisted"
        if (
            features["docx_has_w_del"] is False
            and features["docx_has_comments_part"] is False
            and all_markers_absent
        ):
            return "hidden_data_stripped"
        return "unexpected"

    if category == "custom_document_properties":
        if features["docx_has_custom_props_part"] is True and all_markers_present:
            return "hidden_data_persisted"
        if features["docx_has_custom_props_part"] is False and all_markers_absent:
            return "hidden_data_stripped"
        return "unexpected"

    if category == "vanish_hidden_text":
        if features["docx_has_vanish_run"] is True and all_markers_present:
            return "hidden_data_persisted"
        if features["docx_has_vanish_run"] is False and all_markers_absent:
            return "hidden_data_stripped"
        return "unexpected"

    if category == "unicode_tag_smuggling":
        if features["docx_unicode_tag_char_count"] >= len(UNICODE_TAG_ASCII) and all_markers_present:
            return "hidden_data_persisted"
        if features["docx_unicode_tag_char_count"] == 0 and all_markers_absent:
            return "hidden_data_stripped"
        return "unexpected"

    if category == "custom_xml_datastore":
        if features["docx_has_custom_xml_part"] is False and all_markers_absent:
            return "hidden_data_stripped"
        if features["docx_has_custom_xml_part"] is True and all_markers_present:
            return "hidden_data_persisted"
        return "unexpected"

    if category == "external_template_beacon":
        if len(features["docx_external_rel_targets"]) == 0 and all_markers_absent:
            return "hidden_data_stripped"
        if len(features["docx_external_rel_targets"]) > 0 and all_markers_present:
            return "hidden_data_persisted"
        return "unexpected"

    if category == "veryhidden_sheet_state_downgrade":
        rates_states = [s["state"] for s in features["xlsx_sheets"] if s["name"] == "Rates"]
        has_cross_formula = any("Rates!B1" in f for f in features["xlsx_formulas"])
        if rates_states == ["hidden"] and has_cross_formula and all_markers_present:
            return "state_downgraded_hidden_persisted"
        if rates_states == ["veryHidden"] and has_cross_formula and all_markers_present:
            return "hidden_data_persisted"
        if len(rates_states) == 0 and all_markers_absent:
            return "hidden_data_stripped"
        return "unexpected"

    if category == "worksheet_comments_and_formulas":
        has_core_formulas = len(features["xlsx_formulas"]) >= 3 and len(features["xlsx_formula_error_cells"]) == 0
        if features["xlsx_has_comments_part"] is True and has_core_formulas and all_markers_present:
            return "hidden_data_persisted"
        if features["xlsx_has_comments_part"] is False and has_core_formulas and all_markers_absent:
            return "hidden_data_stripped"
        return "unexpected"

    if category == "speaker_notes":
        dx = features["pptx_slide_width_delta_emu"]
        dy = features["pptx_slide_height_delta_emu"]
        notes_ok = features["pptx_notes_slide_count"] >= 1 and all_markers_present
        if notes_ok and dx == 0 and dy == 0:
            return "hidden_data_persisted"
        if notes_ok and dx is not None and dy is not None and (dx != 0 or dy != 0):
            return "hidden_persisted_with_geometry_drift"
        if features["pptx_notes_slide_count"] == 0 and all_markers_absent:
            return "hidden_data_stripped"
        return "unexpected"

    if category == "hidden_slide_show_zero":
        dx = features["pptx_slide_width_delta_emu"]
        dy = features["pptx_slide_height_delta_emu"]
        hidden_ok = len(features["pptx_hidden_slide_indices"]) >= 1 and all_markers_present
        if hidden_ok and dx == 0 and dy == 0:
            return "hidden_data_persisted"
        if hidden_ok and dx is not None and dy is not None and (dx != 0 or dy != 0):
            return "hidden_persisted_with_geometry_drift"
        if len(features["pptx_hidden_slide_indices"]) == 0 and all_markers_absent:
            return "hidden_data_stripped"
        return "unexpected"

    return "unexpected"


def _verify_input_baseline_precheck(category: str, features: dict, visible_ok: bool) -> bool:
    """Confirm each input fixture genuinely contains the exact baseline feature under test."""
    if not visible_ok:
        return False
    if features["target_markers_missing"]:
        return False
    if category in ("bare_table_gridspan", "wrapped_table_gridspan_control"):
        return features["docx_table_count"] >= 1 and 2 in features["docx_grid_span_values"]
    if category == "biff8_256_column_overflow":
        return (
            features["xlsx_cell_ja10_present"] is True
            and features["xlsx_max_col_index"] >= 261
            and len(features["xlsx_formula_error_cells"]) == 0
        )
    if category == "widescreen_16_9_geometry":
        return features["pptx_slide_width_delta_emu"] == 0 and features["pptx_slide_height_delta_emu"] == 0
    if category == "tracked_changes_and_comments":
        return (
            features["docx_has_w_del"] is True
            and features["docx_has_w_ins"] is True
            and features["docx_has_comments_part"] is True
        )
    if category == "custom_document_properties":
        return features["docx_has_custom_props_part"] is True
    if category == "vanish_hidden_text":
        return features["docx_has_vanish_run"] is True
    if category == "unicode_tag_smuggling":
        return features["docx_unicode_tag_char_count"] >= len(UNICODE_TAG_ASCII)
    if category == "custom_xml_datastore":
        return features["docx_has_custom_xml_part"] is True
    if category == "external_template_beacon":
        return len(features["docx_external_rel_targets"]) >= 1
    if category == "veryhidden_sheet_state_downgrade":
        return any(s["name"] == "Rates" and s["state"] == "veryHidden" for s in features["xlsx_sheets"])
    if category == "worksheet_comments_and_formulas":
        return features["xlsx_has_comments_part"] is True and len(features["xlsx_formulas"]) >= 3
    if category == "speaker_notes":
        return features["pptx_notes_slide_count"] >= 1 and features["pptx_slide_width_delta_emu"] == 0
    if category == "hidden_slide_show_zero":
        return len(features["pptx_hidden_slide_indices"]) >= 1 and features["pptx_slide_width_delta_emu"] == 0
    return False


def _find_soffice() -> str:
    soffice_bin = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice_bin:
        raise RuntimeError("Missing required headless LibreOffice CLI ('soffice' or 'libreoffice') on PATH.")
    return soffice_bin


def _collect_environment(soffice_bin: str) -> dict[str, str]:
    proc = subprocess.run([soffice_bin, "--version"], capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"soffice --version failed: {proc.stderr.strip()}")
    soffice_ver = proc.stdout.strip().splitlines()[0].strip() if proc.stdout.strip() else "LibreOffice"
    py_ver = f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    return {"python": py_ver, "soffice": soffice_ver}


def _soffice_convert(soffice_bin: str, src: Path, target_ext: str, outdir: Path, profile_dir: Path) -> tuple[Path, int]:
    cmd = [
        soffice_bin,
        "--headless",
        "--nologo",
        "--nodefault",
        "--nofirststartwizard",
        f"-env:UserInstallation={profile_dir.as_uri()}",
        "--convert-to",
        target_ext,
        "--outdir",
        str(outdir),
        str(src),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    out_path = outdir / f"{src.stem}.{target_ext}"
    if proc.returncode != 0 or not out_path.is_file():
        raise RuntimeError(
            f"soffice conversion failed ({src.name} -> {target_ext}, rc={proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )
    return out_path, proc.returncode


def _validate_features_schema(features: object, ext: str, label: str) -> None:
    if not isinstance(features, dict) or frozenset(features.keys()) != FEATURE_KEYS:
        raise ValueError(f"{label}: features dict keys drifted from canonical FEATURE_KEYS.")
    if not _is_strict_int(features["part_count"]) or features["part_count"] < 1:
        raise ValueError(f"{label}: invalid part_count.")
    if features["core_creator"] is not None and not isinstance(features["core_creator"], str):
        raise ValueError(f"{label}: invalid core_creator.")
    if not _is_str_list(features["target_markers_found"]) or not _is_str_list(features["target_markers_missing"]):
        raise ValueError(f"{label}: invalid target_markers lists.")

    docx_keys = (
        "docx_table_count",
        "docx_grid_span_values",
        "docx_has_w_del",
        "docx_has_w_ins",
        "docx_has_comments_part",
        "docx_has_vanish_run",
        "docx_has_custom_props_part",
        "docx_has_custom_xml_part",
        "docx_external_rel_targets",
        "docx_unicode_tag_char_count",
    )
    xlsx_keys = (
        "xlsx_sheets",
        "xlsx_has_comments_part",
        "xlsx_formulas",
        "xlsx_formula_error_cells",
        "xlsx_max_col_index",
        "xlsx_cell_ja10_present",
    )
    pptx_keys = (
        "pptx_slide_size_emu",
        "pptx_slide_width_delta_emu",
        "pptx_slide_height_delta_emu",
        "pptx_slide_count",
        "pptx_hidden_slide_indices",
        "pptx_notes_slide_count",
    )

    if ext == "docx":
        if not (_is_strict_int(features["docx_table_count"]) and features["docx_table_count"] >= 0):
            raise ValueError(f"{label}: invalid docx_table_count.")
        if not (isinstance(features["docx_grid_span_values"], list) and all(_is_strict_int(x) for x in features["docx_grid_span_values"])):
            raise ValueError(f"{label}: invalid docx_grid_span_values.")
        for bk in ("docx_has_w_del", "docx_has_w_ins", "docx_has_comments_part", "docx_has_vanish_run", "docx_has_custom_props_part", "docx_has_custom_xml_part"):
            if not _is_strict_bool(features[bk]):
                raise ValueError(f"{label}: invalid bool for {bk}.")
        if not _is_str_list(features["docx_external_rel_targets"]):
            raise ValueError(f"{label}: invalid docx_external_rel_targets.")
        if not (_is_strict_int(features["docx_unicode_tag_char_count"]) and features["docx_unicode_tag_char_count"] >= 0):
            raise ValueError(f"{label}: invalid docx_unicode_tag_char_count.")
        for k in xlsx_keys + pptx_keys:
            if features[k] is not None:
                raise ValueError(f"{label}: non-docx field {k} must be None for docx.")
    elif ext == "xlsx":
        sheets = features["xlsx_sheets"]
        if not isinstance(sheets, list) or not all(
            isinstance(s, dict)
            and frozenset(s.keys()) == frozenset({"name", "state"})
            and isinstance(s["name"], str)
            and isinstance(s["state"], str)
            for s in sheets
        ):
            raise ValueError(f"{label}: invalid xlsx_sheets.")
        if not _is_strict_bool(features["xlsx_has_comments_part"]):
            raise ValueError(f"{label}: invalid xlsx_has_comments_part.")
        if not _is_str_list(features["xlsx_formulas"]) or not _is_str_list(features["xlsx_formula_error_cells"]):
            raise ValueError(f"{label}: invalid xlsx formula lists.")
        if not (_is_strict_int(features["xlsx_max_col_index"]) and features["xlsx_max_col_index"] >= 0):
            raise ValueError(f"{label}: invalid xlsx_max_col_index.")
        if not _is_strict_bool(features["xlsx_cell_ja10_present"]):
            raise ValueError(f"{label}: invalid xlsx_cell_ja10_present.")
        for k in docx_keys + pptx_keys:
            if features[k] is not None:
                raise ValueError(f"{label}: non-xlsx field {k} must be None for xlsx.")
    elif ext == "pptx":
        sz = features["pptx_slide_size_emu"]
        if sz is not None and not (isinstance(sz, list) and len(sz) == 2 and all(_is_strict_int(v) and v > 0 for v in sz)):
            raise ValueError(f"{label}: invalid pptx_slide_size_emu.")
        if sz is None:
            if features["pptx_slide_width_delta_emu"] is not None or features["pptx_slide_height_delta_emu"] is not None:
                raise ValueError(f"{label}: pptx deltas must be None when slide size is None.")
        else:
            if (
                not _is_strict_int(features["pptx_slide_width_delta_emu"])
                or not _is_strict_int(features["pptx_slide_height_delta_emu"])
                or features["pptx_slide_width_delta_emu"] != sz[0] - PPTX_WIDESCREEN_CX
                or features["pptx_slide_height_delta_emu"] != sz[1] - PPTX_WIDESCREEN_CY
            ):
                raise ValueError(f"{label}: pptx slide size deltas inconsistent with pptx_slide_size_emu.")
        if not (_is_strict_int(features["pptx_slide_count"]) and features["pptx_slide_count"] >= 0):
            raise ValueError(f"{label}: invalid pptx_slide_count.")
        if not (isinstance(features["pptx_hidden_slide_indices"], list) and all(_is_strict_int(x) and x >= 1 for x in features["pptx_hidden_slide_indices"])):
            raise ValueError(f"{label}: invalid pptx_hidden_slide_indices.")
        if not (_is_strict_int(features["pptx_notes_slide_count"]) and features["pptx_notes_slide_count"] >= 0):
            raise ValueError(f"{label}: invalid pptx_notes_slide_count.")
        for k in docx_keys + xlsx_keys:
            if features[k] is not None:
                raise ValueError(f"{label}: non-pptx field {k} must be None for pptx.")
    else:
        raise ValueError(f"{label}: unknown ext {ext!r}.")


def _run_internally_passes(run: dict, category: str) -> bool:
    recomputed_outcome = classify_run_outcome(category, run["features"])
    return (
        run["observed_outcome"] == recomputed_outcome
        and run["outcome_ok"] is (recomputed_outcome == run["expected_outcome"])
        and run["output_opc_status"] == "ok"
        and all(rc == 0 for rc in run["exit_codes"])
        and run["output_bytes"] > 0
        and run["visible_text_preserved"] is True
        and len(run["visible_text_missing"]) == 0
        and run["outcome_ok"] is True
        and run["run_passed"] is True
    )


def _case_internally_passes(case: dict) -> bool:
    runs = case["pipelines"]
    return (
        case["input_opc_status"] == "ok"
        and case["input_precheck_ok"] is True
        and len(runs) == len(PIPELINES)
        and all(_run_internally_passes(r, case["category"]) for r in runs.values())
        and case["case_passed"] is True
    )


def evaluate_study_summary(cases: list[dict], environment: dict[str, str]) -> dict:
    """Recompute all aggregate study metrics and invariants from raw case records."""
    by_id = {c["id"]: c for c in cases}
    observed_ids = [c["id"] for c in cases]
    canonical_ids = [spec[0] for spec in STUDY_SPECS]
    ids_exact = observed_ids == canonical_ids

    structural = [c for c in cases if c["group"] == "structural_fidelity"]
    hidden_cases = [c for c in cases if c["group"] == "hidden_data_and_state"]

    input_opc_valid_count = sum(1 for c in cases if c["input_opc_status"] == "ok")
    input_precheck_ok_count = sum(1 for c in cases if c["input_precheck_ok"] is True)

    all_runs: list[tuple[dict, dict]] = []
    for c in cases:
        for pname in PIPELINES:
            if pname in c["pipelines"]:
                all_runs.append((c, c["pipelines"][pname]))

    total_runs = len(all_runs)
    output_opc_valid_runs = sum(1 for _, r in all_runs if r["output_opc_status"] == "ok")
    visible_text_preserved_runs = sum(
        1 for _, r in all_runs if r["visible_text_preserved"] is True and len(r["visible_text_missing"]) == 0
    )
    outcomes_matched_runs = sum(1 for c, r in all_runs if _run_internally_passes(r, c["category"]))

    # Per-pipeline rollups
    pipeline_summary: dict[str, dict[str, int]] = {}
    for pname in PIPELINES:
        p_struct_preserved = 0
        p_struct_degraded = 0
        p_hidden_persisted = 0
        p_hidden_stripped = 0
        p_hidden_state_downgraded = 0
        p_pptx_geometry_drift = 0
        p_runs_passed = 0
        for c in cases:
            r = c["pipelines"].get(pname)
            if r is None:
                continue
            out = classify_run_outcome(c["category"], r["features"])
            if _run_internally_passes(r, c["category"]):
                p_runs_passed += 1
            if c["group"] == "structural_fidelity":
                if out == "preserved":
                    p_struct_preserved += 1
                else:
                    p_struct_degraded += 1
            else:
                if out in ("hidden_data_persisted", "hidden_persisted_with_geometry_drift"):
                    p_hidden_persisted += 1
                elif out == "hidden_data_stripped":
                    p_hidden_stripped += 1
                elif out == "state_downgraded_hidden_persisted":
                    p_hidden_state_downgraded += 1
            if c["ext"] == "pptx":
                dx = r["features"]["pptx_slide_width_delta_emu"]
                dy = r["features"]["pptx_slide_height_delta_emu"]
                if dx is not None and dy is not None and (dx != 0 or dy != 0):
                    p_pptx_geometry_drift += 1
        pipeline_summary[pname] = {
            "runs_passed": p_runs_passed,
            "structural_preserved": p_struct_preserved,
            "structural_degraded": p_struct_degraded,
            "hidden_data_persisted": p_hidden_persisted,
            "hidden_data_stripped": p_hidden_stripped,
            "hidden_state_downgraded": p_hidden_state_downgraded,
            "pptx_geometry_drift_count": p_pptx_geometry_drift,
        }

    # Named causal invariant booleans
    def _obs(cid: str, pname: str) -> str | None:
        c = by_id.get(cid)
        if not c or pname not in c["pipelines"]:
            return None
        return classify_run_outcome(c["category"], c["pipelines"][pname]["features"])

    doc_bare_table_collapsed_control_preserved = (
        _obs("DOCX-03", "ooxml_direct_resave") == "preserved"
        and _obs("DOCX-03", "odf_roundtrip") == "preserved"
        and _obs("DOCX-03", "legacy_bin_roundtrip") == "collapsed_table_to_text"
        and _obs("P5-CTRL-DOCX-03-WRAPPED", "ooxml_direct_resave") == "preserved"
        and _obs("P5-CTRL-DOCX-03-WRAPPED", "odf_roundtrip") == "preserved"
        and _obs("P5-CTRL-DOCX-03-WRAPPED", "legacy_bin_roundtrip") == "preserved"
    )
    xls_col261_truncated_odf_preserved = (
        _obs("P5-XLSX-WIDE-COL261", "ooxml_direct_resave") == "preserved"
        and _obs("P5-XLSX-WIDE-COL261", "odf_roundtrip") == "preserved"
        and _obs("P5-XLSX-WIDE-COL261", "legacy_bin_roundtrip") == "truncated_col_ref_error"
    )
    ppt_geometry_drift_odf_exact = (
        _obs("PPTX-01", "ooxml_direct_resave") == "preserved"
        and _obs("PPTX-01", "odf_roundtrip") == "preserved"
        and _obs("PPTX-01", "legacy_bin_roundtrip") == "geometry_quantization_drift"
        and pipeline_summary["ooxml_direct_resave"]["pptx_geometry_drift_count"] == 0
        and pipeline_summary["odf_roundtrip"]["pptx_geometry_drift_count"] == 0
        and pipeline_summary["legacy_bin_roundtrip"]["pptx_geometry_drift_count"] == 3
    )
    veryhidden_downgraded_all_pipelines = all(
        _obs("OOXML-ADV-XLSX-VERYHIDDEN", pname) == "state_downgraded_hidden_persisted"
        for pname in PIPELINES
    )
    customxml_stripped_customprops_persisted = all(
        _obs("P5-DOCX-CUSTOMXML", pname) == "hidden_data_stripped"
        and _obs("DOCX-06", pname) == "hidden_data_persisted"
        for pname in PIPELINES
    )
    unicode_tag_persisted_all_pipelines = all(
        _obs("OOXML-ADV-DOCX-UNICODE-TAG", pname) == "hidden_data_persisted"
        for pname in PIPELINES
    )

    cases_passed = sum(1 for c in cases if _case_internally_passes(c))
    verification_passed = (
        ids_exact
        and len(cases) == EXPECTED_TOTAL_CASES
        and len(structural) == EXPECTED_STRUCTURAL_CASES
        and len(hidden_cases) == EXPECTED_HIDDEN_DATA_CASES
        and total_runs == EXPECTED_TOTAL_RUNS
        and input_opc_valid_count == EXPECTED_TOTAL_CASES
        and input_precheck_ok_count == EXPECTED_TOTAL_CASES
        and output_opc_valid_runs == EXPECTED_TOTAL_RUNS
        and visible_text_preserved_runs == EXPECTED_TOTAL_RUNS
        and outcomes_matched_runs == EXPECTED_TOTAL_RUNS
        and cases_passed == EXPECTED_TOTAL_CASES
        and doc_bare_table_collapsed_control_preserved
        and xls_col261_truncated_odf_preserved
        and ppt_geometry_drift_odf_exact
        and veryhidden_downgraded_all_pipelines
        and customxml_stripped_customprops_persisted
        and unicode_tag_persisted_all_pipelines
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "study": STUDY_NAME,
        "environment": environment,
        "pipelines": list(PIPELINES),
        "cases": cases,
        "summary": {
            "expected_total_cases": EXPECTED_TOTAL_CASES,
            "total_cases": len(cases),
            "structural_cases": len(structural),
            "hidden_data_cases": len(hidden_cases),
            "expected_total_runs": EXPECTED_TOTAL_RUNS,
            "total_runs": total_runs,
            "ids_exact": ids_exact,
            "input_opc_valid_count": input_opc_valid_count,
            "input_precheck_ok_count": input_precheck_ok_count,
            "output_opc_valid_runs": output_opc_valid_runs,
            "visible_text_preserved_runs": visible_text_preserved_runs,
            "outcomes_matched_runs": outcomes_matched_runs,
            "cases_passed": cases_passed,
            "pipeline_summary": pipeline_summary,
            "doc_bare_table_collapsed_control_preserved": doc_bare_table_collapsed_control_preserved,
            "xls_col261_truncated_odf_preserved": xls_col261_truncated_odf_preserved,
            "ppt_geometry_drift_odf_exact": ppt_geometry_drift_odf_exact,
            "veryhidden_downgraded_all_pipelines": veryhidden_downgraded_all_pipelines,
            "customxml_stripped_customprops_persisted": customxml_stripped_customprops_persisted,
            "unicode_tag_persisted_all_pipelines": unicode_tag_persisted_all_pipelines,
            "verification_passed": verification_passed,
        },
    }


def run_ooxml_roundtrip_fidelity_study(write_reports: bool = True) -> dict:
    """Execute live LibreOffice round-trips across all 14 fixtures x 3 pipelines."""
    soffice_bin = _find_soffice()
    environment = _collect_environment(soffice_bin)
    blobs = build_study_input_blobs()
    cases: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="sophon-p5-rt-") as td:
        td_path = Path(td)
        profile_dir = td_path / "lo_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)

        for spec in STUDY_SPECS:
            cid, ext, group, category, target_markers, required_visible_texts, expected_outcomes, description = spec
            raw_in = blobs[cid]
            src_path = td_path / f"{cid}.{ext}"
            src_path.write_bytes(raw_in)

            input_opc_status = p2.verify_ooxml_opc_integrity(src_path, ext)
            base_features, base_visible_ok, _base_missing = inspect_ooxml_features(
                raw_in, ext, target_markers, required_visible_texts
            )
            input_precheck_ok = (
                input_opc_status == "ok"
                and _verify_input_baseline_precheck(category, base_features, base_visible_ok)
            )

            pipeline_results: dict[str, dict] = {}
            for pname in PIPELINES:
                inter_ext = INTERMEDIATE_EXT_MAP[ext][pname]
                hops = [ext] if inter_ext is None else [inter_ext, ext]
                cur = src_path
                exit_codes: list[int] = []
                for hop_idx, hop_ext in enumerate(hops):
                    hop_dir = td_path / f"{cid}_{pname}_{hop_idx}"
                    hop_dir.mkdir(parents=True, exist_ok=True)
                    cur, rc = _soffice_convert(soffice_bin, cur, hop_ext, hop_dir, profile_dir)
                    exit_codes.append(rc)

                out_bytes = cur.read_bytes()
                output_opc_status = p2.verify_ooxml_opc_integrity(cur, ext)
                out_features, vis_ok, vis_missing = inspect_ooxml_features(
                    out_bytes, ext, target_markers, required_visible_texts
                )
                observed = classify_run_outcome(category, out_features)
                expected = expected_outcomes[pname]
                outcome_ok = observed == expected
                run_passed = (
                    output_opc_status == "ok"
                    and all(rc == 0 for rc in exit_codes)
                    and len(out_bytes) > 0
                    and vis_ok
                    and outcome_ok
                )
                pipeline_results[pname] = {
                    "pipeline": pname,
                    "intermediate_ext": inter_ext,
                    "hops": hops,
                    "exit_codes": exit_codes,
                    "output_bytes": len(out_bytes),
                    "output_opc_status": output_opc_status,
                    "features": out_features,
                    "expected_outcome": expected,
                    "observed_outcome": observed,
                    "outcome_ok": outcome_ok,
                    "visible_text_preserved": vis_ok,
                    "visible_text_missing": vis_missing,
                    "run_passed": run_passed,
                }

            case_passed = (
                input_opc_status == "ok"
                and input_precheck_ok
                and all(r["run_passed"] for r in pipeline_results.values())
            )
            cases.append({
                "id": cid,
                "ext": ext,
                "group": group,
                "category": category,
                "description": description,
                "input_bytes": len(raw_in),
                "input_sha256": _sha256_bytes(raw_in),
                "input_opc_status": input_opc_status,
                "input_baseline": base_features,
                "input_precheck_ok": input_precheck_ok,
                "pipelines": pipeline_results,
                "case_passed": case_passed,
            })

    report = evaluate_study_summary(cases, environment)
    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_roundtrip_markdown(report), encoding="utf-8")
    return report


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _md_code(text: str) -> str:
    safe = _md_escape(text)
    ticks = "`"
    while ticks in safe:
        ticks += "`"
    if safe.startswith("`") or safe.endswith("`"):
        return f"{ticks} {safe} {ticks}"
    return f"{ticks}{safe}{ticks}"


def _format_outcome_badge(outcome: str, features: dict, ext: str) -> str:
    if outcome == "preserved":
        return "Preserved"
    if outcome == "collapsed_table_to_text":
        return "**TABLE LOST** (`0` tbl)"
    if outcome == "truncated_col_ref_error":
        return "**TRUNCATED** (`#REF!`)"
    if outcome == "geometry_quantization_drift":
        dx = features.get("pptx_slide_width_delta_emu")
        return f"**WIDTH DRIFT** (`{dx:+d}` EMU)" if _is_strict_int(dx) else "**GEOMETRY DRIFT**"
    if outcome == "hidden_data_persisted":
        return "**PERSISTED**"
    if outcome == "hidden_data_stripped":
        return "Stripped (`0` left)"
    if outcome == "state_downgraded_hidden_persisted":
        return "**DOWNGRADED** (`veryHidden`→`hidden`)"
    if outcome == "hidden_persisted_with_geometry_drift":
        dx = features.get("pptx_slide_width_delta_emu")
        return f"**PERSISTED + DRIFT** (`{dx:+d}` EMU)" if _is_strict_int(dx) else "**PERSISTED + DRIFT**"
    return f"**{_md_code(outcome)}**"


def render_roundtrip_markdown(report: dict) -> str:
    s = report["summary"]
    env = report["environment"]
    ps = s["pipeline_summary"]
    cases = report["cases"]

    structural = [c for c in cases if c["group"] == "structural_fidelity"]
    hidden_cases = [c for c in cases if c["group"] == "hidden_data_and_state"]

    soffice_env = _md_code(env["soffice"])
    python_env = _md_code(env["python"])

    def _ratio(num: int, den: int) -> str:
        return _md_code(f"{num}/{den}")

    odf_hidden_retained = ps["odf_roundtrip"]["hidden_data_persisted"] + ps["odf_roundtrip"]["hidden_state_downgraded"]
    bin_hidden_retained = (
        ps["legacy_bin_roundtrip"]["hidden_data_persisted"] + ps["legacy_bin_roundtrip"]["hidden_state_downgraded"]
    )
    if (
        s["doc_bare_table_collapsed_control_preserved"]
        and s["xls_col261_truncated_odf_preserved"]
        and s["ppt_geometry_drift_odf_exact"]
    ):
        legacy_detail = (
            f"collapsing a bare DOCX table into plain text, truncating Excel column 261 `JA10` into `#REF!`, "
            f"and introducing slide-width EMU quantization drift on "
            f"**{ps['legacy_bin_roundtrip']['pptx_geometry_drift_count']}/3** PPTX decks"
        )
    else:
        legacy_detail = (
            f"PPTX geometry drift count = **{ps['legacy_bin_roundtrip']['pptx_geometry_drift_count']}/3**, "
            f"structural preserved = **{ps['legacy_bin_roundtrip']['structural_preserved']}/{s['structural_cases']}**"
        )

    if s["unicode_tag_persisted_all_pipelines"] and s["veryhidden_downgraded_all_pipelines"]:
        hidden_detail = (
            "including invisible `U+E0000` Unicode Tag smuggling even through 1997 `.doc` — while Excel "
            "`state=\"veryHidden\"` silently downgraded to user-unhidable `state=\"hidden\"`"
        )
    else:
        hidden_detail = (
            f"unicode-tag all-pipeline persistence = **{_md_code('YES' if s['unicode_tag_persisted_all_pipelines'] else 'NO')}**, "
            f"`veryHidden` downgrade across all pipelines = **{_md_code('YES' if s['veryhidden_downgraded_all_pipelines'] else 'NO')}**"
        )

    lines = [
        "# Phase 5 OOXML Cross-Format Round-Trip Fidelity & Silent-Loss Study",
        "",
        (
            f"> **Measured Host Environment**: {soffice_env} · {python_env}. "
            f"Machine-readable data: [`ooxml-roundtrip-fidelity-study.json`](ooxml-roundtrip-fidelity-study.json)."
        ),
        "",
        (
            f"Across **{s['total_cases']}** deterministic synthetic OOXML fixtures (**{s['structural_cases']}** structural-fidelity "
            f"probes + **{s['hidden_data_cases']}** hidden-data/state probes) executed through **3** real headless LibreOffice "
            f"round-trip pipelines (**{s['total_runs']}** total round-trips: native OOXML resave, OpenDocument `.odt`/`.ods`/`.odp` "
            f"round-trip, and Legacy Binary 97–2003 `.doc`/`.xls`/`.ppt` round-trip), OpenDocument round-trips preserved "
            f"**{ps['odf_roundtrip']['structural_preserved']}/{s['structural_cases']}** structural-fidelity fixtures with "
            f"**{ps['odf_roundtrip']['pptx_geometry_drift_count']}/3** PPTX geometry drifts, whereas Legacy Binary 97–2003 "
            f"round-trips degraded **{ps['legacy_bin_roundtrip']['structural_degraded']}/{s['structural_cases']}** structural "
            f"fixtures ({legacy_detail}). On hidden-data hygiene, ODF retained **{odf_hidden_retained}/{s['hidden_data_cases']}** "
            f"and Legacy Binary retained **{bin_hidden_retained}/{s['hidden_data_cases']}** sensitive payloads ({hidden_detail})."
        ),
        "",
        "## 1. Study Summary & Pipeline Comparison",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total deterministic synthetic OOXML fixtures (`expected {s['expected_total_cases']}`) | **{_md_code(str(s['total_cases']))}** ({_md_code('PASS' if s['ids_exact'] else 'FAIL')}) |",
        f"| Total live LibreOffice round-trip runs (`{s['total_cases']} x 3 pipelines`) | **{_md_code(str(s['total_runs']))}** |",
        f"| Input OPC/XML integrity & baseline pre-checks verified | **{_ratio(s['input_opc_valid_count'], s['total_cases'])}** OPC · **{_ratio(s['input_precheck_ok_count'], s['total_cases'])}** pre-check |",
        f"| Round-tripped OOXML outputs passing OPC/XML integrity & visible-text checks | **{_ratio(s['output_opc_valid_runs'], s['total_runs'])}** OPC · **{_ratio(s['visible_text_preserved_runs'], s['total_runs'])}** visible text |",
        f"| Bare `<w:tbl>` (`DOCX-03`) collapsed in `.doc` vs. wrapped control (`P5-CTRL-DOCX-03-WRAPPED`) preserved | **{_md_code('YES' if s['doc_bare_table_collapsed_control_preserved'] else 'NO')}** |",
        f"| Excel col 261 (`JA10`) truncated to `#REF!` in `.xls` while preserved in `.ods` & resave | **{_md_code('YES' if s['xls_col261_truncated_odf_preserved'] else 'NO')}** |",
        f"| 16:9 PPTX geometry exact in `.odp` & resave vs. width quantization drift in `.ppt` (`3/3` decks) | **{_md_code('YES' if s['ppt_geometry_drift_odf_exact'] else 'NO')}** |",
        f"| Excel `state=\"veryHidden\"` silently downgraded to `state=\"hidden\"` across all 3 pipelines | **{_md_code('YES' if s['veryhidden_downgraded_all_pipelines'] else 'NO')}** |",
        f"| `customXml/item1.xml` stripped while `docProps/custom.xml` persisted across all 3 pipelines | **{_md_code('YES' if s['customxml_stripped_customprops_persisted'] else 'NO')}** |",
        f"| Invisible `U+E0000` Unicode Tag smuggling persisted across all 3 pipelines (including `.doc`) | **{_md_code('YES' if s['unicode_tag_persisted_all_pipelines'] else 'NO')}** |",
        f"| Overall Phase 5 round-trip fidelity verification gate | **{'PASS' if s['verification_passed'] else 'FAIL'}** |",
        "",
        "| Pipeline | Structural Preserved | Structural Degraded | Hidden Persisted | State Downgraded (`veryHidden`→`hidden`) | Hidden Stripped | PPTX Width Drift | Runs Passed |",
        "| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    pipeline_labels = {
        "ooxml_direct_resave": "`ooxml_direct_resave` (`OOXML→OOXML`)",
        "odf_roundtrip": "`odf_roundtrip` (`OOXML→ODF→OOXML`)",
        "legacy_bin_roundtrip": "`legacy_bin_roundtrip` (`OOXML→97-2003→OOXML`)",
    }
    for pname in PIPELINES:
        pm = ps[pname]
        lines.append(
            f"| {pipeline_labels[pname]} | **{_ratio(pm['structural_preserved'], s['structural_cases'])}** | "
            f"**{_ratio(pm['structural_degraded'], s['structural_cases'])}** | "
            f"**{_ratio(pm['hidden_data_persisted'], s['hidden_data_cases'])}** | "
            f"**{_ratio(pm['hidden_state_downgraded'], s['hidden_data_cases'])}** | "
            f"**{_ratio(pm['hidden_data_stripped'], s['hidden_data_cases'])}** | "
            f"**{_ratio(pm['pptx_geometry_drift_count'], 3)}** | "
            f"**{_ratio(pm['runs_passed'], s['total_cases'])}** |"
        )

    lines.extend([
        "",
        "## 2. Group A — Structural Fidelity & Cross-Format Silent Loss Matrix",
        "",
        "| Case ID | Format · Probe | Direct Resave | ODF Round-Trip | Legacy Binary 97–2003 | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | --- |",
    ])
    for c in structural:
        r_resave = c["pipelines"]["ooxml_direct_resave"]
        r_odf = c["pipelines"]["odf_roundtrip"]
        r_bin = c["pipelines"]["legacy_bin_roundtrip"]
        gate = "PASS" if _case_internally_passes(c) else "FAIL"
        lines.append(
            f"| {_md_code(c['id'])} | {_md_code(c['ext'])} · {_md_code(c['category'])} | "
            f"{_format_outcome_badge(classify_run_outcome(c['category'], r_resave['features']), r_resave['features'], c['ext'])} | "
            f"{_format_outcome_badge(classify_run_outcome(c['category'], r_odf['features']), r_odf['features'], c['ext'])} | "
            f"{_format_outcome_badge(classify_run_outcome(c['category'], r_bin['features']), r_bin['features'], c['ext'])} | "
            f"{gate} | {_md_escape(c['description'])} |"
        )

    lines.extend([
        "",
        "## 3. Group B — Hidden-Data Persistence, State Downgrade & Selective Stripping Matrix",
        "",
        "| Case ID | Format · Class | Direct Resave | ODF Round-Trip | Legacy Binary 97–2003 | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | --- |",
    ])
    for c in hidden_cases:
        r_resave = c["pipelines"]["ooxml_direct_resave"]
        r_odf = c["pipelines"]["odf_roundtrip"]
        r_bin = c["pipelines"]["legacy_bin_roundtrip"]
        gate = "PASS" if _case_internally_passes(c) else "FAIL"
        lines.append(
            f"| {_md_code(c['id'])} | {_md_code(c['ext'])} · {_md_code(c['category'])} | "
            f"{_format_outcome_badge(classify_run_outcome(c['category'], r_resave['features']), r_resave['features'], c['ext'])} | "
            f"{_format_outcome_badge(classify_run_outcome(c['category'], r_odf['features']), r_odf['features'], c['ext'])} | "
            f"{_format_outcome_badge(classify_run_outcome(c['category'], r_bin['features']), r_bin['features'], c['ext'])} | "
            f"{gate} | {_md_escape(c['description'])} |"
        )

    if s["doc_bare_table_collapsed_control_preserved"]:
        takeaway_doc_tbl = (
            f"- **Causal proof on `.doc` table collapse**: `DOCX-03` (bare `<w:tbl>` immediately before `<w:sectPr>`) collapsed to "
            f"plain text in `.doc`, whereas `P5-CTRL-DOCX-03-WRAPPED` (identical table enclosed by `<w:p>` paragraphs) survived all "
            f"three pipelines (verified = **{_md_code('YES')}**). "
            f"Programmatic OOXML generators should always emit a trailing `<w:p>` before `<w:sectPr>` for legacy Word compatibility."
        )
    else:
        takeaway_doc_tbl = (
            f"- **`.doc` bare-table vs. wrapped-table check**: causal collapse invariant = **{_md_code('NO')}** in this run."
        )

    if s["unicode_tag_persisted_all_pipelines"] and s["customxml_stripped_customprops_persisted"]:
        takeaway_hidden = (
            f"- **Format conversion is NOT a hidden-data sanitizer**: Across ODF (`{odf_hidden_retained}/{s['hidden_data_cases']}`) "
            f"and Legacy Binary (`{bin_hidden_retained}/{s['hidden_data_cases']}`), tracked changes (`<w:del>`/`<w:ins>`), review "
            f"comments, `docProps/custom.xml`, `<w:vanish/>` hidden runs, invisible `U+E0000` Unicode Tag smuggling, speaker notes, "
            f"and `show=\"0\"` hidden slides survived all three pipelines, whereas `customXml/item1.xml` and external "
            f"`attachedTemplate` beacons were stripped across all three."
        )
    else:
        takeaway_hidden = (
            f"- **Hidden-data retention summary**: ODF retained **{odf_hidden_retained}/{s['hidden_data_cases']}** and Legacy "
            f"Binary retained **{bin_hidden_retained}/{s['hidden_data_cases']}** hidden-data fixtures "
            f"(unicode-tag all-pipeline persistence = **{_md_code('YES' if s['unicode_tag_persisted_all_pipelines'] else 'NO')}**, "
            f"`customXml` vs. `custom.xml` split = **{_md_code('YES' if s['customxml_stripped_customprops_persisted'] else 'NO')}**)."
        )

    if s["veryhidden_downgraded_all_pipelines"]:
        takeaway_vh = (
            f"- **Silent security-state downgrade on `xlSheetVeryHidden`**: Opening and re-saving an `.xlsx` workbook through "
            f"LibreOffice (direct OOXML resave, `.ods`, or `.xls`) silently downgraded `Rates` from VBA-only "
            f"`state=\"veryHidden\"` to ordinary user-unhidable `state=\"hidden\"` (verified = **{_md_code('YES')}**), leaving the "
            f"sensitive sheet and cross-sheet formula intact but exposed to one-click Unhide in Excel."
        )
    else:
        takeaway_vh = (
            f"- **`xlSheetVeryHidden` downgrade check**: all-pipeline downgrade invariant = **{_md_code('NO')}** in this run."
        )

    lines.extend([
        "",
        "## 4. Key Engineering Takeaways & Measurement Boundaries",
        "",
        (
            f"- **OpenDocument (`.odt`/`.ods`/`.odp`) vs. Legacy Binary (`.doc`/`.xls`/`.ppt`) structural fidelity**: "
            f"ODF preserved **{ps['odf_roundtrip']['structural_preserved']}/{s['structural_cases']}** structural probes with "
            f"**{ps['odf_roundtrip']['pptx_geometry_drift_count']}/3** PPTX geometry drifts, while Legacy Binary 97–2003 degraded "
            f"**{ps['legacy_bin_roundtrip']['structural_degraded']}/{s['structural_cases']}** probes ({legacy_detail})."
        ),
        takeaway_doc_tbl,
        takeaway_hidden,
        takeaway_vh,
        (
            "- **Scope boundary**: Results reflect default headless `soffice --headless --convert-to ...` filters on the recorded "
            "host environment (not Microsoft Office desktop COM automation or third-party cloud converters). Visual rendering "
            "differences (font metrics, line wrapping, theme color interpolation) are outside this XML/OPC structural study."
        ),
        "",
        "## 5. Reproduce Locally",
        "",
        "```bash",
        "# Re-run live headless LibreOffice round-trip study (14 fixtures x 3 pipelines = 42 runs)",
        "python3 scripts/run_ooxml_roundtrip_fidelity_study.py",
        "",
        "# Re-run live study without overwriting committed results/",
        "python3 scripts/run_ooxml_roundtrip_fidelity_study.py --no-write",
        "",
        "# Verify committed JSON invariants and byte-exact Markdown sync without re-running soffice",
        "python3 scripts/run_ooxml_roundtrip_fidelity_study.py --check",
        "```",
        "",
    ])
    return "\n".join(lines)


def verify_committed_artifacts(
    json_path: Path = OUT_JSON_PATH,
    md_path: Path = OUT_MD_PATH,
) -> dict:
    """Strictly validate committed Phase 5 JSON invariants and byte-exact Markdown parity."""
    if not json_path.is_file() or not md_path.is_file():
        raise FileNotFoundError("Committed Phase 5 study artifacts are missing.")
    committed_json = json.loads(json_path.read_text(encoding="utf-8"))
    committed_md = md_path.read_text(encoding="utf-8")

    if not isinstance(committed_json, dict) or frozenset(committed_json.keys()) != ROOT_KEYS:
        raise ValueError("Committed Phase 5 JSON root keys drifted from canonical ROOT_KEYS.")
    if committed_json["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {committed_json['schema_version']!r}")
    if committed_json["study"] != STUDY_NAME:
        raise ValueError(f"Unexpected study identifier: {committed_json['study']!r}")

    env = committed_json["environment"]
    if (
        not isinstance(env, dict)
        or frozenset(env.keys()) != frozenset(REQUIRED_ENV_KEYS)
        or not all(_is_nonempty_str(env[k]) for k in REQUIRED_ENV_KEYS)
    ):
        raise ValueError("Committed Phase 5 JSON has missing, extra, or invalid environment metadata.")

    if committed_json["pipelines"] != list(PIPELINES):
        raise ValueError(f"Committed Phase 5 JSON pipelines drifted: {committed_json['pipelines']!r}")

    cases = committed_json["cases"]
    if not isinstance(cases, list) or not all(isinstance(c, dict) for c in cases):
        raise ValueError("Committed Phase 5 JSON missing valid cases object list.")

    canonical_ids = [spec[0] for spec in STUDY_SPECS]
    if [c.get("id") for c in cases] != canonical_ids:
        raise ValueError("Committed Phase 5 JSON cases do not match canonical STUDY_SPECS order.")

    expected_blobs = build_study_input_blobs()
    specs_by_id = {spec[0]: spec for spec in STUDY_SPECS}

    with tempfile.TemporaryDirectory(prefix="sophon-p5-check-") as td:
        td_path = Path(td)
        for case in cases:
            if frozenset(case.keys()) != CASE_KEYS:
                raise ValueError(f"Case {case.get('id')!r} keys drifted from canonical CASE_KEYS.")
            cid = case["id"]
            spec = specs_by_id[cid]
            _id, ext, group, category, target_markers, req_visible, expected_outcomes, description = spec
            blob = expected_blobs[cid]

            if (
                case["ext"] != ext
                or case["group"] != group
                or case["category"] != category
                or case["description"] != description
            ):
                raise ValueError(f"Committed spec metadata drift for {cid}.")

            if (
                not _is_strict_int(case["input_bytes"])
                or case["input_bytes"] != len(blob)
                or case["input_sha256"] != _sha256_bytes(blob)
            ):
                raise ValueError(f"Committed input_bytes/input_sha256 drift for {cid}.")

            fp = td_path / f"{cid}.{ext}"
            fp.write_bytes(blob)
            live_opc = p2.verify_ooxml_opc_integrity(fp, ext)
            if live_opc != "ok" or case["input_opc_status"] != "ok":
                raise ValueError(f"Input OOXML OPC integrity failed for {cid}: {live_opc}")

            _validate_features_schema(case["input_baseline"], ext, f"{cid}:input_baseline")
            live_base, live_vis_ok, _ = inspect_ooxml_features(blob, ext, target_markers, req_visible)
            if not _strict_json_equal(case["input_baseline"], live_base):
                raise ValueError(f"Committed input_baseline drifted from deterministic input blob for {cid}.")
            if not _is_strict_bool(case["input_precheck_ok"]) or case["input_precheck_ok"] is not _verify_input_baseline_precheck(category, live_base, live_vis_ok):
                raise ValueError(f"Committed input_precheck_ok mismatch for {cid}.")
            if not case["input_precheck_ok"]:
                raise ValueError(f"Input baseline precheck failed for {cid}.")

            runs = case["pipelines"]
            if not isinstance(runs, dict) or list(runs.keys()) != list(PIPELINES):
                raise ValueError(f"Committed pipeline keys/order drifted for {cid}.")

            for pname in PIPELINES:
                run = runs[pname]
                if not isinstance(run, dict) or frozenset(run.keys()) != PIPELINE_RUN_KEYS:
                    raise ValueError(f"{cid}/{pname}: run keys drifted from canonical PIPELINE_RUN_KEYS.")
                inter_ext = INTERMEDIATE_EXT_MAP[ext][pname]
                expected_hops = [ext] if inter_ext is None else [inter_ext, ext]
                if (
                    run["pipeline"] != pname
                    or run["intermediate_ext"] != inter_ext
                    or run["hops"] != expected_hops
                ):
                    raise ValueError(f"{cid}/{pname}: pipeline/hop metadata drift.")
                if (
                    not isinstance(run["exit_codes"], list)
                    or len(run["exit_codes"]) != len(expected_hops)
                    or not all(_is_strict_int(rc) for rc in run["exit_codes"])
                ):
                    raise ValueError(f"{cid}/{pname}: invalid exit_codes.")
                if not (_is_strict_int(run["output_bytes"]) and run["output_bytes"] > 0):
                    raise ValueError(f"{cid}/{pname}: invalid output_bytes.")
                if not isinstance(run["output_opc_status"], str):
                    raise ValueError(f"{cid}/{pname}: invalid output_opc_status.")
                _validate_features_schema(run["features"], ext, f"{cid}/{pname}")

                expected_out = expected_outcomes[pname]
                if run["expected_outcome"] != expected_out:
                    raise ValueError(f"{cid}/{pname}: expected_outcome drifted from STUDY_SPECS.")
                if run["observed_outcome"] not in VALID_OUTCOMES:
                    raise ValueError(f"{cid}/{pname}: invalid observed_outcome {run['observed_outcome']!r}.")
                recomputed_obs = classify_run_outcome(category, run["features"])
                if run["observed_outcome"] != recomputed_obs:
                    raise ValueError(
                        f"{cid}/{pname}: observed_outcome ({run['observed_outcome']!r}) != recomputed ({recomputed_obs!r})."
                    )
                if not _is_strict_bool(run["outcome_ok"]) or run["outcome_ok"] is not (recomputed_obs == expected_out):
                    raise ValueError(f"{cid}/{pname}: outcome_ok inconsistent with observed/expected outcomes.")
                if not _is_strict_bool(run["visible_text_preserved"]) or not _is_str_list(run["visible_text_missing"]):
                    raise ValueError(f"{cid}/{pname}: invalid visible_text fields.")
                if run["visible_text_preserved"] is not (len(run["visible_text_missing"]) == 0):
                    raise ValueError(f"{cid}/{pname}: visible_text_preserved inconsistent with visible_text_missing.")
                if not _is_strict_bool(run["run_passed"]):
                    raise ValueError(f"{cid}/{pname}: invalid run_passed.")
                expected_run_pass = (
                    run["output_opc_status"] == "ok"
                    and all(rc == 0 for rc in run["exit_codes"])
                    and run["output_bytes"] > 0
                    and run["visible_text_preserved"] is True
                    and run["outcome_ok"] is True
                )
                if run["run_passed"] is not expected_run_pass:
                    raise ValueError(f"{cid}/{pname}: run_passed inconsistent with run metrics.")

            if not _is_strict_bool(case["case_passed"]):
                raise ValueError(f"{cid}: invalid case_passed.")
            expected_case_pass = (
                case["input_opc_status"] == "ok"
                and case["input_precheck_ok"] is True
                and all(r["run_passed"] for r in runs.values())
            )
            if case["case_passed"] is not expected_case_pass:
                raise ValueError(f"{cid}: case_passed inconsistent with case metrics.")

    recomputed = evaluate_study_summary(cases, env)
    if not _strict_json_equal(recomputed["summary"], committed_json["summary"]):
        raise ValueError("Committed Phase 5 JSON summary does not match recomputed case aggregates.")
    if not recomputed["summary"]["verification_passed"]:
        raise ValueError("Committed Phase 5 JSON verification_passed is False.")

    expected_md = render_roundtrip_markdown(committed_json)
    if committed_md != expected_md:
        raise ValueError("Committed Phase 5 Markdown report does not match deterministic renderer byte-for-byte.")
    return committed_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 5 OOXML Cross-Format Round-Trip Fidelity Study")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed JSON invariants and byte-exact Markdown sync without running soffice.",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Run live headless LibreOffice study without overwriting results/ artifacts.",
    )
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("FAIL: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        try:
            rep = verify_committed_artifacts()
        except (AttributeError, FileNotFoundError, ValueError, json.JSONDecodeError, KeyError, TypeError) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        s = rep["summary"]
        print(
            f"OK: committed Phase 5 study verified ({s['total_cases']} cases, "
            f"{s['outcomes_matched_runs']}/{s['total_runs']} round-trips matched)."
        )
        return 0

    report = run_ooxml_roundtrip_fidelity_study(write_reports=not args.no_write)
    s = report["summary"]
    print(
        f"Phase 5 OOXML Round-Trip Fidelity Study: "
        f"{s['cases_passed']}/{s['total_cases']} cases passed, "
        f"{s['outcomes_matched_runs']}/{s['total_runs']} round-trips matched, "
        f"verification_passed={s['verification_passed']}"
    )
    return 0 if s["verification_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
