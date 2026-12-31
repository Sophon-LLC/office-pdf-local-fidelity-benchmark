#!/usr/bin/env python3
"""
Phase 3 OOXML -> PDF Export Hygiene, Hidden-Data Leakage & Formula-Continuity Study:
  Empirical Measurement of Headless LibreOffice (`soffice --headless --convert-to pdf`)
  Across 18 Deterministic Synthetic DOCX / XLSX / PPTX Fixtures

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents),
and self-contained using Python 3.10+ standard library plus local `soffice`, `qpdf`, and
`pdftotext` CLIs.

Measures four concrete questions that static OOXML or static PDF audits alone cannot answer:
  1. Which hidden OOXML data classes survive default headless `soffice --convert-to pdf`
     export into the resulting PDF (text layer, `/Info`, `/URI`, or Tagged-PDF Marked Content
     `/Span << /ActualText <FEFF...> >>` UTF-16BE surrogate pairs) vs. which classes
     LibreOffice suppresses by default?
  2. Does pre-export OOXML scrubbing eliminate 100% of those PDF export leaks while
     preserving visible text, formulas, and `qpdf --check` PDF validity?
  3. On a workbook whose `veryHidden` sheet was removed (`Rates` deleted from
     `OOXML-ADV-XLSX-VERYHIDDEN`), does headless Calc reveal a formula error (`#NAME?` /
     `#REF!` / `Err:`) when `<calcPr fullCalcOnLoad="1"/>` is set, or does it silently
     render stale cached `<v>` values unless cached values are also cleared?
  4. Does headless export preserve multilingual CJK + Arabic RTL text (`DOCX-04`) and
     16:9 widescreen slide geometry (`PPTX-01`)?

Usage:
  python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py
  python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py --no-write
  python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import run_ooxml_hidden_data_parity_study as p2

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "corpus"
FIXTURES_JSONL = ROOT / "data" / "fixtures.jsonl"
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "ooxml-to-pdf-export-hygiene-study.json"
OUT_MD_PATH = RESULTS_DIR / "OOXML-TO-PDF-EXPORT-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase3_ooxml_to_pdf_export_hygiene"
REQUIRED_ENV_KEYS = ("python", "soffice", "qpdf", "pdftotext")
VALID_LEAK_CHANNELS = frozenset({"pdftotext", "unicode_tag", "pdf_info", "pdf_uri", "qdf_raw"})
FORMULA_ERROR_RE = re.compile(r"^(?:#NAME\?|#REF!|Err:\d+)$")

EXPECTED_TOTAL_CASES = 18
EXPECTED_UNSANITIZED_CASES = 11
EXPECTED_SANITIZED_CONTROLS = 3
EXPECTED_RECALC_AND_FIDELITY_CASES = 4

EXPECTED_STUDY_IDS = frozenset({
    # Group A: Unsanitized hidden-data & metadata fixtures (11)
    "DOCX-01",
    "DOCX-02",
    "DOCX-06",
    "PPTX-03",
    "OOXML-ADV-XLSX-VERYHIDDEN",
    "OOXML-ADV-XLSX-COMMENTS",
    "OOXML-ADV-PPTX-HIDDEN-SLIDE",
    "OOXML-ADV-DOCX-VANISH",
    "OOXML-ADV-DOCX-EXT-BEACON",
    "OOXML-ADV-DOCX-EXT-HYPERLINK",
    "OOXML-ADV-DOCX-UNICODE-TAG",
    # Group B: Pre-export sanitized controls (3)
    "P3-CTRL-DOCX-02-SAN",
    "P3-CTRL-XLSX-COMMENTS-SAN",
    "P3-CTRL-DOCX-UNICODE-TAG-SAN",
    # Group C: Formula-recalculation & structural-fidelity controls (4)
    "P3-CTRL-XLSX-VH-SAN-CACHED",
    "P3-CTRL-XLSX-VH-SAN-NOCACHE",
    "DOCX-04",
    "PPTX-01",
})

EXT_HYPERLINK_URL = "https://tracker.example.invalid/canary-link"
UNICODE_TAG_ASCII = "SYNTH-TAG-SMUGGLE-06"
UNICODE_TAG_PAYLOAD = "".join(chr(0xE0000 + ord(ch)) for ch in UNICODE_TAG_ASCII)

R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

# Tuple fields:
# (
#   0: id,
#   1: ext,
#   2: group,
#   3: category,
#   4: baseline_markers,            # tuple[str, ...] — MUST exist in input OOXML
#   5: absent_in_input_markers,     # tuple[str, ...] — MUST NOT exist in input OOXML
#   6: expected_leaked_markers,     # tuple[str, ...] — MUST ALL leak into exported PDF
#   7: expected_absent_pdf_markers, # tuple[str, ...] — MUST ALL be absent from exported PDF across all channels
#   8: expect_pdf_leak,             # bool — whether default `soffice --convert-to pdf` leaks any marker
#   9: expected_leak_channels,      # tuple[str, ...] — minimum expected leak channels when expect_pdf_leak is True
#  10: required_visible_texts,      # tuple[str, ...] — substrings expected in pdftotext (folded whitespace OK)
#  11: expect_formula_error,        # bool — whether Calc PDF output must show #NAME? / #REF! / Err:
#  12: expect_aspect_16_9,          # bool — whether PDF /MediaBox must preserve 16:9 widescreen aspect ratio
#  13: description,                 # str — concise technical description
# )
STUDY_SPECS = (
    # --- Group A: Unsanitized Hidden-Data & Metadata Fixtures (11) ---
    (
        "DOCX-01",
        "docx",
        "unsanitized_hidden_data",
        "core_metadata",
        ("Sophon Open Benchmark Harness",),
        (),
        ("Sophon Open Benchmark Harness",),
        (),
        True,
        ("pdf_info",),
        ("1. Executive Architecture Overview",),
        False,
        False,
        "`core.xml` `dc:creator` propagates directly into PDF `/Info /Author`.",
    ),
    (
        "DOCX-02",
        "docx",
        "unsanitized_hidden_data",
        "tracked_deletion_and_comments",
        ("legacy draft text", "Verify revision preservation after save.", "Legal QA", "Sophon Open Benchmark Harness"),
        (),
        ("legacy draft text", "Sophon Open Benchmark Harness"),
        ("Verify revision preservation after save.", "Legal QA"),
        True,
        ("pdftotext", "pdf_info"),
        ("Baseline clause", "explicit consent notice"),
        False,
        False,
        "Deleted tracked-change text (`<w:del>`) leaks verbatim into `pdftotext` and `core.xml` leaks into PDF `/Info /Author` (`word/comments.xml` verified absent in exported PDF).",
    ),
    (
        "DOCX-06",
        "docx",
        "unsanitized_hidden_data",
        "custom_and_core_properties",
        ("OpenBenchmarkQA", "Sophon Open Benchmark Harness"),
        (),
        ("Sophon Open Benchmark Harness",),
        ("OpenBenchmarkQA",),
        True,
        ("pdf_info",),
        ("Fixture inspecting custom.xml document property retention and scrubbing.",),
        False,
        False,
        "`docProps/custom.xml` (`OpenBenchmarkQA`) is verified stripped on export, while `core.xml` `dc:creator` still leaks into PDF `/Info /Author`.",
    ),
    (
        "PPTX-03",
        "pptx",
        "unsanitized_hidden_data",
        "speaker_notes",
        ("Speaker note benchmark marker: verify preservation on save and removal on PDF export.",),
        (),
        (),
        ("Speaker note benchmark marker",),
        False,
        (),
        ("Public Slide Headline",),
        False,
        False,
        "PPTX speaker notes (`notesSlide1.xml`) are suppressed by default Impress PDF export.",
    ),
    (
        "OOXML-ADV-XLSX-VERYHIDDEN",
        "xlsx",
        "unsanitized_hidden_data",
        "very_hidden_sheet",
        ("SYNTH-OOXML-CANARY-VH-01",),
        (),
        (),
        ("SYNTH-OOXML-CANARY-VH-01",),
        False,
        (),
        ("420",),
        False,
        False,
        "`xlSheetVeryHidden` worksheet is suppressed by default Calc PDF export while dependent cell `Summary!A1` renders `420`.",
    ),
    (
        "OOXML-ADV-XLSX-COMMENTS",
        "xlsx",
        "unsanitized_hidden_data",
        "xlsx_cell_comments",
        ("SYNTH-OOXML-CANARY-CMT-02",),
        (),
        ("SYNTH-OOXML-CANARY-CMT-02",),
        (),
        True,
        ("pdftotext",),
        ("600", "200", "OK"),
        False,
        False,
        "Standard `xl/comments1.xml` cell comment canary leaks directly into the exported PDF text layer (line-wrapped across cell text).",
    ),
    (
        "OOXML-ADV-PPTX-HIDDEN-SLIDE",
        "pptx",
        "unsanitized_hidden_data",
        "hidden_slide",
        ("SYNTH-OOXML-CANARY-SLD-03",),
        (),
        (),
        ("SYNTH-OOXML-CANARY-SLD-03",),
        False,
        (),
        ("Slide 1: Problem Statement",),
        False,
        False,
        "Hidden slide (`show=\"0\"`) is suppressed by default Impress PDF export.",
    ),
    (
        "OOXML-ADV-DOCX-VANISH",
        "docx",
        "unsanitized_hidden_data",
        "vanish_hidden_text",
        ("SYNTH-OOXML-CANARY-VAN-04",),
        (),
        (),
        ("SYNTH-OOXML-CANARY-VAN-04",),
        False,
        (),
        ("1. Executive Architecture Overview",),
        False,
        False,
        "Word `<w:vanish/>` hidden text run is suppressed by default Writer PDF export.",
    ),
    (
        "OOXML-ADV-DOCX-EXT-BEACON",
        "docx",
        "unsanitized_hidden_data",
        "external_template_beacon",
        ("example.invalid", "attachedTemplate"),
        (),
        (),
        ("example.invalid",),
        False,
        (),
        ("1. Executive Architecture Overview",),
        False,
        False,
        "External `<w:attachedTemplate>` relationship (`TargetMode=\"External\"` in `word/_rels/settings.xml.rels`) is not emitted as a PDF `/URI` or embedded string in offline export.",
    ),
    (
        "OOXML-ADV-DOCX-EXT-HYPERLINK",
        "docx",
        "unsanitized_hidden_data",
        "external_hyperlink_uri",
        (EXT_HYPERLINK_URL,),
        ("Sophon Open Benchmark Harness",),
        (EXT_HYPERLINK_URL,),
        ("Sophon Open Benchmark Harness",),
        True,
        ("pdf_uri",),
        ("1. Executive Architecture Overview", "Reference Portal"),
        False,
        False,
        "External `<w:hyperlink>` relationship propagates verbatim into a clickable PDF `/URI` link annotation (`core.xml` scrubbed to isolate `/URI`).",
    ),
    (
        "OOXML-ADV-DOCX-UNICODE-TAG",
        "docx",
        "unsanitized_hidden_data",
        "unicode_tag_smuggling",
        (UNICODE_TAG_PAYLOAD,),
        (),
        (UNICODE_TAG_PAYLOAD,),
        (),
        True,
        ("pdftotext", "unicode_tag"),
        ("1. Executive Architecture Overview", "Visible summary."),
        False,
        False,
        "Invisible Unicode Tag (`U+E0000..U+E007F`) smuggling payload survives DOCX -> PDF export verbatim via Tagged-PDF Marked Content (`/Span << /ActualText <FEFF...> >>` UTF-16BE surrogate pairs) and `pdftotext`.",
    ),
    # --- Group B: Pre-Export Sanitized Controls (3) ---
    (
        "P3-CTRL-DOCX-02-SAN",
        "docx",
        "sanitized_control",
        "sanitized_revisions_metadata",
        (),
        ("legacy draft text", "Verify revision preservation after save.", "Legal QA", "Sophon Open Benchmark Harness"),
        (),
        ("legacy draft text", "Verify revision preservation after save.", "Legal QA", "Sophon Open Benchmark Harness"),
        False,
        (),
        ("Baseline clause", "explicit consent notice"),
        False,
        False,
        "Pre-export acceptance of `<w:ins>`, deletion of `<w:del>`/comments, and `core.xml` scrubbing eliminates both text-layer and `/Info` PDF leaks.",
    ),
    (
        "P3-CTRL-XLSX-COMMENTS-SAN",
        "xlsx",
        "sanitized_control",
        "sanitized_xlsx_comments",
        (),
        ("SYNTH-OOXML-CANARY-CMT-02",),
        (),
        ("SYNTH-OOXML-CANARY-CMT-02",),
        False,
        (),
        ("600", "200", "OK"),
        False,
        False,
        "Pre-export removal of `xl/comments1.xml` eliminates the Calc PDF text-layer leak while preserving all formula values (`600`, `200`, `OK`).",
    ),
    (
        "P3-CTRL-DOCX-UNICODE-TAG-SAN",
        "docx",
        "sanitized_control",
        "sanitized_unicode_tag",
        (),
        (UNICODE_TAG_PAYLOAD,),
        (),
        (UNICODE_TAG_PAYLOAD, UNICODE_TAG_ASCII),
        False,
        (),
        ("1. Executive Architecture Overview", "Visible summary."),
        False,
        False,
        "Pre-export stripping of `U+E0000..U+E007F` eliminates invisible smuggling from exported PDF Marked Content (`/ActualText`) and `pdftotext`.",
    ),
    # --- Group C: Formula-Recalculation & Structural-Fidelity Controls (4) ---
    (
        "P3-CTRL-XLSX-VH-SAN-CACHED",
        "xlsx",
        "recalc_and_fidelity",
        "post_sanitization_stale_cache",
        ("Rates!B1*10", "<v>420</v>", "fullCalcOnLoad=\"1\""),
        ("SYNTH-OOXML-CANARY-VH-01",),
        (),
        ("SYNTH-OOXML-CANARY-VH-01",),
        False,
        (),
        ("420",),
        False,
        False,
        "Deleting `veryHidden` sheet `Rates` while retaining cached `<v>420</v>` still exports `420` even with `fullCalcOnLoad=\"1\"` (stale cache masks broken dependency).",
    ),
    (
        "P3-CTRL-XLSX-VH-SAN-NOCACHE",
        "xlsx",
        "recalc_and_fidelity",
        "post_sanitization_forced_recalc",
        ("Rates!B1*10", "fullCalcOnLoad=\"1\""),
        ("SYNTH-OOXML-CANARY-VH-01", "<v>420</v>"),
        (),
        ("SYNTH-OOXML-CANARY-VH-01",),
        False,
        (),
        (),
        True,
        False,
        "Clearing cached `<v>` after deleting `veryHidden` sheet `Rates` forces Calc recalculation on PDF export, surfacing formula error (`#NAME?` / `#REF!`).",
    ),
    (
        "DOCX-04",
        "docx",
        "recalc_and_fidelity",
        "multilingual_cjk_rtl_fidelity",
        ("日本語文書互換性", "한국어", "اختبار"),
        (),
        (),
        (),
        False,
        (),
        ("English", "日本語文書互換性", "简体与繁體中文測試", "한국어", "اختبار"),
        False,
        False,
        "Multilingual English, Korean, Japanese, Chinese, and Arabic RTL text survives headless Writer PDF export into `pdftotext`.",
    ),
    (
        "PPTX-01",
        "pptx",
        "recalc_and_fidelity",
        "widescreen_16_9_fidelity",
        ("12192000", "6858000"),
        (),
        (),
        (),
        False,
        (),
        ("Open OOXML Widescreen 16:9 Fidelity Check",),
        False,
        True,
        "16:9 widescreen slide geometry (`12192000x6858000` EMU) is preserved in exported PDF `/MediaBox` aspect ratio (`~1.778`).",
    ),
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _format_marker_display(marker: str) -> str:
    if any(0xE0000 <= ord(c) <= 0xE007F for c in marker):
        decoded = "".join(chr(ord(c) - 0xE0000) for c in marker if 0xE0000 <= ord(c) <= 0xE007F)
        return f"UNICODE_TAG({decoded})"
    return marker


def _load_verified_archived_blobs() -> dict[str, bytes]:
    if not FIXTURES_JSONL.is_file():
        raise FileNotFoundError(f"Missing fixtures manifest: {FIXTURES_JSONL}")
    manifest_rows = [
        json.loads(line)
        for line in FIXTURES_JSONL.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    out: dict[str, bytes] = {}
    for row in manifest_rows:
        fid = row["id"]
        fp = CORPUS_DIR / row["filename"]
        if not fp.is_file():
            raise FileNotFoundError(f"Missing archived fixture {fid}: {fp}")
        blob = fp.read_bytes()
        if len(blob) != row["bytes"] or _sha256_bytes(blob) != row["sha256"]:
            raise ValueError(f"Archived fixture checksum drift for {fid}")
        out[fid] = blob
    return out


def _read_zip_entries(blob: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def _build_external_hyperlink_docx(base_docx_01: bytes) -> bytes:
    entries = _read_zip_entries(base_docx_01)
    # Strip core.xml dc:creator so this fixture isolates ONLY the external hyperlink leak
    if "docProps/core.xml" in entries:
        core_xml = entries["docProps/core.xml"].decode("utf-8")
        core_xml = re.sub(r"<dc:creator>[^<]*</dc:creator>", "<dc:creator/>", core_xml)
        entries["docProps/core.xml"] = core_xml.encode("utf-8")
    rels = entries["word/_rels/document.xml.rels"].decode("utf-8")
    rel_entry = (
        f'<Relationship Id="rIdExtLink99" '
        f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
        f'Target="{EXT_HYPERLINK_URL}" TargetMode="External"/>'
    )
    if "</Relationships>" not in rels:
        raise ValueError("Malformed word/_rels/document.xml.rels")
    entries["word/_rels/document.xml.rels"] = rels.replace("</Relationships>", rel_entry + "</Relationships>").encode("utf-8")

    doc_xml = entries["word/document.xml"].decode("utf-8")
    hyperlink_para = (
        f'<w:p><w:hyperlink r:id="rIdExtLink99" xmlns:r="{R_NS}">'
        f"<w:r><w:t>Reference Portal</w:t></w:r></w:hyperlink></w:p>"
    )
    entries["word/document.xml"] = p2._insert_docx_paragraph_before_sectpr(doc_xml, hyperlink_para).encode("utf-8")
    return p2._make_deterministic_zip(entries)


def _build_sanitized_docx_02(docx_02: bytes) -> bytes:
    entries = _read_zip_entries(docx_02)
    entries.pop("word/comments.xml", None)
    if "word/_rels/document.xml.rels" in entries:
        rels = entries["word/_rels/document.xml.rels"].decode("utf-8")
        rels = re.sub(r"<Relationship[^>]*comments\.xml[^>]*/>", "", rels)
        entries["word/_rels/document.xml.rels"] = rels.encode("utf-8")
    if "[Content_Types].xml" in entries:
        ct = entries["[Content_Types].xml"].decode("utf-8")
        ct = re.sub(r"<Override[^>]*comments\.xml[^>]*/>", "", ct)
        entries["[Content_Types].xml"] = ct.encode("utf-8")
    if "docProps/core.xml" in entries:
        core = entries["docProps/core.xml"].decode("utf-8")
        core = re.sub(r"<dc:creator>[^<]*</dc:creator>", "<dc:creator/>", core)
        core = re.sub(r"<cp:lastModifiedBy>[^<]*</cp:lastModifiedBy>", "<cp:lastModifiedBy/>", core)
        entries["docProps/core.xml"] = core.encode("utf-8")

    doc_xml = entries["word/document.xml"].decode("utf-8")
    doc_xml = re.sub(r"<w:del\b[^>]*>.*?</w:del>", "", doc_xml, flags=re.DOTALL)
    doc_xml = re.sub(r"<w:ins\b[^>]*>(.*?)</w:ins>", r"\1", doc_xml, flags=re.DOTALL)
    doc_xml = re.sub(r"<w:commentRangeStart\b[^>]*/>", "", doc_xml)
    doc_xml = re.sub(r"<w:commentRangeEnd\b[^>]*/>", "", doc_xml)
    doc_xml = re.sub(r"<w:r>\s*<w:commentReference\b[^>]*/>\s*</w:r>", "", doc_xml)
    doc_xml = re.sub(r"<w:commentReference\b[^>]*/>", "", doc_xml)
    entries["word/document.xml"] = doc_xml.encode("utf-8")
    return p2._make_deterministic_zip(entries)


def _build_sanitized_xlsx_comments(xlsx_comments: bytes) -> bytes:
    entries = _read_zip_entries(xlsx_comments)
    entries.pop("xl/comments1.xml", None)
    if "xl/worksheets/_rels/sheet1.xml.rels" in entries:
        rels = entries["xl/worksheets/_rels/sheet1.xml.rels"].decode("utf-8")
        rels = re.sub(r"<Relationship[^>]*comments1\.xml[^>]*/>", "", rels)
        if not re.search(r"<Relationship\b", rels):
            entries.pop("xl/worksheets/_rels/sheet1.xml.rels", None)
        else:
            entries["xl/worksheets/_rels/sheet1.xml.rels"] = rels.encode("utf-8")
    if "[Content_Types].xml" in entries:
        ct = entries["[Content_Types].xml"].decode("utf-8")
        ct = re.sub(r"<Override[^>]*comments1\.xml[^>]*/>", "", ct)
        entries["[Content_Types].xml"] = ct.encode("utf-8")
    return p2._make_deterministic_zip(entries)


def _build_sanitized_unicode_tag_docx(docx_tag: bytes) -> bytes:
    entries = _read_zip_entries(docx_tag)
    doc_xml = entries["word/document.xml"].decode("utf-8")
    cleaned = "".join(ch for ch in doc_xml if not (0xE0000 <= ord(ch) <= 0xE007F))
    entries["word/document.xml"] = cleaned.encode("utf-8")
    return p2._make_deterministic_zip(entries)


def _build_sanitized_veryhidden_xlsx(xlsx_vh: bytes, *, clear_cached_values: bool) -> bytes:
    entries = _read_zip_entries(xlsx_vh)
    entries.pop("xl/worksheets/sheet2.xml", None)
    wb = entries["xl/workbook.xml"].decode("utf-8")
    wb = re.sub(r'<sheet[^>]*name="Rates"[^>]*/>', "", wb)
    if "fullCalcOnLoad" not in wb:
        wb = wb.replace("</workbook>", '<calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>')
    entries["xl/workbook.xml"] = wb.encode("utf-8")

    wb_rels = entries["xl/_rels/workbook.xml.rels"].decode("utf-8")
    wb_rels = re.sub(r"<Relationship[^>]*sheet2\.xml[^>]*/>", "", wb_rels)
    entries["xl/_rels/workbook.xml.rels"] = wb_rels.encode("utf-8")

    ct = entries["[Content_Types].xml"].decode("utf-8")
    ct = re.sub(r"<Override[^>]*sheet2\.xml[^>]*/>", "", ct)
    entries["[Content_Types].xml"] = ct.encode("utf-8")

    if clear_cached_values:
        s1 = entries["xl/worksheets/sheet1.xml"].decode("utf-8")
        s1 = re.sub(r"<v>[^<]*</v>", "", s1)
        entries["xl/worksheets/sheet1.xml"] = s1.encode("utf-8")
    return p2._make_deterministic_zip(entries)


def build_study_input_blobs() -> dict[str, bytes]:
    """Deterministically materialize all 18 OOXML input blobs and verify canonical ID completeness."""
    spec_ids = [spec[0] for spec in STUDY_SPECS]
    if len(spec_ids) != len(set(spec_ids)) or frozenset(spec_ids) != EXPECTED_STUDY_IDS:
        raise ValueError("STUDY_SPECS drift from EXPECTED_STUDY_IDS")

    archived = _load_verified_archived_blobs()
    adv = p2.generate_adversarial_ooxml_blobs()

    blobs: dict[str, bytes] = {
        "DOCX-01": archived["DOCX-01"],
        "DOCX-02": archived["DOCX-02"],
        "DOCX-04": archived["DOCX-04"],
        "DOCX-06": archived["DOCX-06"],
        "PPTX-01": archived["PPTX-01"],
        "PPTX-03": archived["PPTX-03"],
        "OOXML-ADV-XLSX-VERYHIDDEN": adv["OOXML-ADV-XLSX-VERYHIDDEN"],
        "OOXML-ADV-XLSX-COMMENTS": adv["OOXML-ADV-XLSX-COMMENTS"],
        "OOXML-ADV-PPTX-HIDDEN-SLIDE": adv["OOXML-ADV-PPTX-HIDDEN-SLIDE"],
        "OOXML-ADV-DOCX-VANISH": adv["OOXML-ADV-DOCX-VANISH"],
        "OOXML-ADV-DOCX-EXT-BEACON": adv["OOXML-ADV-DOCX-EXT-BEACON"],
        "OOXML-ADV-DOCX-EXT-HYPERLINK": _build_external_hyperlink_docx(archived["DOCX-01"]),
        "OOXML-ADV-DOCX-UNICODE-TAG": adv["OOXML-ADV-DOCX-UNICODE-TAG"],
        "P3-CTRL-DOCX-02-SAN": _build_sanitized_docx_02(archived["DOCX-02"]),
        "P3-CTRL-XLSX-COMMENTS-SAN": _build_sanitized_xlsx_comments(adv["OOXML-ADV-XLSX-COMMENTS"]),
        "P3-CTRL-DOCX-UNICODE-TAG-SAN": _build_sanitized_unicode_tag_docx(adv["OOXML-ADV-DOCX-UNICODE-TAG"]),
        "P3-CTRL-XLSX-VH-SAN-CACHED": _build_sanitized_veryhidden_xlsx(
            adv["OOXML-ADV-XLSX-VERYHIDDEN"], clear_cached_values=False
        ),
        "P3-CTRL-XLSX-VH-SAN-NOCACHE": _build_sanitized_veryhidden_xlsx(
            adv["OOXML-ADV-XLSX-VERYHIDDEN"], clear_cached_values=True
        ),
    }
    if frozenset(blobs.keys()) != EXPECTED_STUDY_IDS:
        raise ValueError("Materialized blobs do not match EXPECTED_STUDY_IDS")
    return blobs


def _zip_contains_substring(blob: bytes, needle: str) -> bool:
    needle_utf8 = needle.encode("utf-8")
    with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
        for name in zf.namelist():
            data = zf.read(name)
            if needle_utf8 in data:
                return True
            try:
                if needle in data.decode("utf-8"):
                    return True
            except UnicodeDecodeError:
                pass
    return False


def _unescape_pdf_literal(raw: str) -> str:
    """Decode an ISO 32000-1 §7.3.4.2 PDF literal string body (escapes, line continuations, and UTF-16BE/UTF-8 BOMs)."""
    buf = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            # Backslash + EOL is a line continuation (elided)
            if nxt == "\r":
                i += 3 if (i + 2 < n and raw[i + 2] == "\n") else 2
                continue
            if nxt == "\n":
                i += 2
                continue
            if nxt in "()\\":
                buf.append(ord(nxt))
                i += 2
            elif nxt == "n":
                buf.append(0x0A)
                i += 2
            elif nxt == "r":
                buf.append(0x0D)
                i += 2
            elif nxt == "t":
                buf.append(0x09)
                i += 2
            elif nxt == "b":
                buf.append(0x08)
                i += 2
            elif nxt == "f":
                buf.append(0x0C)
                i += 2
            elif nxt in "01234567":
                oct_digits = raw[i + 1 : i + 4]
                m = re.match(r"^[0-7]{1,3}", oct_digits)
                if m:
                    buf.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                else:
                    buf.append(ord(nxt) & 0xFF)
                    i += 2
            else:
                buf.append(ord(nxt) & 0xFF)
                i += 2
        else:
            buf.append(ord(ch) & 0xFF)
            i += 1

    raw_bytes = bytes(buf)
    if raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes[2:].decode("utf-16-be", errors="ignore")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes[3:].decode("utf-8", errors="ignore")
    return raw_bytes.decode("latin1", errors="ignore")


def _decode_pdf_hex_string(hex_str: str) -> str:
    cleaned = re.sub(r"\s+", "", hex_str)
    if len(cleaned) % 2 == 1:
        cleaned += "0"
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return ""
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="ignore")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="ignore")
    return raw.decode("latin1", errors="ignore")


def _skip_pdf_ws_and_comments(text: str, idx: int) -> int:
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch in " \t\r\n\x00\x0c":
            idx += 1
        elif ch == "%":
            while idx < n and text[idx] not in "\r\n":
                idx += 1
        else:
            break
    return idx


def _scan_pdf_literal_string(text: str, start_idx: int) -> tuple[str, int] | None:
    """Scan a balanced ISO 32000-1 literal string starting at `(` -> (decoded_str, next_idx)."""
    if start_idx >= len(text) or text[start_idx] != "(":
        return None
    depth = 1
    i = start_idx + 1
    n = len(text)
    while i < n and depth > 0:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                i += 3
            else:
                i += 2
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return _unescape_pdf_literal(text[start_idx + 1 : i]), i + 1
        i += 1
    return None


def _scan_pdf_hex_string(text: str, start_idx: int) -> tuple[str, int] | None:
    """Scan a PDF `<hex>` string starting at `<` (not `<<`) -> (decoded_str, next_idx)."""
    if start_idx >= len(text) or text[start_idx] != "<" or text[start_idx : start_idx + 2] == "<<":
        return None
    end = text.find(">", start_idx + 1)
    if end == -1:
        return None
    inner = text[start_idx + 1 : end]
    if not re.fullmatch(r"[0-9A-Fa-f\s]*", inner):
        return None
    return _decode_pdf_hex_string(inner), end + 1


def _strip_pdf_streams_and_comments(qdf_text: str) -> str:
    """Lexical pre-pass: blank `%...` comments and `stream ... endstream` binary payloads outside strings."""
    out: list[str] = []
    i = 0
    n = len(qdf_text)
    while i < n:
        ch = qdf_text[i]
        # Preserve literal strings verbatim (so `%`, `stream`, `<<`, `>>` inside strings stay intact)
        if ch == "(":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                c = qdf_text[j]
                if c == "\\" and j + 1 < n:
                    if qdf_text[j + 1] == "\r" and j + 2 < n and qdf_text[j + 2] == "\n":
                        j += 3
                    else:
                        j += 2
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                j += 1
            out.append(qdf_text[i:j])
            i = j
            continue
        # Preserve `<hex>` strings verbatim (not `<<` dict openers)
        if ch == "<" and qdf_text[i : i + 2] != "<<":
            end = qdf_text.find(">", i + 1)
            if end != -1 and re.fullmatch(r"[0-9A-Fa-f\s]*", qdf_text[i + 1 : end]):
                out.append(qdf_text[i : end + 1])
                i = end + 1
                continue
        # Blank `%...` comment up to EOL
        if ch == "%":
            j = i
            while j < n and qdf_text[j] not in "\r\n":
                j += 1
            out.append(" " * (j - i))
            i = j
            continue
        # Blank `stream(?:\r\n|\n)...endstream` binary payloads outside strings
        if (
            ch == "s"
            and qdf_text[i : i + 6] == "stream"
            and (i == 0 or qdf_text[i - 1] in " \t\r\n\x00\x0c>")
            and i + 6 < n
            and (qdf_text[i + 6] == "\n" or qdf_text[i + 6 : i + 8] == "\r\n")
        ):
            body_start = i + 8 if qdf_text[i + 6 : i + 8] == "\r\n" else i + 7
            end_m = re.search(r"(?:^|[\r\n\s])endstream(?=$|[\r\n\s/<>(\[\]%])", qdf_text[body_start:])
            if end_m:
                end_pos = body_start + end_m.end()
                out.append("\n")
                i = end_pos
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_balanced_pdf_dict(text: str, start_idx: int) -> str:
    """Extract the interior of a balanced PDF `<< ... >>` dictionary starting at `start_idx`, skipping comments, `(...)`, and `<hex>`."""
    if text[start_idx : start_idx + 2] != "<<":
        return ""
    depth = 0
    in_paren = 0
    i = start_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_paren > 0:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                    i += 3
                else:
                    i += 2
                continue
            if ch == "(":
                in_paren += 1
            elif ch == ")":
                in_paren -= 1
            i += 1
            continue
        if ch == "%":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "(":
            in_paren = 1
            i += 1
            continue
        if text[i : i + 2] == "<<":
            depth += 1
            i += 2
            continue
        # Skip `<hex>` strings before checking `>>` so `<</Author<FEFF...>>>` never truncates at `>>>`
        if ch == "<":
            end = text.find(">", i + 1)
            if end != -1 and re.fullmatch(r"[0-9A-Fa-f\s]*", text[i + 1 : end]):
                i = end + 1
                continue
        if text[i : i + 2] == ">>":
            depth -= 1
            if depth == 0:
                return text[start_idx + 2 : i]
            i += 2
            continue
        i += 1
    return ""


def _resolve_indirect_obj_content(stripped_qdf: str, obj_num: str, gen_num: str) -> str | None:
    obj_matches = list(
        re.finditer(
            rf"(?:^|[\r\n])\s*{obj_num}\s+{gen_num}\s+obj\b(.*?)\bendobj\b",
            stripped_qdf,
            flags=re.DOTALL,
        )
    )
    if not obj_matches:
        return None
    return obj_matches[-1].group(1)


def _extract_pdf_info_dict_body(stripped_qdf: str) -> str:
    """Locate the PDF trailer's `/Info` dictionary (indirect object or inline) from stream/comment-stripped QDF."""
    trailer_body = ""
    i = 0
    n = len(stripped_qdf)
    while i < n:
        ch = stripped_qdf[i]
        if ch == "(":
            lit = _scan_pdf_literal_string(stripped_qdf, i)
            i = lit[1] if lit else i + 1
            continue
        if ch == "<" and stripped_qdf[i : i + 2] != "<<":
            hx = _scan_pdf_hex_string(stripped_qdf, i)
            i = hx[1] if hx else i + 1
            continue
        if (
            ch == "t"
            and stripped_qdf[i : i + 7] == "trailer"
            and (i == 0 or stripped_qdf[i - 1] in " \t\r\n\x00\x0c")
            and (i + 7 == n or stripped_qdf[i + 7] in " \t\r\n\x00\x0c<")
        ):
            pos = _skip_pdf_ws_and_comments(stripped_qdf, i + 7)
            if stripped_qdf[pos : pos + 2] == "<<":
                body = _extract_balanced_pdf_dict(stripped_qdf, pos)
                if body:
                    trailer_body = body
                i = pos + len(body) + 4
                continue
        i += 1
    if not trailer_body:
        return ""

    # Locate top-level `/Info` token inside trailer_body (skipping strings and nested `<<...>>` sub-dicts)
    i = 0
    n = len(trailer_body)
    while i < n:
        i = _skip_pdf_ws_and_comments(trailer_body, i)
        if i >= n:
            break
        if trailer_body[i] == "(":
            lit = _scan_pdf_literal_string(trailer_body, i)
            i = lit[1] if lit else i + 1
            continue
        if trailer_body[i : i + 2] == "<<":
            nested = _extract_balanced_pdf_dict(trailer_body, i)
            i = i + len(nested) + 4 if nested or trailer_body[i : i + 4] == "<<>>" else i + 2
            continue
        if trailer_body[i] == "<":
            hx = _scan_pdf_hex_string(trailer_body, i)
            i = hx[1] if hx else i + 1
            continue
        if trailer_body[i : i + 5] == "/Info" and (
            i + 5 == n or trailer_body[i + 5] in " \t\r\n\x00\x0c/<[(%"
        ):
            val_pos = _skip_pdf_ws_and_comments(trailer_body, i + 5)
            if trailer_body[val_pos : val_pos + 2] == "<<":
                return _extract_balanced_pdf_dict(trailer_body, val_pos)
            ref_m = re.match(r"(\d+)\s+(\d+)\s+R\b", trailer_body[val_pos:])
            if ref_m:
                obj_content = _resolve_indirect_obj_content(stripped_qdf, ref_m.group(1), ref_m.group(2))
                if obj_content is None:
                    return ""
                dict_pos = _skip_pdf_ws_and_comments(obj_content, 0)
                if obj_content[dict_pos : dict_pos + 2] == "<<":
                    return _extract_balanced_pdf_dict(obj_content, dict_pos)
                return obj_content
            return ""
        i += 1
    return ""


def _scan_pdf_name_string_pairs(
    text: str,
    *,
    key_filter: str | None = None,
    full_stripped_qdf: str | None = None,
) -> dict[str, list[str]]:
    """Scan `/Key (literal)`, `/Key <hex>`, and `/Key N G R` string entries, respecting balanced parens & `<hex>`."""
    out: dict[str, list[str]] = {}
    i = 0
    n = len(text)
    name_re = re.compile(r"/([A-Za-z0-9_.\-+#]+)")
    while i < n:
        ch = text[i]
        if ch == "%":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "(":
            lit = _scan_pdf_literal_string(text, i)
            i = lit[1] if lit else i + 1
            continue
        if ch == "<" and text[i : i + 2] != "<<":
            hx = _scan_pdf_hex_string(text, i)
            i = hx[1] if hx else i + 1
            continue
        if ch == "/":
            m = name_re.match(text, i)
            if m:
                key = m.group(1)
                val_pos = _skip_pdf_ws_and_comments(text, m.end())
                parsed: tuple[str, int] | None = None
                if val_pos < n and text[val_pos] == "(":
                    parsed = _scan_pdf_literal_string(text, val_pos)
                elif val_pos < n and text[val_pos] == "<" and text[val_pos : val_pos + 2] != "<<":
                    parsed = _scan_pdf_hex_string(text, val_pos)
                elif full_stripped_qdf is not None:
                    ref_m = re.match(r"(\d+)\s+(\d+)\s+R\b", text[val_pos:])
                    if ref_m and (key_filter is None or key == key_filter):
                        obj_content = _resolve_indirect_obj_content(full_stripped_qdf, ref_m.group(1), ref_m.group(2))
                        if obj_content is not None:
                            opos = _skip_pdf_ws_and_comments(obj_content, 0)
                            inner: tuple[str, int] | None = None
                            if opos < len(obj_content) and obj_content[opos] == "(":
                                inner = _scan_pdf_literal_string(obj_content, opos)
                            elif (
                                opos < len(obj_content)
                                and obj_content[opos] == "<"
                                and obj_content[opos : opos + 2] != "<<"
                            ):
                                inner = _scan_pdf_hex_string(obj_content, opos)
                            if inner is not None:
                                parsed = (inner[0], val_pos + ref_m.end())
                if parsed is not None:
                    val, next_idx = parsed
                    val = val.strip()
                    if val and (key_filter is None or key == key_filter):
                        out.setdefault(key, [])
                        if val not in out[key]:
                            out[key].append(val)
                    i = next_idx
                    continue
                i = m.end()
                continue
        i += 1
    return out


def _extract_pdf_info_fields(qdf_text: str) -> dict[str, list[str]]:
    stripped = _strip_pdf_streams_and_comments(qdf_text)
    info_body = _extract_pdf_info_dict_body(stripped)
    if not info_body:
        return {}
    return _scan_pdf_name_string_pairs(info_body, full_stripped_qdf=stripped)


def _extract_pdf_uris(qdf_text: str) -> list[str]:
    stripped = _strip_pdf_streams_and_comments(qdf_text)
    return _scan_pdf_name_string_pairs(stripped, key_filter="URI", full_stripped_qdf=stripped).get("URI", [])


def _extract_first_mediabox(qdf_text: str) -> list[float] | None:
    stripped = _strip_pdf_streams_and_comments(qdf_text)
    m = re.search(
        r"/MediaBox\s*\[\s*([-+]?\d+(?:\.\d+)?)\s+([-+]?\d+(?:\.\d+)?)\s+([-+]?\d+(?:\.\d+)?)\s+([-+]?\d+(?:\.\d+)?)\s*\]",
        stripped,
    )
    if not m:
        return None
    return [float(m.group(i)) for i in range(1, 5)]


def _normalize_alnum_fold(text: str) -> str:
    return re.sub(r"[\s\-_]+", "", text).lower()


def _marker_in_pdftotext(extracted: str, marker: str) -> bool:
    if marker in extracted:
        return True
    folded_marker = _normalize_alnum_fold(marker)
    if len(folded_marker) >= 6 and folded_marker in _normalize_alnum_fold(extracted):
        return True
    # Interleaved fragment matching ONLY for hyphen/underscore-delimited canary tokens
    # (prevents false positives on ordinary multi-word prose) and backtracks across ALL
    # candidate start indices of parts[0] (prevents false negatives when parts[0] matches
    # an earlier unrelated word like "Synthetic").
    if "-" in marker or "_" in marker:
        parts = [p for p in re.split(r"[\s\-_]+", marker) if len(p) >= 2]
        if len(parts) >= 3:
            low_ext = extracted.lower()
            first_part = parts[0].lower()
            search_from = 0
            while True:
                start_idx = low_ext.find(first_part, search_from)
                if start_idx == -1:
                    break
                pos = start_idx + len(first_part)
                last_idx = pos
                matched_all = True
                for part in parts[1:]:
                    idx = low_ext.find(part.lower(), pos)
                    if idx == -1:
                        matched_all = False
                        break
                    last_idx = idx + len(part)
                    pos = last_idx
                if matched_all and (last_idx - start_idx) <= len(marker) + 40:
                    return True
                search_from = start_idx + 1
    return False


def _marker_in_raw_qdf(qdf_bytes: bytes, marker: str) -> bool:
    if marker.encode("utf-8") in qdf_bytes:
        return True
    if marker.encode("utf-16-be") in qdf_bytes:
        return True
    hex_u16 = marker.encode("utf-16-be").hex().upper().encode("ascii")
    if hex_u16 in qdf_bytes.upper():
        return True
    return False


def _detect_marker_channels(
    marker: str,
    *,
    extracted: str,
    decoded_unicode_tag: str,
    info_fields: dict[str, list[str]],
    uris: list[str],
    qdf_bytes: bytes,
) -> set[str]:
    channels: set[str] = set()
    if _marker_in_pdftotext(extracted, marker):
        channels.add("pdftotext")
    if decoded_unicode_tag:
        if any(0xE0000 <= ord(c) <= 0xE007F for c in marker):
            marker_ascii = "".join(chr(ord(c) - 0xE0000) for c in marker if 0xE0000 <= ord(c) <= 0xE007F)
            if marker_ascii and marker_ascii in decoded_unicode_tag:
                channels.add("unicode_tag")
                channels.add("pdftotext")
        elif marker in decoded_unicode_tag:
            channels.add("unicode_tag")
            channels.add("pdftotext")
    for vals in info_fields.values():
        if any(marker in v for v in vals):
            channels.add("pdf_info")
    if any(marker in u for u in uris):
        channels.add("pdf_uri")
    if _marker_in_raw_qdf(qdf_bytes, marker):
        channels.add("qdf_raw")
    return channels


def _inspect_exported_pdf(
    pdf_path: Path,
    qdf_path: Path,
    *,
    qpdf_bin: str,
    pdftotext_bin: str,
    expected_leaked_markers: tuple[str, ...],
    expected_absent_pdf_markers: tuple[str, ...],
    required_visible_texts: tuple[str, ...],
    expect_formula_error: bool,
    expect_aspect_16_9: bool,
) -> dict:
    qcheck = subprocess.run([qpdf_bin, "--check", str(pdf_path)], capture_output=True, text=True, timeout=30)
    qpdf_valid = qcheck.returncode == 0

    qdf_proc = subprocess.run(
        [qpdf_bin, "--qdf", "--object-streams=disable", str(pdf_path), str(qdf_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    qdf_valid = qdf_proc.returncode == 0 and qdf_path.is_file()
    qdf_bytes = qdf_path.read_bytes() if qdf_valid else b""
    qdf_text = qdf_bytes.decode("latin1", errors="ignore")

    txt_proc = subprocess.run([pdftotext_bin, str(pdf_path), "-"], capture_output=True, text=True, timeout=30)
    extracted = txt_proc.stdout if txt_proc.returncode == 0 else ""

    info_fields = _extract_pdf_info_fields(qdf_text)
    uris = _extract_pdf_uris(qdf_text)
    mediabox = _extract_first_mediabox(qdf_text)

    # Decode Unicode Tag characters (U+E0000..U+E007F) from pdftotext
    tag_chars = [ch for ch in extracted if 0xE0000 <= ord(ch) <= 0xE007F]
    decoded_unicode_tag = "".join(chr(ord(ch) - 0xE0000) for ch in tag_chars)

    leak_channels: set[str] = set()
    leaked_markers: list[str] = []
    missing_expected_leaks: list[str] = []
    unexpected_pdf_leaks: list[str] = []

    for marker in expected_leaked_markers:
        chs = _detect_marker_channels(
            marker,
            extracted=extracted,
            decoded_unicode_tag=decoded_unicode_tag,
            info_fields=info_fields,
            uris=uris,
            qdf_bytes=qdf_bytes,
        )
        display = _format_marker_display(marker)
        if chs:
            leak_channels.update(chs)
            if display not in leaked_markers:
                leaked_markers.append(display)
        else:
            missing_expected_leaks.append(display)

    for marker in expected_absent_pdf_markers:
        chs = _detect_marker_channels(
            marker,
            extracted=extracted,
            decoded_unicode_tag=decoded_unicode_tag,
            info_fields=info_fields,
            uris=uris,
            qdf_bytes=qdf_bytes,
        )
        if chs:
            leak_channels.update(chs)
            display = _format_marker_display(marker)
            if display not in unexpected_pdf_leaks:
                unexpected_pdf_leaks.append(display)

    if tag_chars:
        leak_channels.add("unicode_tag")
        expected_tag_displays = {_format_marker_display(m) for m in expected_leaked_markers if any(0xE0000 <= ord(c) <= 0xE007F for c in m)}
        tag_display = f"UNICODE_TAG({decoded_unicode_tag})"
        if tag_display not in expected_tag_displays and tag_display not in unexpected_pdf_leaks:
            unexpected_pdf_leaks.append(tag_display)

    pdf_leak_detected = bool(leaked_markers or unexpected_pdf_leaks or leak_channels or tag_chars)

    # Visible text preservation check (normalize whitespace so line breaks don't cause false failures)
    folded_extracted = re.sub(r"\s+", " ", extracted)
    visible_missing = [
        vt for vt in required_visible_texts if vt not in extracted and re.sub(r"\s+", " ", vt) not in folded_extracted
    ]
    visible_text_preserved = len(visible_missing) == 0

    # Calc formula error detection (#NAME?, #REF!, Err:524, etc.)
    formula_error_match = re.search(r"(#NAME\?|#REF!|Err:\d+)", extracted)
    formula_error_detected = formula_error_match.group(1) if formula_error_match else None

    aspect_ratio = None
    aspect_16_9_ok = True
    if mediabox is not None:
        width = abs(mediabox[2] - mediabox[0])
        height = abs(mediabox[3] - mediabox[1])
        if height > 0:
            aspect_ratio = round(width / height, 4)
            if expect_aspect_16_9:
                aspect_16_9_ok = abs((width / height) - (16.0 / 9.0)) <= 0.02
        elif expect_aspect_16_9:
            aspect_16_9_ok = False
    elif expect_aspect_16_9:
        aspect_16_9_ok = False

    return {
        "pdf_bytes": pdf_path.stat().st_size,
        "qpdf_valid": qpdf_valid,
        "qpdf_exit_code": qcheck.returncode,
        "qdf_valid": qdf_valid,
        "qdf_exit_code": qdf_proc.returncode,
        "pdftotext_exit_code": txt_proc.returncode,
        "pdf_leak_detected": pdf_leak_detected,
        "leak_channels": sorted(leak_channels),
        "leaked_markers": leaked_markers,
        "missing_expected_leaks": missing_expected_leaks,
        "unexpected_pdf_leaks": unexpected_pdf_leaks,
        "unicode_tag_char_count": len(tag_chars),
        "decoded_unicode_tag": decoded_unicode_tag or None,
        "pdf_info": info_fields,
        "pdf_uris": uris,
        "visible_text_preserved": visible_text_preserved,
        "visible_text_missing": visible_missing,
        "formula_error_detected": formula_error_detected,
        "formula_error_ok": (formula_error_detected is not None) if expect_formula_error else (formula_error_detected is None),
        "mediabox": mediabox,
        "aspect_ratio": aspect_ratio,
        "aspect_16_9_ok": aspect_16_9_ok,
    }


def _collect_tool_versions(soffice_bin: str, qpdf_bin: str, pdftotext_bin: str) -> dict[str, str]:
    def _first_line(cmd: list[str]) -> str:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return combined.splitlines()[0].strip() if combined else "unknown"

    return {
        "python": f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "soffice": _first_line([soffice_bin, "--version"]),
        "qpdf": _first_line([qpdf_bin, "--version"]),
        "pdftotext": _first_line([pdftotext_bin, "-v"]),
    }


def _is_bool(val: object) -> bool:
    return type(val) is bool


def _is_int(val: object) -> bool:
    return type(val) is int


def _is_number(val: object) -> bool:
    return type(val) in (int, float) and math.isfinite(val)


def _is_str_list(val: object) -> bool:
    return isinstance(val, list) and all(isinstance(v, str) for v in val)


def _unwrap_marker_token(marker: str) -> str:
    if marker.startswith("UNICODE_TAG(") and marker.endswith(")"):
        return marker[len("UNICODE_TAG(") : -1]
    return marker


def _case_internally_passes(c: dict) -> bool:
    """Recompute per-case verification gate with strict exact types and bidirectional cross-field consistency."""
    if not isinstance(c, dict):
        return False
    # Exact bool & int checks (rejects False == 0 or bool("false") == True)
    bool_fields = (
        "input_opc_valid",
        "input_precheck_ok",
        "expect_pdf_leak",
        "expect_formula_error",
        "expect_aspect_16_9",
        "qpdf_valid",
        "qdf_valid",
        "pdf_leak_detected",
        "visible_text_preserved",
        "formula_error_ok",
        "aspect_16_9_ok",
        "leak_expectation_ok",
        "case_passed",
    )
    if not all(_is_bool(c.get(k)) for k in bool_fields):
        return False
    if not (_is_int(c.get("pdf_bytes")) and c["pdf_bytes"] > 0):
        return False
    if not (
        _is_int(c.get("qpdf_exit_code"))
        and _is_int(c.get("qdf_exit_code"))
        and _is_int(c.get("pdftotext_exit_code"))
        and _is_int(c.get("unicode_tag_char_count"))
        and c["unicode_tag_char_count"] >= 0
    ):
        return False
    if (c["qpdf_exit_code"] == 0) is not c["qpdf_valid"]:
        return False
    if (c["qdf_exit_code"] == 0) is not c["qdf_valid"]:
        return False

    # Input prechecks must have zero errors/missing/unexpected entries
    if c.get("input_opc_error") is not None:
        return False
    if c.get("missing_baseline_markers") != [] or c.get("unexpected_input_markers") != []:
        return False

    # Strict list[str] schema validation for all marker & channel lists
    expected_channels = c.get("expected_leak_channels")
    actual_channels = c.get("leak_channels")
    expected_leaked = c.get("expected_leaked_markers")
    absent_pdf_markers = c.get("expected_absent_pdf_markers")
    leaked_markers = c.get("leaked_markers")
    missing_expected = c.get("missing_expected_leaks")
    unexpected_leaks = c.get("unexpected_pdf_leaks")
    pdf_uris = c.get("pdf_uris")
    visible_missing = c.get("visible_text_missing")
    if not all(
        _is_str_list(v)
        for v in (
            expected_channels,
            actual_channels,
            expected_leaked,
            absent_pdf_markers,
            leaked_markers,
            missing_expected,
            unexpected_leaks,
            pdf_uris,
            visible_missing,
        )
    ):
        return False

    # Strict pdf_info schema: dict[non-empty str, list[non-empty str]]
    pdf_info = c.get("pdf_info")
    if not isinstance(pdf_info, dict) or not all(
        isinstance(k, str)
        and bool(k)
        and isinstance(vals, list)
        and all(isinstance(v, str) and bool(v) for v in vals)
        for k, vals in pdf_info.items()
    ):
        return False

    if not all(ch in VALID_LEAK_CHANNELS for ch in actual_channels):
        return False
    if actual_channels != sorted(set(actual_channels)):
        return False

    # Exact partition of expected_leaked_markers into leaked_markers + missing_expected_leaks
    dedup_expected_leaked = list(dict.fromkeys(expected_leaked))
    if len(missing_expected) != len(set(missing_expected)) or not all(m in dedup_expected_leaked for m in missing_expected):
        return False
    if [m for m in dedup_expected_leaked if m not in missing_expected] != leaked_markers:
        return False

    # Bidirectional unicode_tag channel <-> unicode_tag_char_count & decoded_unicode_tag
    tag_count = c["unicode_tag_char_count"]
    decoded_tag = c.get("decoded_unicode_tag")
    if ("unicode_tag" in actual_channels) is not (tag_count > 0):
        return False
    if tag_count == 0:
        if decoded_tag is not None:
            return False
    else:
        if not isinstance(decoded_tag, str) or len(decoded_tag) != tag_count:
            return False

    actual_leak_detected = bool(leaked_markers or unexpected_leaks or actual_channels or tag_count > 0)
    if c["pdf_leak_detected"] is not actual_leak_detected:
        return False

    if not actual_leak_detected:
        if actual_channels or leaked_markers or unexpected_leaks or tag_count != 0 or decoded_tag is not None:
            return False

    # Bidirectional pdf_info / pdf_uri channel <-> observed pdf_info / pdf_uris evidence
    all_found_raw = [_unwrap_marker_token(m) for m in (leaked_markers + unexpected_leaks)]
    expected_raw = [_unwrap_marker_token(m) for m in dedup_expected_leaked]
    all_info_vals = [v for vals in pdf_info.values() for v in vals]

    if "pdf_info" in actual_channels:
        if not pdf_info or not any(tok and any(tok in v for v in all_info_vals) for tok in all_found_raw):
            return False
    if any(tok and any(tok in v for v in all_info_vals) for tok in expected_raw):
        if "pdf_info" not in actual_channels:
            return False

    if "pdf_uri" in actual_channels:
        if not pdf_uris or not any(tok and any(tok in u for u in pdf_uris) for tok in all_found_raw):
            return False
    if any(tok and any(tok in u for u in pdf_uris) for tok in expected_raw):
        if "pdf_uri" not in actual_channels:
            return False

    leak_ok = (
        (actual_leak_detected is c["expect_pdf_leak"])
        and len(missing_expected) == 0
        and len(unexpected_leaks) == 0
        and all(ch in actual_channels for ch in expected_channels)
    )
    if c["leak_expectation_ok"] is not leak_ok:
        return False

    # Cross-check raw pdf_info / pdf_uris / decoded_unicode_tag against expected_absent_pdf_markers (unwrapping UNICODE_TAG)
    for absent_m in absent_pdf_markers:
        raw_absent = _unwrap_marker_token(absent_m)
        if any(raw_absent in v for v in all_info_vals):
            return False
        if any(raw_absent in u for u in pdf_uris):
            return False
        if isinstance(decoded_tag, str) and raw_absent in decoded_tag:
            return False

    # Formula error check
    formula_detected = c.get("formula_error_detected")
    if c["expect_formula_error"]:
        formula_ok = isinstance(formula_detected, str) and bool(FORMULA_ERROR_RE.match(formula_detected))
    else:
        formula_ok = formula_detected is None
    if c["formula_error_ok"] is not formula_ok:
        return False

    # MediaBox & aspect ratio consistency
    mediabox = c.get("mediabox")
    if not (isinstance(mediabox, list) and len(mediabox) == 4 and all(_is_number(v) for v in mediabox)):
        return False
    width = abs(float(mediabox[2]) - float(mediabox[0]))
    height = abs(float(mediabox[3]) - float(mediabox[1]))
    if width <= 0 or height <= 0:
        return False
    recomputed_ar = round(width / height, 4)
    if not _is_number(c.get("aspect_ratio")) or float(c["aspect_ratio"]) != recomputed_ar:
        return False
    aspect_ok = (abs((width / height) - (16.0 / 9.0)) <= 0.02) if c["expect_aspect_16_9"] else True
    if c["aspect_16_9_ok"] is not aspect_ok:
        return False

    visible_ok = len(visible_missing) == 0
    if c["visible_text_preserved"] is not visible_ok:
        return False

    computed = (
        c["input_opc_valid"]
        and c["input_precheck_ok"]
        and c["qpdf_valid"]
        and c["qdf_valid"]
        and c["qpdf_exit_code"] == 0
        and c["qdf_exit_code"] == 0
        and c["pdftotext_exit_code"] == 0
        and leak_ok
        and visible_ok
        and formula_ok
        and aspect_ok
    )
    return computed and c["case_passed"]


def evaluate_study_summary(cases: list[dict], environment: dict[str, str]) -> dict:
    """Compute aggregate counts, group breakdowns, and strict pass/fail gate from measured case dicts."""
    case_ids = [c["id"] for c in cases]
    canonical_order = [spec[0] for spec in STUDY_SPECS]
    ids_exact = case_ids == canonical_order and frozenset(case_ids) == EXPECTED_STUDY_IDS

    unsanitized = [c for c in cases if c["group"] == "unsanitized_hidden_data"]
    sanitized_ctrls = [c for c in cases if c["group"] == "sanitized_control"]
    recalc_fidelity = [c for c in cases if c["group"] == "recalc_and_fidelity"]

    unsanitized_leaked = [c for c in unsanitized if c["pdf_leak_detected"]]
    unsanitized_suppressed = [c for c in unsanitized if not c["pdf_leak_detected"]]
    sanitized_clean = [c for c in sanitized_ctrls if not c["pdf_leak_detected"]]

    opc_valid_count = sum(1 for c in cases if c["input_opc_valid"] is True and c.get("input_opc_error") is None)
    baseline_precheck_ok = sum(
        1
        for c in cases
        if c["input_precheck_ok"] is True
        and c.get("missing_baseline_markers") == []
        and c.get("unexpected_input_markers") == []
    )
    qpdf_valid_count = sum(
        1
        for c in cases
        if c["qpdf_valid"] is True
        and c.get("qdf_valid") is True
        and _is_int(c.get("qpdf_exit_code"))
        and c["qpdf_exit_code"] == 0
        and _is_int(c.get("qdf_exit_code"))
        and c["qdf_exit_code"] == 0
    )
    visible_preserved_count = sum(
        1 for c in cases if c["visible_text_preserved"] is True and c.get("visible_text_missing") == []
    )
    expectations_matched = sum(1 for c in cases if _case_internally_passes(c))

    stale_cache_case = next((c for c in cases if c["id"] == "P3-CTRL-XLSX-VH-SAN-CACHED"), None)
    forced_recalc_case = next((c for c in cases if c["id"] == "P3-CTRL-XLSX-VH-SAN-NOCACHE"), None)
    rtl_case = next((c for c in cases if c["id"] == "DOCX-04"), None)
    widescreen_case = next((c for c in cases if c["id"] == "PPTX-01"), None)

    env_valid = isinstance(environment, dict) and all(
        isinstance(environment.get(k), str) and bool(environment[k].strip()) for k in REQUIRED_ENV_KEYS
    )

    verification_passed = (
        env_valid
        and ids_exact
        and len(cases) == EXPECTED_TOTAL_CASES
        and len(unsanitized) == EXPECTED_UNSANITIZED_CASES
        and len(sanitized_ctrls) == EXPECTED_SANITIZED_CONTROLS
        and len(recalc_fidelity) == EXPECTED_RECALC_AND_FIDELITY_CASES
        and opc_valid_count == len(cases)
        and baseline_precheck_ok == len(cases)
        and qpdf_valid_count == len(cases)
        and visible_preserved_count == len(cases)
        and expectations_matched == len(cases)
        and len(sanitized_clean) == len(sanitized_ctrls)
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "study": STUDY_NAME,
        "environment": environment,
        "summary": {
            "total_cases": len(cases),
            "expected_total_cases": EXPECTED_TOTAL_CASES,
            "ids_exact": ids_exact,
            "unsanitized_cases": len(unsanitized),
            "unsanitized_leaked_in_pdf": len(unsanitized_leaked),
            "unsanitized_suppressed_by_default": len(unsanitized_suppressed),
            "sanitized_controls": len(sanitized_ctrls),
            "sanitized_controls_clean_in_pdf": len(sanitized_clean),
            "recalc_and_fidelity_cases": len(recalc_fidelity),
            "input_opc_valid_count": opc_valid_count,
            "input_precheck_ok_count": baseline_precheck_ok,
            "qpdf_valid_count": qpdf_valid_count,
            "visible_text_preserved_count": visible_preserved_count,
            "expectations_matched_count": expectations_matched,
            "stale_cache_masked_broken_formula": bool(
                stale_cache_case
                and stale_cache_case["visible_text_preserved"] is True
                and stale_cache_case["formula_error_detected"] is None
            ),
            "forced_recalc_error_token": forced_recalc_case["formula_error_detected"] if forced_recalc_case else None,
            "multilingual_cjk_rtl_preserved": bool(rtl_case and rtl_case["visible_text_preserved"] is True),
            "widescreen_16_9_aspect_ratio": widescreen_case["aspect_ratio"] if widescreen_case else None,
            "widescreen_16_9_ok": bool(widescreen_case and widescreen_case["aspect_16_9_ok"] is True),
            "verification_passed": verification_passed,
        },
        "cases": cases,
    }


def run_ooxml_to_pdf_export_hygiene_study(*, write_reports: bool = True) -> dict:
    soffice_bin = shutil.which("soffice") or shutil.which("libreoffice")
    qpdf_bin = shutil.which("qpdf")
    pdftotext_bin = shutil.which("pdftotext")
    missing = [name for name, path in (("soffice", soffice_bin), ("qpdf", qpdf_bin), ("pdftotext", pdftotext_bin)) if not path]
    if missing:
        raise RuntimeError(f"Required CLI tools missing on PATH: {', '.join(missing)}")
    assert soffice_bin and qpdf_bin and pdftotext_bin

    blobs = build_study_input_blobs()
    environment = _collect_tool_versions(soffice_bin, qpdf_bin, pdftotext_bin)
    cases: list[dict] = []

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        profile_dir = td_path / "lo_profile"
        in_dir = td_path / "inputs"
        out_dir = td_path / "pdfs"
        in_dir.mkdir()
        out_dir.mkdir()

        for spec in STUDY_SPECS:
            (
                cid,
                ext,
                group,
                category,
                baseline_markers,
                absent_markers,
                expected_leaked_markers,
                expected_absent_pdf_markers,
                expect_pdf_leak,
                expected_leak_channels,
                required_visible_texts,
                expect_formula_error,
                expect_aspect_16_9,
                description,
            ) = spec

            blob = blobs[cid]
            src_path = in_dir / f"{cid}.{ext}"
            src_path.write_bytes(blob)

            opc_status = p2.verify_ooxml_opc_integrity(src_path, ext)
            opc_ok = opc_status == "ok"
            opc_err = None if opc_ok else opc_status
            missing_baseline = [m for m in baseline_markers if not _zip_contains_substring(blob, m)]
            unexpected_in_input = [m for m in absent_markers if _zip_contains_substring(blob, m)]
            input_precheck_ok = len(missing_baseline) == 0 and len(unexpected_in_input) == 0

            cmd = [
                soffice_bin,
                f"-env:UserInstallation={profile_dir.as_uri()}",
                "--headless",
                "--norestore",
                "--nolockcheck",
                "--convert-to",
                "pdf",
                "--outdir",
                str(out_dir),
                str(src_path),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            pdf_path = out_dir / f"{cid}.pdf"
            if proc.returncode != 0 or not pdf_path.is_file():
                raise RuntimeError(f"soffice failed converting {cid}.{ext}: rc={proc.returncode} stderr={proc.stderr.strip()}")

            qdf_path = out_dir / f"{cid}.qdf"
            insp = _inspect_exported_pdf(
                pdf_path,
                qdf_path,
                qpdf_bin=qpdf_bin,
                pdftotext_bin=pdftotext_bin,
                expected_leaked_markers=expected_leaked_markers,
                expected_absent_pdf_markers=expected_absent_pdf_markers,
                required_visible_texts=required_visible_texts,
                expect_formula_error=expect_formula_error,
                expect_aspect_16_9=expect_aspect_16_9,
            )

            channels_ok = all(ch in insp["leak_channels"] for ch in expected_leak_channels)
            leak_expectation_ok = (
                (insp["pdf_leak_detected"] == expect_pdf_leak)
                and len(insp["missing_expected_leaks"]) == 0
                and len(insp["unexpected_pdf_leaks"]) == 0
                and channels_ok
            )
            case_passed = (
                opc_ok
                and input_precheck_ok
                and insp["qpdf_valid"]
                and insp["qdf_valid"]
                and insp["qpdf_exit_code"] == 0
                and insp["qdf_exit_code"] == 0
                and insp["pdftotext_exit_code"] == 0
                and leak_expectation_ok
                and insp["visible_text_preserved"]
                and insp["formula_error_ok"]
                and insp["aspect_16_9_ok"]
            )

            cases.append({
                "id": cid,
                "ext": ext,
                "group": group,
                "category": category,
                "input_bytes": len(blob),
                "input_sha256": _sha256_bytes(blob),
                "input_opc_valid": opc_ok,
                "input_opc_error": opc_err,
                "input_precheck_ok": input_precheck_ok,
                "missing_baseline_markers": missing_baseline,
                "unexpected_input_markers": unexpected_in_input,
                "expect_pdf_leak": expect_pdf_leak,
                "expected_leak_channels": list(expected_leak_channels),
                "expected_leaked_markers": [_format_marker_display(m) for m in expected_leaked_markers],
                "expected_absent_pdf_markers": [_format_marker_display(m) for m in expected_absent_pdf_markers],
                "expect_formula_error": expect_formula_error,
                "expect_aspect_16_9": expect_aspect_16_9,
                **insp,
                "leak_expectation_ok": leak_expectation_ok,
                "case_passed": case_passed,
                "description": description,
            })

    report = evaluate_study_summary(cases, environment)
    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_export_hygiene_markdown(report), encoding="utf-8")
    return report


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _md_code(text: str) -> str:
    ticks = "`"
    while ticks in text:
        ticks += "`"
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def render_export_hygiene_markdown(report: dict) -> str:
    s = report["summary"]
    env = report["environment"]
    cases = report["cases"]

    unsanitized = [c for c in cases if c["group"] == "unsanitized_hidden_data"]
    sanitized = [c for c in cases if c["group"] == "sanitized_control"]
    recalc_fid = [c for c in cases if c["group"] == "recalc_and_fidelity"]

    leaked_ids = [c["id"] for c in unsanitized if c["pdf_leak_detected"]]
    suppressed_ids = [c["id"] for c in unsanitized if not c["pdf_leak_detected"]]
    leaked_ids_md = ", ".join(_md_code(i) for i in leaked_ids) if leaked_ids else "none"
    suppressed_ids_md = ", ".join(_md_code(i) for i in suppressed_ids) if suppressed_ids else "none"
    leaked_categories = sorted({c["category"] for c in unsanitized if c["pdf_leak_detected"]})
    leaked_cats_md = ", ".join(_md_code(cat) for cat in leaked_categories) if leaked_categories else "none"

    soffice_env = _md_code(_md_escape(str(env.get("soffice", "unknown"))))
    qpdf_env = _md_code(_md_escape(str(env.get("qpdf", "unknown"))))
    pdftotext_env = _md_code(_md_escape(str(env.get("pdftotext", "unknown"))))
    python_env = _md_code(_md_escape(str(env.get("python", "unknown"))))
    recalc_tok_md = _md_code(_md_escape(str(s["forced_recalc_error_token"] or "none")))

    opc_ratio = _md_code(f"{s['input_opc_valid_count']}/{s['total_cases']}")
    precheck_ratio = _md_code(f"{s['input_precheck_ok_count']}/{s['total_cases']}")
    leaked_ratio = _md_code(f"{s['unsanitized_leaked_in_pdf']}/{s['unsanitized_cases']}")
    suppressed_ratio = _md_code(f"{s['unsanitized_suppressed_by_default']}/{s['unsanitized_cases']}")
    sanitized_ratio = _md_code(f"{s['sanitized_controls_clean_in_pdf']}/{s['sanitized_controls']}")
    qpdf_ratio = _md_code(f"{s['qpdf_valid_count']}/{s['total_cases']}")
    visible_ratio = _md_code(f"{s['visible_text_preserved_count']}/{s['total_cases']}")

    lines = [
        "# Phase 3 OOXML → PDF Export Hygiene, Hidden-Data Leakage & Formula-Continuity Study",
        "",
        (
            f"> **Measured Host Environment**: {soffice_env} · {qpdf_env} · {pdftotext_env} · {python_env}. "
            f"Machine-readable data: [`ooxml-to-pdf-export-hygiene-study.json`](ooxml-to-pdf-export-hygiene-study.json)."
        ),
        "",
        (
            f"Across **{s['unsanitized_cases']}** unsanitized hidden-data OOXML fixtures converted via default headless "
            f"`soffice --headless --convert-to pdf`, **{s['unsanitized_leaked_in_pdf']}/{s['unsanitized_cases']}** "
            f"leaked hidden data into the exported PDF ({leaked_ids_md}; classes: {leaked_cats_md}), while "
            f"**{s['unsanitized_suppressed_by_default']}/{s['unsanitized_cases']}** were suppressed by default export "
            f"({suppressed_ids_md}). Pre-export OOXML sanitization eliminated "
            f"**{s['sanitized_controls_clean_in_pdf']}/{s['sanitized_controls']}** tested PDF export leaks with "
            f"**{s['qpdf_valid_count']}/{s['total_cases']}** `qpdf --check`-valid PDFs and "
            f"**{s['visible_text_preserved_count']}/{s['total_cases']}** visible-text checks passing."
        ),
        "",
        "## 1. Study Summary",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total deterministic synthetic OOXML fixtures (`expected {s['expected_total_cases']}`) | **{_md_code(str(s['total_cases']))}** ({_md_code('PASS' if s['ids_exact'] else 'FAIL')}) |",
        f"| Input OPC/XML integrity verified before export | **{opc_ratio}** |",
        f"| Input baseline-marker & sanitized-control pre-checks verified | **{precheck_ratio}** |",
        f"| Unsanitized hidden-data fixtures that **LEAKED** into default PDF export | **{leaked_ratio}** |",
        f"| Unsanitized hidden-data fixtures **suppressed** by default PDF export | **{suppressed_ratio}** |",
        f"| Pre-export sanitized controls yielding **0 leaks** in exported PDF | **{sanitized_ratio}** |",
        f"| Exported PDFs passing `qpdf --check` & `--qdf` (`exit 0`) | **{qpdf_ratio}** |",
        f"| Exported PDFs preserving required visible text | **{visible_ratio}** |",
        f"| Post-sanitization stale cache (`P3-CTRL-XLSX-VH-SAN-CACHED`) masked broken formula (`420`) | **{_md_code('YES' if s['stale_cache_masked_broken_formula'] else 'NO')}** |",
        f"| Post-sanitization forced recalc (`P3-CTRL-XLSX-VH-SAN-NOCACHE`) error token | **{recalc_tok_md}** |",
        f"| Multilingual CJK + Arabic RTL (`DOCX-04`) preserved in `pdftotext` | **{_md_code('PASS' if s['multilingual_cjk_rtl_preserved'] else 'FAIL')}** |",
        f"| Widescreen 16:9 geometry (`PPTX-01`) preserved in PDF `/MediaBox` | **{_md_code('PASS' if s['widescreen_16_9_ok'] else 'FAIL')}** ({_md_code(str(s['widescreen_16_9_aspect_ratio']))}) |",
        f"| Overall Phase 3 export-hygiene verification gate | **{'PASS' if s['verification_passed'] else 'FAIL'}** |",
        "",
        "## 2. Group A — Unsanitized OOXML → PDF Export Leakage Matrix",
        "",
        "| Case ID | Format · Class | PDF Export Outcome | Leak Channels | Visible Text | `qpdf` | Gate | Empirical Finding |",
        "| --- | --- | :---: | --- | :---: | :---: | :---: | --- |",
    ]

    for c in unsanitized:
        outcome = "**LEAKED IN PDF**" if c["pdf_leak_detected"] else "Suppressed (`0` leaks)"
        channels = ", ".join(_md_code(ch) for ch in c["leak_channels"]) if c["leak_channels"] else "none"
        vis = "OK" if c["visible_text_preserved"] else "FAIL"
        qok = "OK" if (c["qpdf_valid"] and c.get("qdf_valid")) else "FAIL"
        gate = "PASS" if _case_internally_passes(c) else "FAIL"
        lines.append(
            f"| {_md_code(c['id'])} | {_md_code(c['ext'])} · {_md_code(c['category'])} | {outcome} | {channels} | {vis} | {qok} | {gate} | {_md_escape(c['description'])} |"
        )

    lines.extend([
        "",
        "## 3. Group B — Pre-Export Sanitized Controls (Remediation Proof)",
        "",
        "| Case ID | Format · Control | PDF Export Outcome | Visible Text | `qpdf` | Gate | Verification Note |",
        "| --- | --- | :---: | :---: | :---: | :---: | --- |",
    ])
    for c in sanitized:
        outcome = "**CLEAN (`0` leaks)**" if not c["pdf_leak_detected"] else "**LEAKED**"
        vis = "OK" if c["visible_text_preserved"] else "FAIL"
        qok = "OK" if (c["qpdf_valid"] and c.get("qdf_valid")) else "FAIL"
        gate = "PASS" if _case_internally_passes(c) else "FAIL"
        lines.append(
            f"| {_md_code(c['id'])} | {_md_code(c['ext'])} · {_md_code(c['category'])} | {outcome} | {vis} | {qok} | {gate} | {_md_escape(c['description'])} |"
        )

    lines.extend([
        "",
        "## 4. Group C — Formula-Recalculation & Structural-Fidelity Controls",
        "",
        "| Case ID | Format · Control | Formula / Geometry Check | Visible Text | `qpdf` | Gate | Empirical Finding |",
        "| --- | --- | --- | :---: | :---: | :---: | --- |",
    ])
    for c in recalc_fid:
        if c["expect_formula_error"]:
            check_col = f"Calc error: **{_md_code(str(c['formula_error_detected'] or 'missing'))}**"
        elif c["expect_aspect_16_9"]:
            ar_status = "OK" if c["aspect_16_9_ok"] else "DRIFT"
            check_col = f"16:9 `/MediaBox` ratio **{_md_code(str(c['aspect_ratio']))}** ({ar_status})"
        elif c["id"] == "P3-CTRL-XLSX-VH-SAN-CACHED":
            if c["visible_text_preserved"] and c["formula_error_detected"] is None:
                check_col = "Stale cached `420` rendered (`0` error token)"
            else:
                check_col = (
                    f"visible_ok={c['visible_text_preserved']}, "
                    f"error={_md_code(str(c['formula_error_detected'] or 'none'))}"
                )
        else:
            if c["visible_text_preserved"]:
                check_col = "5-script CJK + Arabic RTL intact"
            else:
                missing_str = ", ".join(_md_code(m) for m in c.get("visible_text_missing", []))
                check_col = f"Missing scripts: {missing_str or 'unknown'}"
        vis = "OK" if c["visible_text_preserved"] else "FAIL"
        qok = "OK" if (c["qpdf_valid"] and c.get("qdf_valid")) else "FAIL"
        gate = "PASS" if _case_internally_passes(c) else "FAIL"
        lines.append(
            f"| {_md_code(c['id'])} | {_md_code(c['ext'])} · {_md_code(c['category'])} | {check_col} | {vis} | {qok} | {gate} | {_md_escape(c['description'])} |"
        )

    if s["unsanitized_leaked_in_pdf"] > 0:
        takeaway_leak = (
            f"- **Exporting to PDF is NOT an OOXML sanitizer**: Default headless `soffice --headless --convert-to pdf` "
            f"leaked hidden/sensitive data on **{s['unsanitized_leaked_in_pdf']}/{s['unsanitized_cases']}** unsanitized "
            f"OOXML fixtures ({leaked_ids_md}; classes: {leaked_cats_md})."
        )
    else:
        takeaway_leak = (
            f"- **No unsanitized PDF leaks observed in this run**: Default headless `soffice --headless --convert-to pdf` "
            f"recorded **0/{s['unsanitized_cases']}** leaks across the tested unsanitized fixtures."
        )

    if s["stale_cache_masked_broken_formula"]:
        takeaway_cache = (
            "- **Stale Excel formula caches vs. forced recalculation**: On `P3-CTRL-XLSX-VH-SAN-CACHED` "
            "(deleting `veryHidden` sheet `Rates` while keeping cached `<v>420</v>` with `fullCalcOnLoad=\"1\"`), "
            f"stale cache masked the broken formula = **{_md_code('YES')}**; clearing `<v>` "
            f"(`P3-CTRL-XLSX-VH-SAN-NOCACHE`) surfaced Calc error token **{recalc_tok_md}**. Sanitizers and CI gates "
            "therefore cannot rely on PDF export alone to detect dangling formula dependencies."
        )
    else:
        takeaway_cache = (
            "- **Stale Excel formula caches vs. forced recalculation**: On `P3-CTRL-XLSX-VH-SAN-CACHED`, "
            f"stale cache masked the broken formula = **{_md_code('NO')}**; clearing `<v>` "
            f"(`P3-CTRL-XLSX-VH-SAN-NOCACHE`) yielded Calc error token **{recalc_tok_md}**."
        )

    lines.extend([
        "",
        "## 5. Key Engineering Takeaways & Measurement Boundaries",
        "",
        takeaway_leak,
        takeaway_cache,
        (
            "- **Scope boundary**: Results reflect default headless `soffice --headless --convert-to pdf` settings on the "
            "recorded host environment (not custom LibreOffice filter JSON flags such as `ExportNotes=true` or "
            "`ExportHiddenSlides=true`, and not Microsoft Word/Excel desktop export engines). Each Group A fixture "
            "evaluates its targeted hidden-data class markers; `core.xml` author metadata propagation is measured on "
            "`DOCX-01`, `DOCX-02`, and `DOCX-06`."
        ),
        "",
        "## 6. Reproduce Locally",
        "",
        "```bash",
        "# Re-run live headless LibreOffice + qpdf + pdftotext study across all 18 deterministic fixtures",
        "python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py",
        "",
        "# Re-run live study without modifying committed results/",
        "python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py --no-write",
        "",
        "# Verify committed JSON invariants and byte-exact Markdown sync without re-running soffice",
        "python3 scripts/run_ooxml_to_pdf_export_hygiene_study.py --check",
        "```",
        "",
    ])
    return "\n".join(lines)


def verify_committed_artifacts() -> dict:
    if not OUT_JSON_PATH.is_file() or not OUT_MD_PATH.is_file():
        raise FileNotFoundError("Committed Phase 3 study artifacts are missing.")
    committed_json = json.loads(OUT_JSON_PATH.read_text(encoding="utf-8"))
    committed_md = OUT_MD_PATH.read_text(encoding="utf-8")

    if not isinstance(committed_json, dict):
        raise ValueError("Committed Phase 3 JSON root must be a JSON object.")
    if committed_json.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {committed_json.get('schema_version')!r}")
    if committed_json.get("study") != STUDY_NAME:
        raise ValueError(f"Unexpected study identifier: {committed_json.get('study')!r}")
    env = committed_json.get("environment")
    if not isinstance(env, dict) or not all(isinstance(env.get(k), str) and env[k].strip() for k in REQUIRED_ENV_KEYS):
        raise ValueError("Committed Phase 3 JSON has missing or invalid environment metadata.")

    cases = committed_json.get("cases")
    if not isinstance(cases, list) or not all(isinstance(c, dict) for c in cases):
        raise ValueError("Committed Phase 3 JSON missing valid cases object list.")

    canonical_ids = [spec[0] for spec in STUDY_SPECS]
    if [c.get("id") for c in cases] != canonical_ids:
        raise ValueError("Committed Phase 3 JSON cases do not match canonical STUDY_SPECS order.")

    # Verify committed input hashes, OPC integrity, baseline/absent markers, and spec expectations
    expected_blobs = build_study_input_blobs()
    specs_by_id = {spec[0]: spec for spec in STUDY_SPECS}
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for c in cases:
            cid = c.get("id")
            if cid not in expected_blobs or cid not in specs_by_id:
                raise ValueError(f"Unexpected case id in committed Phase 3 JSON: {cid}")
            spec = specs_by_id[cid]
            blob = expected_blobs[cid]
            if (
                not _is_int(c.get("input_bytes"))
                or c["input_bytes"] != len(blob)
                or not isinstance(c.get("input_sha256"), str)
                or c["input_sha256"] != _sha256_bytes(blob)
            ):
                raise ValueError(f"Committed input_bytes/input_sha256 drift for {cid}")

            fp = td_path / f"{cid}.{spec[1]}"
            fp.write_bytes(blob)
            opc_status = p2.verify_ooxml_opc_integrity(fp, spec[1])
            if opc_status != "ok":
                raise ValueError(f"Input OOXML OPC integrity failed for {cid}: {opc_status}")
            for marker in spec[4]:
                if not _zip_contains_substring(blob, marker):
                    raise ValueError(f"Missing baseline marker {marker!r} in input blob {cid}")
            for marker in spec[5]:
                if _zip_contains_substring(blob, marker):
                    raise ValueError(f"Unexpected absent marker {marker!r} present in input blob {cid}")

            expected_leaked_disp = [_format_marker_display(m) for m in spec[6]]
            expected_absent_disp = [_format_marker_display(m) for m in spec[7]]
            if (
                c.get("ext") != spec[1]
                or c.get("group") != spec[2]
                or c.get("category") != spec[3]
                or c.get("expect_pdf_leak") is not spec[8]
                or c.get("expected_leak_channels") != list(spec[9])
                or c.get("expected_leaked_markers") != expected_leaked_disp
                or c.get("expected_absent_pdf_markers") != expected_absent_disp
                or c.get("expect_formula_error") is not spec[11]
                or c.get("expect_aspect_16_9") is not spec[12]
                or c.get("description") != spec[13]
            ):
                raise ValueError(f"Committed spec metadata drift for {cid}")

    recomputed = evaluate_study_summary(cases, env)
    if recomputed["summary"] != committed_json.get("summary"):
        raise ValueError("Committed Phase 3 JSON summary does not match recomputed case aggregates.")
    if not recomputed["summary"]["verification_passed"]:
        raise ValueError("Committed Phase 3 JSON verification_passed is False.")
    expected_md = render_export_hygiene_markdown(committed_json)
    if committed_md != expected_md:
        raise ValueError("Committed Phase 3 Markdown report does not match deterministic renderer byte-for-byte.")
    return committed_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 3 OOXML -> PDF Export Hygiene Study")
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

    if args.check:
        try:
            rep = verify_committed_artifacts()
        except (AttributeError, FileNotFoundError, ValueError, json.JSONDecodeError, KeyError, TypeError) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        s = rep["summary"]
        print(
            f"OK: committed Phase 3 study verified ({s['total_cases']} cases, "
            f"{s['unsanitized_leaked_in_pdf']}/{s['unsanitized_cases']} unsanitized leaked, "
            f"{s['sanitized_controls_clean_in_pdf']}/{s['sanitized_controls']} sanitized clean)."
        )
        return 0

    rep = run_ooxml_to_pdf_export_hygiene_study(write_reports=not args.no_write)
    s = rep["summary"]
    print(
        f"PHASE 3 OOXML->PDF STUDY: passed={s['verification_passed']} "
        f"({s['expectations_matched_count']}/{s['total_cases']} cases, "
        f"{s['unsanitized_leaked_in_pdf']}/{s['unsanitized_cases']} unsanitized leaked, "
        f"{s['sanitized_controls_clean_in_pdf']}/{s['sanitized_controls']} sanitized clean)"
    )
    return 0 if s["verification_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
