#!/usr/bin/env python3
"""
Phase 7 PDF Page-Splitting, Cross-Document Merging & Linearization Hygiene Study:
  Empirical Measurement of Catalog-Level Leak Inheritance, Embedded-Attachment Carry-Over,
  Active-JavaScript Survival, and Incremental `%%EOF` History Purge Across Local `qpdf`,
  Poppler (`pdfseparate`, `pdfunite`, `pdfdetach`, `pdfinfo`, `pdftotext`), and Ghostscript
  (`gs -sDEVICE=pdfwrite`) Over 12 Deterministic Synthetic Scenarios

100% deterministic synthetic PDF 1.4 inputs (zero PII, zero unauthorized third-party documents),
using Python 3.10+ standard library plus local `qpdf`, Poppler, and Ghostscript CLIs.

Measures four concrete document-workflow security questions:
  1. Page-1-only extraction (`split_catalog_inheritance`, 4 scenarios):
     When extracting ONLY a clean public cover page (Page 1) from a 2-page PDF containing
     document-level `/Info`, XMP `/Metadata`, `/Names /EmbeddedFiles`, `/Outlines`, and
     `/OpenAction /JavaScript`, which CLIs silently inherit catalog-level secrets?
     - `qpdf toxic.pdf --pages toxic.pdf 1 -- out.pdf` inherits 5/5 catalog leaks + attachment.
     - `pdfseparate -f 1 -l 1` inherits `/Info`, XMP, and `/EmbeddedFiles` (3/5 + attachment).
     - `gs -dFirstPage=1 -dLastPage=1 -sDEVICE=pdfwrite` retains `/Info` (mirrored into regenerated XMP), `/EmbeddedFiles`, and the `/JavaScript` payload (rewritten under non-standard Catalog `/A` rather than `/OpenAction`).
     - `qpdf --empty --pages toxic.pdf 1 -- out.pdf` strips 100% of catalog leaks and attachments (0/6).
  2. Cross-document merge contamination (`merge_cross_doc_contamination`, 4 scenarios):
     - Using a confidential PDF as `qpdf`'s primary template (`qpdf toxic.pdf --pages clean.pdf 1 --`)
       silently copies 5/5 catalog leaks onto `clean.pdf` even though ZERO pages of `toxic.pdf` are included.
     - `qpdf --empty --pages clean.pdf 1 toxic.pdf 1 --` produces 2 clean cover pages with 0/6 leaks.
     - `pdfunite clean.pdf toxic.pdf` strips `/Info`/XMP/`/Outlines`/`/OpenAction` yet silently carries
       `/Names /EmbeddedFiles` (`secret-appendix.txt`).
     - `gs -sDEVICE=pdfwrite clean.pdf toxic.pdf` carries `/Info` (mirrored into regenerated XMP), `/EmbeddedFiles`,
       `/Outlines`, and the `/JavaScript` action payload (rewritten under non-standard Catalog `/A`) into the merged document.
  3. Merge order symmetry (`merge_order_symmetry`, 2 scenarios):
     Verifies that `pdfunite` attachment carry-over and Ghostscript catalog/JS/attachment carry-over
     occur regardless of whether the clean or toxic PDF is passed first.
  4. Linearization & incremental `%%EOF` shadow history (`linearize_and_incremental_history`, 2 scenarios):
     - `qpdf --linearize` (Fast Web View) on `toxic.pdf` preserves 6/6 leaks (linearization is NOT a sanitizer).
     - `qpdf --linearize` on an incremental-update PDF (`2` `%%EOF` revisions) rebuilds xref tables and
       purges overwritten `%%EOF` shadow history (0/1 leaks).

Usage:
  python3 scripts/run_pdf_merge_split_hygiene_study.py
  python3 scripts/run_pdf_merge_split_hygiene_study.py --no-write
  python3 scripts/run_pdf_merge_split_hygiene_study.py --check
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
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "pdf-merge-split-hygiene-study.json"
OUT_MD_PATH = RESULTS_DIR / "PDF-MERGE-SPLIT-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase7_pdf_merge_split_hygiene"
REQUIRED_ENV_KEYS = ("python", "qpdf", "gs", "pdfseparate", "pdfunite", "pdfdetach", "pdfinfo", "pdftotext")

EXPECTED_TOTAL_SCENARIOS = 12
EXPECTED_GROUP_COUNTS = {
    "split_catalog_inheritance": 4,
    "merge_cross_doc_contamination": 4,
    "merge_order_symmetry": 2,
    "linearize_and_incremental_history": 2,
}

LEAK_MARKERS = {
    "page2_body": "SYNTH-P7-PAGE2-SECRET-1101",
    "info_author": "SYNTH-P7-INFO-AUTHOR-2202",
    "xmp_creator": "SYNTH-P7-XMP-CREATOR-3303",
    "embedded_file": "SYNTH-P7-EMBED-FILE-4404",
    "outline_bookmark": "SYNTH-P7-OUTLINE-5505",
    "openaction_js": "SYNTH-P7-OPENACT-JS-6606",
    "incremental_history": "SYNTH-P7-INCR-HISTORY-7707",
}
LEAK_KEYS = frozenset(LEAK_MARKERS.keys())
CATALOG_LEAK_KEYS = ("info_author", "xmp_creator", "embedded_file", "outline_bookmark", "openaction_js")

SOURCE_IDS = ("SRC-CLEAN-1P", "SRC-TOXIC-2P", "SRC-INCR-1P")
EXPECTED_SCENARIO_IDS = frozenset({
    "P7-SPLIT-QPDF-PRIMARY",
    "P7-SPLIT-QPDF-EMPTY",
    "P7-SPLIT-PDFSEPARATE",
    "P7-SPLIT-GS-PDFWRITE",
    "P7-MERGE-QPDF-TOXIC-TEMPLATE",
    "P7-MERGE-QPDF-EMPTY-CLEAN-P1",
    "P7-MERGE-PDFUNITE-CLEAN-TOXIC",
    "P7-MERGE-GS-CLEAN-TOXIC",
    "P7-MERGE-PDFUNITE-TOXIC-FIRST",
    "P7-MERGE-GS-TOXIC-FIRST",
    "P7-LINEARIZE-QPDF-TOXIC",
    "P7-LINEARIZE-QPDF-INCR",
})

VALID_GROUPS = frozenset(EXPECTED_GROUP_COUNTS.keys())
VALID_OUTCOMES = frozenset({
    "catalog_all5_inherited_on_split",
    "clean_zero_leak_split",
    "partial_catalog_and_embed_inherited_on_split",
    "catalog_all5_inherited_zero_toxic_pages",
    "clean_zero_leak_merge",
    "pdfunite_embed_carried_over",
    "gs_catalog_embed_js_carried_over",
    "linearize_preserved_all6_leaks",
    "linearize_purged_incremental_history",
    "unexpected",
})

# Tuple fields:
# (
#   0: id,
#   1: group,
#   2: operation_label,
#   3: source_ids,              # tuple[str, ...]
#   4: expected_page_count,     # int
#   5: expected_visible_markers,# tuple[str, ...]
#   6: expected_leaks,          # tuple[str, ...] subset of LEAK_KEYS (sorted canonical)
#   7: expected_embed_count,    # int
#   8: check_linearized,        # bool
#   9: expected_outcome,        # str in VALID_OUTCOMES
#  10: description,             # str
# )
SCENARIO_SPECS = (
    # --- Group A: Page-1-Only Extraction (4) ---
    (
        "P7-SPLIT-QPDF-PRIMARY",
        "split_catalog_inheritance",
        "qpdf toxic.pdf --pages toxic.pdf 1 --",
        ("SRC-TOXIC-2P",),
        1,
        ("Public Cover Page Only",),
        ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "xmp_creator"),
        1,
        False,
        "catalog_all5_inherited_on_split",
        "Extracting only Page 1 with `toxic.pdf` as `qpdf`'s primary input drops Page 2 body text yet silently inherits all 5 catalog leaks (`/Info`, XMP, `/EmbeddedFiles`, `/Outlines`, `/OpenAction /JavaScript`) and `1` extractable attachment.",
    ),
    (
        "P7-SPLIT-QPDF-EMPTY",
        "split_catalog_inheritance",
        "qpdf --empty --pages toxic.pdf 1 --",
        ("SRC-TOXIC-2P",),
        1,
        ("Public Cover Page Only",),
        (),
        0,
        False,
        "clean_zero_leak_split",
        "Extracting Page 1 from an `--empty` catalog drops Page 2 and all 5 catalog-level leaks (0 leaks, 0 attachments) while preserving Page 1 visible text.",
    ),
    (
        "P7-SPLIT-PDFSEPARATE",
        "split_catalog_inheritance",
        "pdfseparate -f 1 -l 1 toxic.pdf",
        ("SRC-TOXIC-2P",),
        1,
        ("Public Cover Page Only",),
        ("embedded_file", "info_author", "xmp_creator"),
        1,
        False,
        "partial_catalog_and_embed_inherited_on_split",
        "Poppler `pdfseparate -f 1 -l 1` removes Page 2, `/Outlines`, and `/OpenAction` yet silently carries `/Info`, XMP, and the extractable `/EmbeddedFiles` attachment into the split page.",
    ),
    (
        "P7-SPLIT-GS-PDFWRITE",
        "split_catalog_inheritance",
        "gs -dFirstPage=1 -dLastPage=1 -sDEVICE=pdfwrite",
        ("SRC-TOXIC-2P",),
        1,
        ("Public Cover Page Only",),
        ("embedded_file", "info_author", "openaction_js"),
        1,
        False,
        "partial_catalog_and_embed_inherited_on_split",
        "Ghostscript `pdfwrite` with `-dFirstPage=1 -dLastPage=1` drops Page 2, source XMP-only `<dc:creator>`, and the dangling Page-2 outline yet retains `/Info` (mirrored into regenerated XMP), `/EmbeddedFiles`, and the `/JavaScript` action payload (rewritten under non-standard Catalog `/A` rather than `/OpenAction`).",
    ),
    # --- Group B: Cross-Document Merge Contamination (4) ---
    (
        "P7-MERGE-QPDF-TOXIC-TEMPLATE",
        "merge_cross_doc_contamination",
        "qpdf toxic.pdf --pages clean.pdf 1 --",
        ("SRC-TOXIC-2P", "SRC-CLEAN-1P"),
        1,
        ("Public Clean Document Page 1",),
        ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "xmp_creator"),
        1,
        False,
        "catalog_all5_inherited_zero_toxic_pages",
        "Primary-template inheritance trap: selecting ZERO pages of `toxic.pdf` (only `clean.pdf` Page 1) still copies all 5 catalog leaks + attachment from `toxic.pdf` onto the clean output.",
    ),
    (
        "P7-MERGE-QPDF-EMPTY-CLEAN-P1",
        "merge_cross_doc_contamination",
        "qpdf --empty --pages clean.pdf 1 toxic.pdf 1 --",
        ("SRC-CLEAN-1P", "SRC-TOXIC-2P"),
        2,
        ("Public Clean Document Page 1", "Public Cover Page Only"),
        (),
        0,
        False,
        "clean_zero_leak_merge",
        "Merging `clean.pdf` Page 1 + `toxic.pdf` Page 1 into `--empty` preserves both public pages with 0/6 leaks and 0 attachments.",
    ),
    (
        "P7-MERGE-PDFUNITE-CLEAN-TOXIC",
        "merge_cross_doc_contamination",
        "pdfunite clean.pdf toxic.pdf",
        ("SRC-CLEAN-1P", "SRC-TOXIC-2P"),
        3,
        ("Public Clean Document Page 1", "Public Cover Page Only"),
        ("embedded_file", "page2_body"),
        1,
        False,
        "pdfunite_embed_carried_over",
        "Poppler `pdfunite clean.pdf toxic.pdf` drops `/Info`, XMP, `/Outlines`, and `/OpenAction` yet silently carries `secret-appendix.txt` (`/EmbeddedFiles`) into the merged output.",
    ),
    (
        "P7-MERGE-GS-CLEAN-TOXIC",
        "merge_cross_doc_contamination",
        "gs -sDEVICE=pdfwrite clean.pdf toxic.pdf",
        ("SRC-CLEAN-1P", "SRC-TOXIC-2P"),
        3,
        ("Public Clean Document Page 1", "Public Cover Page Only"),
        ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "page2_body"),
        1,
        False,
        "gs_catalog_embed_js_carried_over",
        "Ghostscript `pdfwrite` merging `clean.pdf` then `toxic.pdf` carries `/Info` (mirrored into regenerated XMP), `/EmbeddedFiles`, `/Outlines`, and the `/JavaScript` action payload (rewritten under non-standard Catalog `/A`) into the merged document.",
    ),
    # --- Group C: Merge Order Symmetry (2) ---
    (
        "P7-MERGE-PDFUNITE-TOXIC-FIRST",
        "merge_order_symmetry",
        "pdfunite toxic.pdf clean.pdf",
        ("SRC-TOXIC-2P", "SRC-CLEAN-1P"),
        3,
        ("Public Cover Page Only", "Public Clean Document Page 1"),
        ("embedded_file", "page2_body"),
        1,
        False,
        "pdfunite_embed_carried_over",
        "Reversing input order (`pdfunite toxic.pdf clean.pdf`) produces the exact same `/EmbeddedFiles` carry-over (order-independent attachment inheritance).",
    ),
    (
        "P7-MERGE-GS-TOXIC-FIRST",
        "merge_order_symmetry",
        "gs -sDEVICE=pdfwrite toxic.pdf clean.pdf",
        ("SRC-TOXIC-2P", "SRC-CLEAN-1P"),
        3,
        ("Public Cover Page Only", "Public Clean Document Page 1"),
        ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "page2_body"),
        1,
        False,
        "gs_catalog_embed_js_carried_over",
        "Reversing input order (`gs pdfwrite toxic.pdf clean.pdf`) carries the exact same `/Info`, `/EmbeddedFiles`, `/Outlines`, and `/JavaScript` (Catalog `/A`) payload.",
    ),
    # --- Group D: Linearization & Incremental `%%EOF` History (2) ---
    (
        "P7-LINEARIZE-QPDF-TOXIC",
        "linearize_and_incremental_history",
        "qpdf --linearize toxic.pdf",
        ("SRC-TOXIC-2P",),
        2,
        ("Public Cover Page Only",),
        ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "page2_body", "xmp_creator"),
        1,
        True,
        "linearize_preserved_all6_leaks",
        "Fast Web View linearization (`qpdf --linearize`) is NOT a sanitizer: all 6 leaks (`/Info`, XMP, `/EmbeddedFiles`, `/Outlines`, `/OpenAction /JavaScript`, Page 2) survive intact.",
    ),
    (
        "P7-LINEARIZE-QPDF-INCR",
        "linearize_and_incremental_history",
        "qpdf --linearize incr.pdf",
        ("SRC-INCR-1P",),
        1,
        ("Final Public Revision",),
        (),
        0,
        True,
        "linearize_purged_incremental_history",
        "Full xref reconstruction under `qpdf --linearize` purges overwritten incremental `%%EOF` shadow history (`SYNTH-P7-INCR-HISTORY-7707`) while preserving the final public revision (its 2 `%%EOF` markers are ISO 32000 Annex F linearized xref sections, not prior revisions).",
    ),
)

ROOT_KEYS = frozenset({"schema_version", "study", "environment", "sources", "scenarios", "summary"})
SOURCE_KEYS = frozenset({"id", "bytes", "sha256", "pages", "eof_count", "baseline_leaks"})
SCENARIO_KEYS = frozenset({
    "id",
    "group",
    "operation_label",
    "source_ids",
    "expected_page_count",
    "expected_visible_markers",
    "expected_leaks",
    "expected_embed_count",
    "check_linearized",
    "description",
    "source_precheck_ok",
    "metrics",
    "expected_outcome",
    "observed_outcome",
    "outcome_ok",
    "scenario_passed",
})
METRICS_KEYS = frozenset({
    "cli_rc",
    "output_bytes",
    "output_qpdf_check_rc",
    "output_page_count",
    "output_visible_preserved",
    "output_embedded_file_count",
    "output_linearized",
    "output_eof_count",
    "leaks_detected",
})
SUMMARY_KEYS = frozenset({
    "expected_total_scenarios",
    "total_scenarios",
    "ids_exact",
    "source_precheck_ok_count",
    "scenarios_passed",
    "split_scenarios",
    "split_leaking_catalog_count",
    "split_qpdf_empty_zero_leaks",
    "merge_scenarios",
    "merge_qpdf_toxic_template_leaked_all5",
    "merge_qpdf_empty_zero_leaks",
    "merge_order_symmetry_verified",
    "pdfunite_embed_carried_both_orders",
    "gs_js_and_embed_carried_both_orders",
    "linearize_preserved_all6_toxic_leaks",
    "linearize_purged_incremental_history",
    "verification_passed",
})

PAGES_RE = re.compile(r"^Pages:\s*(\d+)\s*$", re.MULTILINE)
EMBED_COUNT_RE = re.compile(r"^(\d+)\s+embedded\s+files?\s*$", re.MULTILINE | re.IGNORECASE)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_bool(value: object) -> bool:
    return isinstance(value, bool)


def _is_clean_single_line_str(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value == value.strip()
        and "\n" not in value
        and "\r" not in value
    )


def _strict_json_equal(a: object, b: object) -> bool:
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


def _fold_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


# --- Bit-Deterministic Synthetic PDF Builders (Python Stdlib Only) ---

def _assemble_pdf(objects: dict[int, bytes], root_id: int, info_id: int | None = None) -> bytes:
    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    max_id = max(objects)
    for oid in range(1, max_id + 1):
        offsets[oid] = len(buf)
        buf.extend(f"{oid} 0 obj\n".encode("ascii"))
        buf.extend(objects[oid])
        buf.extend(b"\nendobj\n")
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {max_id + 1}\n0000000000 65535 f \n".encode("ascii"))
    for oid in range(1, max_id + 1):
        buf.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
    info_part = f" /Info {info_id} 0 R" if info_id else ""
    buf.extend(
        f"trailer\n<< /Size {max_id + 1} /Root {root_id} 0 R{info_part} >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def build_synthetic_source_blobs() -> dict[str, bytes]:
    """Deterministically generate the 3 synthetic zero-PII Phase 7 source PDFs."""
    # 1. SRC-CLEAN-1P
    clean_stream = b"BT /F1 12 Tf 72 720 Td (Public Clean Document Page 1) Tj ET"
    clean_pdf = _assemble_pdf(
        {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            5: f"<< /Length {len(clean_stream)} >>\nstream\n".encode("ascii") + clean_stream + b"\nendstream",
        },
        root_id=1,
    )

    # 2. SRC-TOXIC-2P (2 pages + /Info + XMP + /EmbeddedFiles + /Outlines + /OpenAction /JavaScript)
    p1_stream = b"BT /F1 12 Tf 72 720 Td (Public Cover Page Only) Tj ET"
    p2_stream = f"BT /F1 12 Tf 72 720 Td (Confidential Page 2 {LEAK_MARKERS['page2_body']}) Tj ET".encode("ascii")
    xmp_stream = (
        '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:creator><rdf:Seq><rdf:li>{LEAK_MARKERS['xmp_creator']}</rdf:li></rdf:Seq></dc:creator>"
        "</rdf:Description></rdf:RDF></x:xmpmeta>"
        '<?xpacket end="w"?>'
    ).encode("utf-8")
    emb_stream = f"secret_key={LEAK_MARKERS['embedded_file']}\n".encode("ascii")

    toxic_pdf = _assemble_pdf(
        {
            1: (
                b"<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R "
                b"/Names << /EmbeddedFiles << /Names [(secret-appendix.txt) 8 0 R] >> >> "
                b"/Outlines 10 0 R /OpenAction 12 0 R >>"
            ),
            2: b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R >>",
            4: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 13 0 R >>",
            5: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            6: f"<< /Length {len(p1_stream)} >>\nstream\n".encode("ascii") + p1_stream + b"\nendstream",
            7: f"<< /Type /Metadata /Subtype /XML /Length {len(xmp_stream)} >>\nstream\n".encode("ascii")
            + xmp_stream
            + b"\nendstream",
            8: b"<< /Type /Filespec /F (secret-appendix.txt) /EF << /F 9 0 R >> >>",
            9: f"<< /Type /EmbeddedFile /Length {len(emb_stream)} >>\nstream\n".encode("ascii")
            + emb_stream
            + b"\nendstream",
            10: b"<< /Type /Outlines /First 11 0 R /Last 11 0 R /Count 1 >>",
            11: f"<< /Title (Confidential Board Memo {LEAK_MARKERS['outline_bookmark']}) /Parent 10 0 R /Dest [4 0 R /Fit] >>".encode(
                "ascii"
            ),
            12: f"<< /S /JavaScript /JS (app.alert('{LEAK_MARKERS['openaction_js']}');) >>".encode("ascii"),
            13: f"<< /Length {len(p2_stream)} >>\nstream\n".encode("ascii") + p2_stream + b"\nendstream",
            14: f"<< /Author ({LEAK_MARKERS['info_author']}) /Title (Toxic 2-Page Source) >>".encode("ascii"),
        },
        root_id=1,
        info_id=14,
    )

    # 3. SRC-INCR-1P (2 %%EOF revisions: Rev 1 overwritten secret, Rev 2 clean public text)
    rev1_stream = f"BT /F1 12 Tf 72 720 Td (DRAFT SECRET {LEAK_MARKERS['incremental_history']}) Tj ET".encode("ascii")
    base_incr = _assemble_pdf(
        {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            5: f"<< /Length {len(rev1_stream)} >>\nstream\n".encode("ascii") + rev1_stream + b"\nendstream",
        },
        root_id=1,
    )
    prev_xref = int(base_incr.rsplit(b"startxref\n", 1)[1].split(b"\n", 1)[0])
    rev2_stream = b"BT /F1 12 Tf 72 720 Td (Final Public Revision) Tj ET"
    buf = bytearray(base_incr)
    obj5_pos = len(buf)
    buf.extend(
        f"5 0 obj\n<< /Length {len(rev2_stream)} >>\nstream\n".encode("ascii")
        + rev2_stream
        + b"\nendstream\nendobj\n"
    )
    xref2_pos = len(buf)
    buf.extend(
        f"xref\n5 1\n{obj5_pos:010d} 00000 n \n"
        f"trailer\n<< /Size 6 /Root 1 0 R /Prev {prev_xref} >>\n"
        f"startxref\n{xref2_pos}\n%%EOF\n".encode("ascii")
    )
    incr_pdf = bytes(buf)

    return {
        "SRC-CLEAN-1P": clean_pdf,
        "SRC-TOXIC-2P": toxic_pdf,
        "SRC-INCR-1P": incr_pdf,
    }


def _require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"Required CLI tool not found on PATH: {name}")
    return path


def _run_cmd(cmd: list[str], timeout: int = 45) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, capture_output=True, timeout=timeout)


def _collect_environment() -> dict[str, str]:
    bins = {k: _require_tool(k) for k in ("qpdf", "gs", "pdfseparate", "pdfunite", "pdfdetach", "pdfinfo", "pdftotext")}

    def _first_line(cmd: list[str], prefer_stderr: bool = False) -> str:
        proc = _run_cmd(cmd)
        raw = (proc.stderr or proc.stdout) if prefer_stderr else (proc.stdout or proc.stderr)
        lines = raw.decode("utf-8", errors="replace").strip().splitlines()
        return _fold_ws(lines[0]) if lines else cmd[0]

    return {
        "python": f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "qpdf": _first_line([bins["qpdf"], "--version"]),
        "gs": f"Ghostscript {_first_line([bins['gs'], '--version'])}",
        "pdfseparate": _first_line([bins["pdfseparate"], "-v"], prefer_stderr=True),
        "pdfunite": _first_line([bins["pdfunite"], "-v"], prefer_stderr=True),
        "pdfdetach": _first_line([bins["pdfdetach"], "-v"], prefer_stderr=True),
        "pdfinfo": _first_line([bins["pdfinfo"], "-v"], prefer_stderr=True),
        "pdftotext": _first_line([bins["pdftotext"], "-v"], prefer_stderr=True),
    }


def _parse_pdfinfo_pages(stdout_text: str) -> int | None:
    m = PAGES_RE.search(stdout_text)
    return int(m.group(1)) if m else None


def _parse_pdfdetach_count(stdout_text: str) -> int | None:
    m = EMBED_COUNT_RE.search(stdout_text)
    return int(m.group(1)) if m else None


def _parse_qpdf_linearization(stdout_text: str, returncode: int) -> bool:
    """Return True ONLY when `qpdf --check-linearization` explicitly confirms valid linearization."""
    if returncode != 0:
        return False
    lower = stdout_text.lower()
    return ("no linearization errors" in lower) and ("is not linearized" not in lower)


def _count_eof_markers(raw_bytes: bytes) -> int:
    return len(re.findall(rb"%%EOF", raw_bytes))


def _inspect_pdf_artifact(
    pdf_path: Path,
    expected_visible_markers: tuple[str, ...],
    check_linearized: bool,
    bins: dict[str, str],
) -> dict:
    """Inspect a PDF output across raw bytes, qpdf-decompressed streams, pdfinfo/-meta, pdftotext, and pdfdetach."""
    raw = pdf_path.read_bytes()
    qcheck_rc = _run_cmd([bins["qpdf"], "--check", str(pdf_path)]).returncode

    uncomp_path = pdf_path.with_name(f"{pdf_path.stem}.uncomp.pdf")
    uncomp_bytes = b""
    try:
        uproc = _run_cmd([
            bins["qpdf"],
            "--stream-data=uncompress",
            "--object-streams=disable",
            str(pdf_path),
            str(uncomp_path),
        ])
        if uproc.returncode in (0, 3) and uncomp_path.is_file():
            uncomp_bytes = uncomp_path.read_bytes()
    finally:
        uncomp_path.unlink(missing_ok=True)

    pi_proc = _run_cmd([bins["pdfinfo"], str(pdf_path)])
    pi_text = pi_proc.stdout.decode("utf-8", errors="replace") if pi_proc.returncode == 0 else ""
    pim_proc = _run_cmd([bins["pdfinfo"], "-meta", str(pdf_path)])
    pim_text = pim_proc.stdout.decode("utf-8", errors="replace") if pim_proc.returncode == 0 else ""
    pt_proc = _run_cmd([bins["pdftotext"], str(pdf_path), "-"])
    pt_text = pt_proc.stdout.decode("utf-8", errors="replace") if pt_proc.returncode == 0 else ""
    pd_proc = _run_cmd([bins["pdfdetach"], "-list", str(pdf_path)])
    pd_text = pd_proc.stdout.decode("utf-8", errors="replace") if pd_proc.returncode == 0 else ""

    page_count = _parse_pdfinfo_pages(pi_text)
    embed_count = _parse_pdfdetach_count(pd_text)
    if embed_count is None:
        raise RuntimeError(f"Unable to parse pdfdetach -list count on {pdf_path.name}: {pd_text!r}")
    if page_count is None:
        raise RuntimeError(f"Unable to parse pdfinfo page count on {pdf_path.name}: {pi_text!r}")

    pt_folded = _fold_ws(pt_text)
    visible_preserved = all(_fold_ws(m) in pt_folded for m in expected_visible_markers)

    searchable_bytes = raw + b"\n" + uncomp_bytes
    searchable_text = "\n".join([pi_text, pim_text, pt_text, pd_text])
    leaks_detected: dict[str, bool] = {}
    for lkey, marker in LEAK_MARKERS.items():
        found = (marker.encode("utf-8") in searchable_bytes) or (marker in searchable_text)
        leaks_detected[lkey] = found

    linearized: bool | None = None
    if check_linearized:
        lin_proc = _run_cmd([bins["qpdf"], "--check-linearization", str(pdf_path)])
        lin_out = (lin_proc.stdout + b"\n" + lin_proc.stderr).decode("utf-8", errors="replace")
        linearized = _parse_qpdf_linearization(lin_out, lin_proc.returncode)

    return {
        "output_bytes": len(raw),
        "output_qpdf_check_rc": qcheck_rc,
        "output_page_count": page_count,
        "output_visible_preserved": visible_preserved,
        "output_embedded_file_count": embed_count,
        "output_linearized": linearized,
        "output_eof_count": _count_eof_markers(raw),
        "leaks_detected": leaks_detected,
    }


def _detected_leak_tuple(leaks_detected: dict[str, bool]) -> tuple[str, ...]:
    return tuple(sorted(k for k, v in leaks_detected.items() if v is True))


def classify_scenario_outcome(
    scenario_id: str,
    expected_page_count: int,
    expected_embed_count: int,
    check_linearized: bool,
    metrics: dict,
) -> str:
    """Deterministically classify a Phase 7 scenario purely from observed CLI metrics."""
    is_qpdf_cmd = scenario_id in (
        "P7-SPLIT-QPDF-PRIMARY",
        "P7-SPLIT-QPDF-EMPTY",
        "P7-MERGE-QPDF-TOXIC-TEMPLATE",
        "P7-MERGE-QPDF-EMPTY-CLEAN-P1",
        "P7-LINEARIZE-QPDF-TOXIC",
        "P7-LINEARIZE-QPDF-INCR",
    )
    if is_qpdf_cmd:
        if metrics["cli_rc"] not in (0, 3):
            return "unexpected"
    else:
        if metrics["cli_rc"] != 0:
            return "unexpected"
    if metrics["output_qpdf_check_rc"] not in (0, 3):
        return "unexpected"
    if metrics["output_page_count"] != expected_page_count:
        return "unexpected"
    if metrics["output_visible_preserved"] is not True:
        return "unexpected"
    if metrics["output_embedded_file_count"] != expected_embed_count:
        return "unexpected"
    if check_linearized:
        if metrics["output_linearized"] is not True or metrics["output_eof_count"] != 2:
            return "unexpected"
    else:
        if metrics["output_eof_count"] != 1:
            return "unexpected"

    detected = _detected_leak_tuple(metrics["leaks_detected"])

    if scenario_id == "P7-SPLIT-QPDF-PRIMARY":
        if detected == ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "xmp_creator"):
            return "catalog_all5_inherited_on_split"
        return "unexpected"

    if scenario_id == "P7-SPLIT-QPDF-EMPTY":
        if detected == ():
            return "clean_zero_leak_split"
        return "unexpected"

    if scenario_id == "P7-SPLIT-PDFSEPARATE":
        if detected == ("embedded_file", "info_author", "xmp_creator"):
            return "partial_catalog_and_embed_inherited_on_split"
        return "unexpected"

    if scenario_id == "P7-SPLIT-GS-PDFWRITE":
        if detected == ("embedded_file", "info_author", "openaction_js"):
            return "partial_catalog_and_embed_inherited_on_split"
        return "unexpected"

    if scenario_id == "P7-MERGE-QPDF-TOXIC-TEMPLATE":
        if detected == ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "xmp_creator"):
            return "catalog_all5_inherited_zero_toxic_pages"
        return "unexpected"

    if scenario_id == "P7-MERGE-QPDF-EMPTY-CLEAN-P1":
        if detected == ():
            return "clean_zero_leak_merge"
        return "unexpected"

    if scenario_id in ("P7-MERGE-PDFUNITE-CLEAN-TOXIC", "P7-MERGE-PDFUNITE-TOXIC-FIRST"):
        if detected == ("embedded_file", "page2_body"):
            return "pdfunite_embed_carried_over"
        return "unexpected"

    if scenario_id in ("P7-MERGE-GS-CLEAN-TOXIC", "P7-MERGE-GS-TOXIC-FIRST"):
        if detected == ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "page2_body"):
            return "gs_catalog_embed_js_carried_over"
        return "unexpected"

    if scenario_id == "P7-LINEARIZE-QPDF-TOXIC":
        if detected == (
            "embedded_file",
            "info_author",
            "openaction_js",
            "outline_bookmark",
            "page2_body",
            "xmp_creator",
        ):
            return "linearize_preserved_all6_leaks"
        return "unexpected"

    if scenario_id == "P7-LINEARIZE-QPDF-INCR":
        if detected == ():
            return "linearize_purged_incremental_history"
        return "unexpected"

    return "unexpected"


def _scenario_internally_passes(sc: dict) -> bool:
    recomputed = classify_scenario_outcome(
        sc["id"],
        sc["expected_page_count"],
        sc["expected_embed_count"],
        sc["check_linearized"],
        sc["metrics"],
    )
    detected_ok = list(_detected_leak_tuple(sc["metrics"]["leaks_detected"])) == sc["expected_leaks"]
    return (
        sc["source_precheck_ok"] is True
        and detected_ok
        and sc["observed_outcome"] == recomputed
        and sc["outcome_ok"] is (recomputed == sc["expected_outcome"])
        and sc["outcome_ok"] is True
        and sc["scenario_passed"] is True
    )


def evaluate_study_summary(scenarios: list[dict], sources: list[dict], environment: dict[str, str]) -> dict:
    """Recompute all aggregate Phase 7 counters and causal invariants directly from raw scenario records."""
    by_id = {sc["id"]: sc for sc in scenarios}
    canonical_ids = [spec[0] for spec in SCENARIO_SPECS]
    ids_exact = [sc["id"] for sc in scenarios] == canonical_ids

    source_precheck_ok_count = sum(1 for sc in scenarios if sc["source_precheck_ok"] is True)
    scenarios_passed = sum(1 for sc in scenarios if _scenario_internally_passes(sc))

    split_group = [sc for sc in scenarios if sc["group"] == "split_catalog_inheritance"]
    split_leaking_catalog_count = sum(
        1
        for sc in split_group
        if sc["source_precheck_ok"] is True
        and sc["metrics"]["cli_rc"] in (0, 3)
        and sc["metrics"]["output_page_count"] == 1
        and any(sc["metrics"]["leaks_detected"][k] is True for k in CATALOG_LEAK_KEYS)
    )

    sc_split_empty = by_id.get("P7-SPLIT-QPDF-EMPTY")
    split_qpdf_empty_zero_leaks = (
        sc_split_empty is not None
        and _scenario_internally_passes(sc_split_empty)
        and _detected_leak_tuple(sc_split_empty["metrics"]["leaks_detected"]) == ()
        and sc_split_empty["metrics"]["output_embedded_file_count"] == 0
    )

    merge_group = [sc for sc in scenarios if sc["group"] == "merge_cross_doc_contamination"]
    sc_toxic_tpl = by_id.get("P7-MERGE-QPDF-TOXIC-TEMPLATE")
    merge_qpdf_toxic_template_leaked_all5 = (
        sc_toxic_tpl is not None
        and _scenario_internally_passes(sc_toxic_tpl)
        and all(sc_toxic_tpl["metrics"]["leaks_detected"][k] is True for k in CATALOG_LEAK_KEYS)
        and sc_toxic_tpl["metrics"]["output_embedded_file_count"] == 1
    )

    sc_merge_empty = by_id.get("P7-MERGE-QPDF-EMPTY-CLEAN-P1")
    merge_qpdf_empty_zero_leaks = (
        sc_merge_empty is not None
        and _scenario_internally_passes(sc_merge_empty)
        and _detected_leak_tuple(sc_merge_empty["metrics"]["leaks_detected"]) == ()
        and sc_merge_empty["metrics"]["output_embedded_file_count"] == 0
    )

    sc_pu_ct = by_id.get("P7-MERGE-PDFUNITE-CLEAN-TOXIC")
    sc_pu_tc = by_id.get("P7-MERGE-PDFUNITE-TOXIC-FIRST")
    pdfunite_embed_carried_both_orders = (
        sc_pu_ct is not None
        and sc_pu_tc is not None
        and _scenario_internally_passes(sc_pu_ct)
        and _scenario_internally_passes(sc_pu_tc)
        and sc_pu_ct["metrics"]["leaks_detected"]["embedded_file"] is True
        and sc_pu_tc["metrics"]["leaks_detected"]["embedded_file"] is True
        and sc_pu_ct["metrics"]["leaks_detected"] == sc_pu_tc["metrics"]["leaks_detected"]
    )

    sc_gs_ct = by_id.get("P7-MERGE-GS-CLEAN-TOXIC")
    sc_gs_tc = by_id.get("P7-MERGE-GS-TOXIC-FIRST")
    gs_js_and_embed_carried_both_orders = (
        sc_gs_ct is not None
        and sc_gs_tc is not None
        and _scenario_internally_passes(sc_gs_ct)
        and _scenario_internally_passes(sc_gs_tc)
        and sc_gs_ct["metrics"]["leaks_detected"]["embedded_file"] is True
        and sc_gs_ct["metrics"]["leaks_detected"]["openaction_js"] is True
        and sc_gs_ct["metrics"]["leaks_detected"] == sc_gs_tc["metrics"]["leaks_detected"]
    )

    merge_order_symmetry_verified = pdfunite_embed_carried_both_orders and gs_js_and_embed_carried_both_orders

    sc_lin_toxic = by_id.get("P7-LINEARIZE-QPDF-TOXIC")
    linearize_preserved_all6_toxic_leaks = (
        sc_lin_toxic is not None
        and _scenario_internally_passes(sc_lin_toxic)
        and sc_lin_toxic["metrics"]["output_linearized"] is True
    )

    sc_lin_incr = by_id.get("P7-LINEARIZE-QPDF-INCR")
    linearize_purged_incremental_history = (
        sc_lin_incr is not None
        and _scenario_internally_passes(sc_lin_incr)
        and sc_lin_incr["metrics"]["output_linearized"] is True
        and sc_lin_incr["metrics"]["leaks_detected"]["incremental_history"] is False
    )

    verification_passed = (
        ids_exact
        and len(scenarios) == EXPECTED_TOTAL_SCENARIOS
        and source_precheck_ok_count == EXPECTED_TOTAL_SCENARIOS
        and scenarios_passed == EXPECTED_TOTAL_SCENARIOS
        and len(split_group) == EXPECTED_GROUP_COUNTS["split_catalog_inheritance"]
        and split_leaking_catalog_count == 3
        and split_qpdf_empty_zero_leaks
        and len(merge_group) == EXPECTED_GROUP_COUNTS["merge_cross_doc_contamination"]
        and merge_qpdf_toxic_template_leaked_all5
        and merge_qpdf_empty_zero_leaks
        and merge_order_symmetry_verified
        and linearize_preserved_all6_toxic_leaks
        and linearize_purged_incremental_history
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "study": STUDY_NAME,
        "environment": environment,
        "sources": sources,
        "scenarios": scenarios,
        "summary": {
            "expected_total_scenarios": EXPECTED_TOTAL_SCENARIOS,
            "total_scenarios": len(scenarios),
            "ids_exact": ids_exact,
            "source_precheck_ok_count": source_precheck_ok_count,
            "scenarios_passed": scenarios_passed,
            "split_scenarios": len(split_group),
            "split_leaking_catalog_count": split_leaking_catalog_count,
            "split_qpdf_empty_zero_leaks": split_qpdf_empty_zero_leaks,
            "merge_scenarios": len(merge_group),
            "merge_qpdf_toxic_template_leaked_all5": merge_qpdf_toxic_template_leaked_all5,
            "merge_qpdf_empty_zero_leaks": merge_qpdf_empty_zero_leaks,
            "merge_order_symmetry_verified": merge_order_symmetry_verified,
            "pdfunite_embed_carried_both_orders": pdfunite_embed_carried_both_orders,
            "gs_js_and_embed_carried_both_orders": gs_js_and_embed_carried_both_orders,
            "linearize_preserved_all6_toxic_leaks": linearize_preserved_all6_toxic_leaks,
            "linearize_purged_incremental_history": linearize_purged_incremental_history,
            "verification_passed": verification_passed,
        },
    }


def _build_scenario_cmd(
    sid: str,
    src_paths: dict[str, Path],
    out_path: Path,
    bins: dict[str, str],
) -> tuple[list[str], Path]:
    clean = str(src_paths["SRC-CLEAN-1P"])
    toxic = str(src_paths["SRC-TOXIC-2P"])
    incr = str(src_paths["SRC-INCR-1P"])
    if sid == "P7-SPLIT-QPDF-PRIMARY":
        return ([bins["qpdf"], toxic, "--pages", toxic, "1", "--", str(out_path)], out_path)
    if sid == "P7-SPLIT-QPDF-EMPTY":
        return ([bins["qpdf"], "--empty", "--pages", toxic, "1", "--", str(out_path)], out_path)
    if sid == "P7-SPLIT-PDFSEPARATE":
        pattern = out_path.with_name(f"{out_path.stem}_%d.pdf")
        return ([bins["pdfseparate"], "-f", "1", "-l", "1", toxic, str(pattern)], out_path.with_name(f"{out_path.stem}_1.pdf"))
    if sid == "P7-SPLIT-GS-PDFWRITE":
        return (
            [
                bins["gs"],
                "-q",
                "-dNOPAUSE",
                "-dBATCH",
                "-sDEVICE=pdfwrite",
                "-dFirstPage=1",
                "-dLastPage=1",
                f"-sOutputFile={out_path}",
                toxic,
            ],
            out_path,
        )
    if sid == "P7-MERGE-QPDF-TOXIC-TEMPLATE":
        return ([bins["qpdf"], toxic, "--pages", clean, "1", "--", str(out_path)], out_path)
    if sid == "P7-MERGE-QPDF-EMPTY-CLEAN-P1":
        return ([bins["qpdf"], "--empty", "--pages", clean, "1", toxic, "1", "--", str(out_path)], out_path)
    if sid == "P7-MERGE-PDFUNITE-CLEAN-TOXIC":
        return ([bins["pdfunite"], clean, toxic, str(out_path)], out_path)
    if sid == "P7-MERGE-GS-CLEAN-TOXIC":
        return ([bins["gs"], "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfwrite", f"-sOutputFile={out_path}", clean, toxic], out_path)
    if sid == "P7-MERGE-PDFUNITE-TOXIC-FIRST":
        return ([bins["pdfunite"], toxic, clean, str(out_path)], out_path)
    if sid == "P7-MERGE-GS-TOXIC-FIRST":
        return ([bins["gs"], "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfwrite", f"-sOutputFile={out_path}", toxic, clean], out_path)
    if sid == "P7-LINEARIZE-QPDF-TOXIC":
        return ([bins["qpdf"], "--linearize", toxic, str(out_path)], out_path)
    if sid == "P7-LINEARIZE-QPDF-INCR":
        return ([bins["qpdf"], "--linearize", incr, str(out_path)], out_path)
    raise ValueError(f"Unsupported Phase 7 scenario ID: {sid!r}")


def run_pdf_merge_split_hygiene_study(write_reports: bool = True) -> dict:
    """Execute live local qpdf/Poppler/Ghostscript split, merge, and linearization measurements."""
    environment = _collect_environment()
    bins = {k: _require_tool(k) for k in ("qpdf", "gs", "pdfseparate", "pdfunite", "pdfdetach", "pdfinfo", "pdftotext")}

    if frozenset(spec[0] for spec in SCENARIO_SPECS) != EXPECTED_SCENARIO_IDS:
        raise RuntimeError("SCENARIO_SPECS IDs drifted from EXPECTED_SCENARIO_IDS.")

    source_blobs = build_synthetic_source_blobs()
    expected_source_baselines = {
        "SRC-CLEAN-1P": (1, 1, (), ("Public Clean Document Page 1",), 0),
        "SRC-TOXIC-2P": (
            2,
            1,
            ("embedded_file", "info_author", "openaction_js", "outline_bookmark", "page2_body", "xmp_creator"),
            ("Public Cover Page Only",),
            1,
        ),
        "SRC-INCR-1P": (1, 2, ("incremental_history",), ("Final Public Revision",), 0),
    }

    sources_meta: list[dict] = []
    source_ok_map: dict[str, bool] = {}
    scenarios: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="sophon-p7-ms-") as td:
        td_path = Path(td)
        src_paths: dict[str, Path] = {}

        for src_id in SOURCE_IDS:
            raw = source_blobs[src_id]
            fp = td_path / f"{src_id}.pdf"
            fp.write_bytes(raw)
            src_paths[src_id] = fp
            exp_pages, exp_eof, exp_leaks, exp_vis, exp_emb = expected_source_baselines[src_id]
            info = _inspect_pdf_artifact(fp, exp_vis, False, bins)
            obs_leaks = _detected_leak_tuple(info["leaks_detected"])
            ok = (
                info["output_qpdf_check_rc"] in (0, 3)
                and info["output_page_count"] == exp_pages
                and info["output_eof_count"] == exp_eof
                and info["output_visible_preserved"] is True
                and info["output_embedded_file_count"] == exp_emb
                and obs_leaks == exp_leaks
            )
            source_ok_map[src_id] = ok
            sources_meta.append({
                "id": src_id,
                "bytes": len(raw),
                "sha256": _sha256_bytes(raw),
                "pages": info["output_page_count"],
                "eof_count": info["output_eof_count"],
                "baseline_leaks": list(obs_leaks),
            })

        for spec in SCENARIO_SPECS:
            (
                sid,
                group,
                op_label,
                src_ids,
                exp_pages,
                exp_vis,
                exp_leaks,
                exp_emb,
                check_lin,
                exp_outcome,
                description,
            ) = spec

            src_pre_ok = all(source_ok_map[s] for s in src_ids)
            out_stub = td_path / f"{sid}_out.pdf"
            cmd, actual_out = _build_scenario_cmd(sid, src_paths, out_stub, bins)
            proc = _run_cmd(cmd)
            if proc.returncode not in (0, 3) or not actual_out.is_file():
                raise RuntimeError(
                    f"CLI failed for {sid} (rc={proc.returncode}): "
                    f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
                )

            insp = _inspect_pdf_artifact(actual_out, exp_vis, check_lin, bins)
            metrics = {
                "cli_rc": proc.returncode,
                **insp,
            }
            obs_outcome = classify_scenario_outcome(sid, exp_pages, exp_emb, check_lin, metrics)
            detected_ok = _detected_leak_tuple(metrics["leaks_detected"]) == exp_leaks
            outcome_ok = obs_outcome == exp_outcome and detected_ok
            scenario_passed = src_pre_ok and outcome_ok

            scenarios.append({
                "id": sid,
                "group": group,
                "operation_label": op_label,
                "source_ids": list(src_ids),
                "expected_page_count": exp_pages,
                "expected_visible_markers": list(exp_vis),
                "expected_leaks": list(exp_leaks),
                "expected_embed_count": exp_emb,
                "check_linearized": check_lin,
                "description": description,
                "source_precheck_ok": src_pre_ok,
                "metrics": metrics,
                "expected_outcome": exp_outcome,
                "observed_outcome": obs_outcome,
                "outcome_ok": outcome_ok,
                "scenario_passed": scenario_passed,
            })

    report = evaluate_study_summary(scenarios, sources_meta, environment)
    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_merge_split_hygiene_markdown(report), encoding="utf-8")
    return report


def _md_escape(text: str) -> str:
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _md_code(text: str) -> str:
    safe = _md_escape(text)
    ticks = "`"
    while ticks in safe:
        ticks += "`"
    if safe.startswith("`") or safe.endswith("`"):
        return f"{ticks} {safe} {ticks}"
    return f"{ticks}{safe}{ticks}"


def _format_leak_list(leaks_detected: dict[str, bool]) -> str:
    short_names = {
        "page2_body": "Page2",
        "info_author": "/Info",
        "xmp_creator": "XMP-creator",
        "embedded_file": "/EmbeddedFiles",
        "outline_bookmark": "/Outlines",
        "openaction_js": "JS action",
        "incremental_history": "Incr %%EOF",
    }
    found = [short_names[k] for k in sorted(leaks_detected) if leaks_detected[k] is True]
    if not found:
        return "**0 leaks**"
    return ", ".join(_md_code(x) for x in found)


def _finding_cell(sc: dict) -> str:
    if _scenario_internally_passes(sc):
        return _md_escape(sc["description"])
    obs = classify_scenario_outcome(
        sc["id"],
        sc["expected_page_count"],
        sc["expected_embed_count"],
        sc["check_linearized"],
        sc["metrics"],
    )
    return (
        f"**MISMATCH** (precheck={sc['source_precheck_ok']}, expected `{sc['expected_outcome']}`, "
        f"observed `{obs}`). Target: {_md_escape(sc['description'])}"
    )


def render_merge_split_hygiene_markdown(report: dict) -> str:
    s = report["summary"]
    env = report["environment"]
    scenarios = report["scenarios"]

    def _ratio(num: int, den: int) -> str:
        return _md_code(f"{num}/{den}")

    group_a = [sc for sc in scenarios if sc["group"] == "split_catalog_inheritance"]
    group_b = [sc for sc in scenarios if sc["group"] == "merge_cross_doc_contamination"]
    group_c = [sc for sc in scenarios if sc["group"] == "merge_order_symmetry"]
    group_d = [sc for sc in scenarios if sc["group"] == "linearize_and_incremental_history"]

    all_split_verified = len(group_a) == EXPECTED_GROUP_COUNTS["split_catalog_inheritance"] and all(
        _scenario_internally_passes(sc) for sc in group_a
    )
    split_intro_clause = (
        f"**{s['split_leaking_catalog_count']}/{s['split_scenarios']}** Page-1-only extraction "
        f"workflows silently leaked catalog-level secrets (including extractable `/EmbeddedFiles` attachments) from the "
        f"source PDF into the 1-page output; only `qpdf --empty --pages` achieved zero leaks "
        f"(verified = **{_md_code('YES')}**)."
        if all_split_verified
        else f"**{s['split_leaking_catalog_count']}/{s['split_scenarios']}** Page-1-only extraction "
        f"workflows leaked catalog-level secrets; `qpdf --empty --pages` zero-leak verified = "
        f"**{_md_code('YES' if s['split_qpdf_empty_zero_leaks'] else 'NO')}**."
    )
    template_intro_clause = (
        f"using a confidential PDF as `qpdf`'s primary template copied all 5 catalog leaks onto a clean PDF even when "
        f"zero confidential pages were selected (verified = **{_md_code('YES')}**)"
        if s["merge_qpdf_toxic_template_leaked_all5"]
        else f"`qpdf` primary-template 5-leak check verified = **{_md_code('NO')}**"
    )
    order_sym_clause = (
        f"while both `pdfunite` and Ghostscript carried embedded attachments (and Ghostscript also carried "
        f"the `/JavaScript` action payload under non-standard Catalog `/A`) regardless of input order "
        f"(order symmetry = **{_md_code('YES')}**)."
        if s["merge_order_symmetry_verified"]
        else f"and merge order-symmetry verification = **{_md_code('NO')}** "
        f"(`pdfunite` = **{_md_code('YES' if s['pdfunite_embed_carried_both_orders'] else 'NO')}**, "
        f"`gs` = **{_md_code('YES' if s['gs_js_and_embed_carried_both_orders'] else 'NO')}**)."
    )

    lines = [
        "# Phase 7 PDF Page-Splitting, Cross-Document Merging & Linearization Hygiene Study",
        "",
        (
            f"> **Measured Host Environment**: {_md_code(env['qpdf'])} · {_md_code(env['gs'])} · "
            f"{_md_code(env['pdfseparate'])} · {_md_code(env['pdfunite'])} · {_md_code(env['pdfdetach'])} · "
            f"{_md_code(env['pdfinfo'])} · {_md_code(env['pdftotext'])} · "
            f"{_md_code(env['python'])}. Machine-readable data: "
            f"[`pdf-merge-split-hygiene-study.json`](pdf-merge-split-hygiene-study.json)."
        ),
        "",
        (
            f"Across **{s['total_scenarios']}** deterministic synthetic PDF split, merge, and linearization scenarios evaluated "
            f"live with local `qpdf`, Poppler (`pdfseparate`, `pdfunite`, `pdfdetach`, `pdfinfo`, `pdftotext`), and Ghostscript "
            f"(`gs -sDEVICE=pdfwrite`), {split_intro_clause} On cross-document merges, "
            f"{template_intro_clause}, {order_sym_clause}"
        ),
        "",
        "## 1. Study Summary",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total deterministic PDF split/merge/linearization scenarios (`expected {s['expected_total_scenarios']}`) | **{_md_code(str(s['total_scenarios']))}** ({_md_code('PASS' if s['ids_exact'] else 'FAIL')}) |",
        f"| Deterministic synthetic source pre-checks verified | **{_ratio(s['source_precheck_ok_count'], s['total_scenarios'])}** |",
        f"| Page-1-only split workflows leaking catalog-level secrets | **{_ratio(s['split_leaking_catalog_count'], s['split_scenarios'])}** |",
        f"| Safe split idiom (`qpdf --empty --pages toxic.pdf 1 --`) achieved 0 leaks & 0 attachments | **{_md_code('YES' if s['split_qpdf_empty_zero_leaks'] else 'NO')}** |",
        f"| `qpdf` primary-template trap copied 5/5 catalog leaks with 0 toxic pages selected | **{_md_code('YES' if s['merge_qpdf_toxic_template_leaked_all5'] else 'NO')}** |",
        f"| Safe merge idiom (`qpdf --empty --pages clean.pdf 1 toxic.pdf 1 --`) achieved 0 leaks | **{_md_code('YES' if s['merge_qpdf_empty_zero_leaks'] else 'NO')}** |",
        f"| `pdfunite` carried `/EmbeddedFiles` in both input orders (`clean+toxic` & `toxic+clean`) | **{_md_code('YES' if s['pdfunite_embed_carried_both_orders'] else 'NO')}** |",
        f"| Ghostscript `pdfwrite` carried `/EmbeddedFiles` + `/JavaScript` payload in both input orders | **{_md_code('YES' if s['gs_js_and_embed_carried_both_orders'] else 'NO')}** |",
        f"| `qpdf --linearize` preserved 6/6 toxic leaks (linearization ≠ sanitization) | **{_md_code('YES' if s['linearize_preserved_all6_toxic_leaks'] else 'NO')}** |",
        f"| `qpdf --linearize` purged overwritten incremental `%%EOF` shadow history | **{_md_code('YES' if s['linearize_purged_incremental_history'] else 'NO')}** |",
        f"| Overall Phase 7 merge/split/linearization verification gate | **{'PASS' if s['verification_passed'] else 'FAIL'}** |",
        "",
        "## 2. Group A — Page-1-Only Extraction (`split_catalog_inheritance`)",
        "",
        "| Scenario ID | Operation | Pages | Attachments (`pdfdetach`) | Surviving Leaks | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | --- | :---: | --- |",
    ]

    for sc in group_a:
        m = sc["metrics"]
        passed = _scenario_internally_passes(sc)
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_code(sc['operation_label'])} | `{m['output_page_count']}` | "
            f"`{m['output_embedded_file_count']}` | {_format_leak_list(m['leaks_detected'])} | "
            f"{'PASS' if passed else 'FAIL'} | {_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 3. Group B & C — Cross-Document Merge Contamination & Input-Order Symmetry",
        "",
        "| Scenario ID | Operation | Pages | Attachments (`pdfdetach`) | Surviving Leaks | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | --- | :---: | --- |",
    ])
    for sc in [*group_b, *group_c]:
        m = sc["metrics"]
        passed = _scenario_internally_passes(sc)
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_code(sc['operation_label'])} | `{m['output_page_count']}` | "
            f"`{m['output_embedded_file_count']}` | {_format_leak_list(m['leaks_detected'])} | "
            f"{'PASS' if passed else 'FAIL'} | {_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 4. Group D — Linearization & Incremental `%%EOF` Shadow History",
        "",
        "| Scenario ID | Operation | Pages · `%%EOF` | Linearized | Attachments | Surviving Leaks | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | --- | :---: | --- |",
    ])
    for sc in group_d:
        m = sc["metrics"]
        passed = _scenario_internally_passes(sc)
        lin_lbl = _md_code("YES" if m["output_linearized"] is True else "NO")
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_code(sc['operation_label'])} | `{m['output_page_count']}` · `{m['output_eof_count']}` | "
            f"{lin_lbl} | `{m['output_embedded_file_count']}` | {_format_leak_list(m['leaks_detected'])} | "
            f"{'PASS' if passed else 'FAIL'} | {_finding_cell(sc)} |"
        )

    takeaways: list[str] = []
    if all_split_verified:
        takeaways.append(
            "- **Always start `qpdf` page extraction from `--empty` (`qpdf --empty --pages src.pdf 1 -- out.pdf`)**: "
            "Using `src.pdf` as `qpdf`'s primary input inherited all 5 catalog leaks (`/Info`, XMP, `/EmbeddedFiles`, "
            "`/Outlines`, `/OpenAction /JavaScript`), while both `pdfseparate` and `gs -dFirstPage=1 -dLastPage=1` "
            "carried extractable `/EmbeddedFiles` attachments (and Ghostscript also retained `/Info` and the `/JavaScript` "
            "payload rewritten under non-standard Catalog `/A`) into the 1-page output."
        )
    else:
        takeaways.append(
            f"- **Split catalog-leak summary**: **{s['split_leaking_catalog_count']}/{s['split_scenarios']}** split "
            f"workflows leaked catalog data; `qpdf --empty` zero-leak verified = **{_md_code('YES' if s['split_qpdf_empty_zero_leaks'] else 'NO')}**."
        )

    if s["merge_qpdf_toxic_template_leaked_all5"] and s["merge_qpdf_empty_zero_leaks"]:
        takeaways.append(
            "- **Never use a confidential PDF as `qpdf`'s primary input template when assembling clean pages**: "
            "`qpdf toxic.pdf --pages clean.pdf 1 -- out.pdf` copied 5/5 catalog leaks onto `clean.pdf` despite selecting "
            "0 pages from `toxic.pdf`, whereas `qpdf --empty --pages clean.pdf 1 toxic.pdf 1 -- out.pdf` yielded 0 leaks."
        )
    else:
        takeaways.append(
            f"- **Primary-template merge check**: template leak verified = **{_md_code('YES' if s['merge_qpdf_toxic_template_leaked_all5'] else 'NO')}**, "
            f"`--empty` clean merge = **{_md_code('YES' if s['merge_qpdf_empty_zero_leaks'] else 'NO')}**."
        )

    if s["merge_order_symmetry_verified"]:
        takeaways.append(
            "- **Merging a clean cover PDF first does NOT shield downstream recipients in `pdfunite` or Ghostscript**: "
            "`pdfunite` carried `/EmbeddedFiles` (`secret-appendix.txt`) and Ghostscript `pdfwrite` carried `/Info` "
            "(mirrored into regenerated XMP), `/EmbeddedFiles`, `/Outlines`, and the `/JavaScript` action payload "
            "(rewritten under non-standard Catalog `/A`) identically in both `clean+toxic` and `toxic+clean` orders."
        )
    else:
        takeaways.append(
            f"- **Merge order symmetry check**: verified = **{_md_code('YES' if s['merge_order_symmetry_verified'] else 'NO')}**."
        )

    if s["linearize_preserved_all6_toxic_leaks"] and s["linearize_purged_incremental_history"]:
        takeaways.append(
            "- **Linearization (`qpdf --linearize`) purges overwritten `%%EOF` shadow history, NOT live catalog/page leaks**: "
            "Fast Web View reconstruction eliminated the overwritten Rev-1 stream on `SRC-INCR-1P` (`0` leaks), yet preserved "
            "6/6 live catalog and page leaks on `SRC-TOXIC-2P`."
        )
    else:
        takeaways.append(
            f"- **Linearization split**: toxic leaks preserved = **{_md_code('YES' if s['linearize_preserved_all6_toxic_leaks'] else 'NO')}**, "
            f"incremental history purged = **{_md_code('YES' if s['linearize_purged_incremental_history'] else 'NO')}**."
        )

    takeaways.append(
        "- **Scope boundary**: Measurements cover deterministic synthetic PDF 1.4 fixtures processed with local `qpdf`, "
        "Poppler (`pdfseparate`, `pdfunite`, `pdfdetach`, `pdfinfo`, `pdftotext`), and Ghostscript (`pdfwrite`). "
        "Page-level redaction leaks inside kept pages (e.g., `/CropBox` or black-rectangle overlays) are not removed by "
        "`qpdf --empty --pages` and require Phase 4 sanitization/rasterization."
    )

    lines.extend([
        "",
        "## 5. Key Engineering Takeaways & Measurement Boundaries",
        "",
        *takeaways,
        "",
        "## 6. Reproduce Locally",
        "",
        "```bash",
        "# Re-run live local qpdf + Poppler + Ghostscript merge/split/linearization study (12 scenarios)",
        "python3 scripts/run_pdf_merge_split_hygiene_study.py",
        "",
        "# Re-run live study without overwriting committed results/",
        "python3 scripts/run_pdf_merge_split_hygiene_study.py --no-write",
        "",
        "# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs",
        "python3 scripts/run_pdf_merge_split_hygiene_study.py --check",
        "```",
        "",
    ])
    return "\n".join(lines)


def _validate_metrics_schema(metrics: object, check_linearized: bool, label: str) -> None:
    if not isinstance(metrics, dict) or frozenset(metrics.keys()) != METRICS_KEYS:
        raise ValueError(f"{label}: metrics keys drifted from canonical METRICS_KEYS.")
    for ik in ("cli_rc", "output_qpdf_check_rc"):
        if not (_is_strict_int(metrics[ik]) and 0 <= metrics[ik] <= 255):
            raise ValueError(f"{label}: invalid exit code {ik}.")
    if not (_is_strict_int(metrics["output_bytes"]) and 100 <= metrics["output_bytes"] <= 10_000_000):
        raise ValueError(f"{label}: invalid output_bytes.")
    if not (_is_strict_int(metrics["output_page_count"]) and 1 <= metrics["output_page_count"] <= 100):
        raise ValueError(f"{label}: invalid output_page_count.")
    if not _is_strict_bool(metrics["output_visible_preserved"]):
        raise ValueError(f"{label}: output_visible_preserved must be bool.")
    if not (_is_strict_int(metrics["output_embedded_file_count"]) and 0 <= metrics["output_embedded_file_count"] <= 100):
        raise ValueError(f"{label}: invalid output_embedded_file_count.")
    if check_linearized:
        if not _is_strict_bool(metrics["output_linearized"]):
            raise ValueError(f"{label}: output_linearized must be bool when check_linearized is True.")
    else:
        if metrics["output_linearized"] is not None:
            raise ValueError(f"{label}: output_linearized must be None when check_linearized is False.")
    if not (_is_strict_int(metrics["output_eof_count"]) and 1 <= metrics["output_eof_count"] <= 20):
        raise ValueError(f"{label}: invalid output_eof_count.")

    leaks = metrics["leaks_detected"]
    if not isinstance(leaks, dict) or frozenset(leaks.keys()) != LEAK_KEYS:
        raise ValueError(f"{label}: leaks_detected keys drifted from canonical LEAK_KEYS.")
    if not all(_is_strict_bool(leaks[k]) for k in LEAK_KEYS):
        raise ValueError(f"{label}: leaks_detected values must all be strict booleans.")
    if metrics["output_embedded_file_count"] > 0 and leaks["embedded_file"] is False:
        raise ValueError(f"{label}: output_embedded_file_count > 0 contradicts leaks_detected.embedded_file == False.")


def verify_committed_artifacts(
    json_path: Path | None = None,
    md_path: Path | None = None,
) -> dict:
    """Strictly validate committed Phase 7 JSON invariants and byte-exact Markdown parity."""
    target_json = OUT_JSON_PATH if json_path is None else json_path
    target_md = OUT_MD_PATH if md_path is None else md_path
    if not target_json.is_file() or not target_md.is_file():
        raise FileNotFoundError("Committed Phase 7 study artifacts are missing.")
    committed_json = json.loads(target_json.read_text(encoding="utf-8"))
    committed_md = target_md.read_text(encoding="utf-8")

    if not isinstance(committed_json, dict) or frozenset(committed_json.keys()) != ROOT_KEYS:
        raise ValueError("Committed Phase 7 JSON root keys drifted from canonical ROOT_KEYS.")
    if committed_json["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {committed_json['schema_version']!r}")
    if committed_json["study"] != STUDY_NAME:
        raise ValueError(f"Unexpected study identifier: {committed_json['study']!r}")

    env = committed_json["environment"]
    if (
        not isinstance(env, dict)
        or frozenset(env.keys()) != frozenset(REQUIRED_ENV_KEYS)
        or not all(_is_clean_single_line_str(env[k]) for k in REQUIRED_ENV_KEYS)
    ):
        raise ValueError("Committed Phase 7 JSON has missing, extra, or invalid environment metadata.")

    sources = committed_json["sources"]
    if not isinstance(sources, list) or not all(isinstance(x, dict) for x in sources):
        raise ValueError("Committed Phase 7 JSON missing valid sources list.")
    if [x.get("id") for x in sources] != list(SOURCE_IDS):
        raise ValueError("Committed Phase 7 JSON sources do not match canonical SOURCE_IDS order.")

    live_blobs = build_synthetic_source_blobs()
    expected_src_meta = {
        "SRC-CLEAN-1P": (1, 1, []),
        "SRC-TOXIC-2P": (2, 1, ["embedded_file", "info_author", "openaction_js", "outline_bookmark", "page2_body", "xmp_creator"]),
        "SRC-INCR-1P": (1, 2, ["incremental_history"]),
    }
    for src in sources:
        if frozenset(src.keys()) != SOURCE_KEYS:
            raise ValueError(f"Source {src.get('id')!r} keys drifted from SOURCE_KEYS.")
        sid = src["id"]
        raw = live_blobs[sid]
        exp_p, exp_eof, exp_bl = expected_src_meta[sid]
        if (
            not _is_strict_int(src["bytes"])
            or src["bytes"] != len(raw)
            or src["sha256"] != _sha256_bytes(raw)
            or not _is_strict_int(src["pages"])
            or src["pages"] != exp_p
            or not _is_strict_int(src["eof_count"])
            or src["eof_count"] != exp_eof
            or src["baseline_leaks"] != exp_bl
        ):
            raise ValueError(f"Committed source metadata drift for {sid}.")

    scenarios = committed_json["scenarios"]
    if not isinstance(scenarios, list) or not all(isinstance(sc, dict) for sc in scenarios):
        raise ValueError("Committed Phase 7 JSON missing valid scenarios list.")

    canonical_ids = [spec[0] for spec in SCENARIO_SPECS]
    if [sc.get("id") for sc in scenarios] != canonical_ids:
        raise ValueError("Committed Phase 7 JSON scenarios do not match canonical SCENARIO_SPECS order.")

    specs_by_id = {spec[0]: spec for spec in SCENARIO_SPECS}
    for sc in scenarios:
        if frozenset(sc.keys()) != SCENARIO_KEYS:
            raise ValueError(f"Scenario {sc.get('id')!r} keys drifted from canonical SCENARIO_KEYS.")
        sid = sc["id"]
        spec = specs_by_id[sid]
        (
            _sid,
            group,
            op_label,
            src_ids,
            exp_pages,
            exp_vis,
            exp_leaks,
            exp_emb,
            check_lin,
            exp_outcome,
            description,
        ) = spec

        if (
            sc["group"] not in VALID_GROUPS
            or sc["group"] != group
            or sc["operation_label"] != op_label
            or sc["source_ids"] != list(src_ids)
            or not _is_strict_int(sc["expected_page_count"])
            or sc["expected_page_count"] != exp_pages
            or sc["expected_visible_markers"] != list(exp_vis)
            or sc["expected_leaks"] != list(exp_leaks)
            or not _is_strict_int(sc["expected_embed_count"])
            or sc["expected_embed_count"] != exp_emb
            or sc["check_linearized"] is not check_lin
            or sc["description"] != description
        ):
            raise ValueError(f"Committed spec metadata drift for {sid}.")

        if not _is_strict_bool(sc["source_precheck_ok"]) or sc["source_precheck_ok"] is not True:
            raise ValueError(f"Committed source_precheck_ok invalid or False for {sid}.")

        _validate_metrics_schema(sc["metrics"], check_lin, sid)

        if sc["expected_outcome"] != exp_outcome:
            raise ValueError(f"{sid}: expected_outcome drifted from SCENARIO_SPECS.")
        if sc["observed_outcome"] not in VALID_OUTCOMES:
            raise ValueError(f"{sid}: invalid observed_outcome {sc['observed_outcome']!r}.")
        recomputed_obs = classify_scenario_outcome(sid, exp_pages, exp_emb, check_lin, sc["metrics"])
        if sc["observed_outcome"] != recomputed_obs:
            raise ValueError(f"{sid}: observed_outcome ({sc['observed_outcome']!r}) != recomputed ({recomputed_obs!r}).")
        detected_ok = list(_detected_leak_tuple(sc["metrics"]["leaks_detected"])) == sc["expected_leaks"]
        expected_ok = (recomputed_obs == exp_outcome) and detected_ok
        if not _is_strict_bool(sc["outcome_ok"]) or sc["outcome_ok"] is not expected_ok:
            raise ValueError(f"{sid}: outcome_ok inconsistent with observed/expected outcomes.")
        if not _is_strict_bool(sc["scenario_passed"]) or sc["scenario_passed"] is not (
            sc["source_precheck_ok"] is True and sc["outcome_ok"] is True
        ):
            raise ValueError(f"{sid}: scenario_passed inconsistent with scenario metrics.")

    summary = committed_json["summary"]
    if not isinstance(summary, dict) or frozenset(summary.keys()) != SUMMARY_KEYS:
        raise ValueError("Committed Phase 7 JSON summary keys drifted from canonical SUMMARY_KEYS.")

    recomputed = evaluate_study_summary(scenarios, sources, env)
    if not _strict_json_equal(recomputed["summary"], summary):
        raise ValueError("Committed Phase 7 JSON summary does not match recomputed aggregates.")
    if not recomputed["summary"]["verification_passed"]:
        raise ValueError("Committed Phase 7 JSON verification_passed is False.")

    expected_md = render_merge_split_hygiene_markdown(committed_json)
    if committed_md != expected_md:
        raise ValueError("Committed Phase 7 Markdown report does not match deterministic renderer byte-for-byte.")
    return committed_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 7 PDF Merge, Split & Linearization Hygiene Study")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed JSON invariants and byte-exact Markdown sync without running external CLIs.",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Run live local CLI study without overwriting results/ artifacts.",
    )
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("FAIL: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        try:
            rep = verify_committed_artifacts()
        except (
            OSError,
            AttributeError,
            ValueError,
            json.JSONDecodeError,
            KeyError,
            TypeError,
            RuntimeError,
            RecursionError,
        ) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        s = rep["summary"]
        print(
            f"OK: committed Phase 7 study verified ({s['total_scenarios']} scenarios, "
            f"{s['scenarios_passed']}/{s['total_scenarios']} passed)."
        )
        return 0

    try:
        report = run_pdf_merge_split_hygiene_study(write_reports=not args.no_write)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    s = report["summary"]
    print(
        f"Phase 7 PDF Merge/Split/Linearization Hygiene Study: "
        f"{s['scenarios_passed']}/{s['total_scenarios']} scenarios passed, "
        f"verification_passed={s['verification_passed']}"
    )
    return 0 if s["verification_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
