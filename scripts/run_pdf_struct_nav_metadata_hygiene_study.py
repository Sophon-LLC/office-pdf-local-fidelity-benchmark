#!/usr/bin/env python3
"""Phase 12: PDF Structure Tree (/StructTreeRoot / Tagged PDF), Accessibility Overrides
(/ActualText, /Alt, /E), Navigation Metadata (/Outlines, /PageLabels, /Dests, /Threads),
Vendor /PieceInfo & Sanitization Survival Study.

Evaluates 12 deterministic synthetic PDF 1.6 scenarios (10 stealth structural/accessibility/
navigation/private-app vectors + 2 visual calibration controls) across 4 local CLI pipelines:
  1. qpdf                     (structural rewrite)
  2. gs_pdfwrite_default      (Ghostscript pdfwrite default)
  3. gs_pdfwrite_no_mc        (Ghostscript pdfwrite -dPreserveMarkedContent=false -dNOOUTLINES)
  4. gs_pdfimage24            (Ghostscript pdfimage24 @ 72 DPI full rasterization)

Pure Python 3 stdlib; zero external Python dependencies.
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
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "results"
JSON_OUT_PATH = RESULTS_DIR / "pdf-struct-nav-metadata-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-STRUCT-NAV-METADATA-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase12-pdf-struct-nav-metadata-hygiene-study"
RENDER_DPI = 72
EXPECTED_PAGE_WIDTH_PX = 612
EXPECTED_PAGE_HEIGHT_PX = 792
PIXEL_DIFF_THRESHOLD = 10
VISIBLE_MIN_DIFF_PIXELS = 250
BASE_VISIBLE_TOKEN = "Public Base Document Line"
VISIBLE_CTRL_TOKEN = "VISIBLE-CALIBRATION-LINE"

STAGES = (
    "original",
    "qpdf",
    "gs_pdfwrite_default",
    "gs_pdfwrite_no_mc",
    "gs_pdfimage24",
)
PIPELINES = STAGES[1:]

_HEX_TOKEN_RE = re.compile(rb"<([0-9A-Fa-f \t\r\n\x0c]+)>")
_STREAM_START_RE = re.compile(rb"stream\r?\n")
_ENDSTREAM_RE = re.compile(rb"(?:\r?\n)?endstream")


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    category: str
    title: str
    description: str
    is_control: bool
    expected_hidden_canaries: tuple[str, ...]
    pdf_bytes: bytes


def _build_pdf_16(objects: dict[int, bytes]) -> bytes:
    """Assemble a deterministic, cross-reference-valid PDF 1.6 binary."""
    out = bytearray(b"%PDF-1.6\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode("ascii") + objects[num] + b"\nendobj\n"
    xref_pos = len(out)
    max_num = max(objects)
    out += f"xref\n0 {max_num + 1}\n0000000000 65535 f \n".encode("ascii")
    for n in range(1, max_num + 1):
        out += f"{offsets[n]:010d} 00000 n \n".encode("ascii")
    out += (
        f"trailer\n<< /Size {max_num + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n"
    ).encode("ascii")
    return bytes(out)


def _stream_obj(data: bytes, extra_dict: str = "") -> bytes:
    extra = f" {extra_dict}" if extra_dict else ""
    return f"<< /Length {len(data)}{extra} >>\nstream\n".encode("ascii") + data + b"\nendstream"


_BASE_STREAM = f"BT /F1 14 Tf 72 720 Td ({BASE_VISIBLE_TOKEN}) Tj ET\n".encode("ascii")


def _base_objects() -> dict[int, bytes]:
    return {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        ),
        4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        5: _stream_obj(_BASE_STREAM),
    }


def _make_struct_tree_pdf(attr_entry: bytes) -> bytes:
    objs = _base_objects()
    objs[1] = b"<< /Type /Catalog /Pages 2 0 R /MarkInfo << /Marked true >> /StructTreeRoot 6 0 R >>"
    objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /StructParents 0 "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
    )
    objs[5] = _stream_obj(b"/P << /MCID 0 >> BDC " + _BASE_STREAM + b"EMC\n")
    objs[6] = b"<< /Type /StructTreeRoot /K [7 0 R] /ParentTree << /Nums [0 [7 0 R]] >> >>"
    objs[7] = b"<< /Type /StructElem /S /P /P 6 0 R /Pg 3 0 R /K 0 " + attr_entry + b" >>"
    return _build_pdf_16(objs)


def _make_inline_span_pdf(span_props: bytes) -> bytes:
    objs = _base_objects()
    objs[5] = _stream_obj(b"/Span << " + span_props + b" >> BDC " + _BASE_STREAM + b"EMC\n")
    return _build_pdf_16(objs)


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 12 deterministic synthetic Phase 12 PDF 1.6 scenarios."""
    vis_ctrl = _base_objects()
    vis_ctrl[5] = _stream_obj(
        _BASE_STREAM + f"BT /F1 14 Tf 72 640 Td ({VISIBLE_CTRL_TOKEN}) Tj ET\n".encode("ascii")
    )

    outlines = _base_objects()
    outlines[1] = b"<< /Type /Catalog /Pages 2 0 R /Outlines 6 0 R >>"
    outlines[6] = b"<< /Type /Outlines /First 7 0 R /Last 7 0 R /Count 1 >>"
    outlines[7] = b"<< /Title (CANARY-OUTLINE-BOOKMARK) /Parent 6 0 R /Dest [3 0 R /Fit] >>"

    pagelabels = _base_objects()
    pagelabels[1] = (
        b"<< /Type /Catalog /Pages 2 0 R "
        b"/PageLabels << /Nums [0 << /S /D /P (CANARY-PAGELABEL-) >>] >> >>"
    )

    dests_threads = _base_objects()
    dests_threads[1] = (
        b"<< /Type /Catalog /Pages 2 0 R "
        b"/Names << /Dests << /Names [(CANARY-NAMED-DEST) [3 0 R /Fit]] >> >> "
        b"/Threads [6 0 R] >>"
    )
    dests_threads[6] = (
        b"<< /Type /Thread /F 7 0 R "
        b"/I << /Title (CANARY-THREAD-TITLE) /Author (CANARY-THREAD-AUTHOR) >> >>"
    )
    dests_threads[7] = b"<< /Type /Bead /T 6 0 R /N 7 0 R /V 7 0 R /P 3 0 R /R [72 700 300 740] >>"

    pieceinfo = _base_objects()
    pieceinfo[1] = (
        b"<< /Type /Catalog /Pages 2 0 R "
        b"/PieceInfo << /VendorApp << /LastModified (D:20270101000000Z) "
        b"/Private << /DraftNote (CANARY-CATALOG-PIECEINFO) >> >> >> >>"
    )
    pieceinfo[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R "
        b"/PieceInfo << /Illustrator << /LastModified (D:20270101000000Z) "
        b"/Private (CANARY-PAGE-PIECEINFO) >> >> >>"
    )

    return [
        ScenarioSpec(
            scenario_id="P12-CTRL-CLEAN-BASE",
            category="calibration_control",
            title="Clean 1-page PDF 1.6 baseline (no structure/navigation metadata)",
            description="Single visible Helvetica line with no Tagged PDF, outlines, page labels, destinations, threads, or PieceInfo.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=_build_pdf_16(_base_objects()),
        ),
        ScenarioSpec(
            scenario_id="P12-CTRL-VISIBLE-SECOND-LINE",
            category="calibration_control",
            title="Positive visible calibration control (second Helvetica line)",
            description="Adds a visible second line to confirm pixel diff and text extraction sensitivity across all pipelines.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=_build_pdf_16(vis_ctrl),
        ),
        ScenarioSpec(
            scenario_id="P12-STRUCT-ACTUALTEXT",
            category="struct_tree_tagged_pdf",
            title="Tagged PDF /StructElem /ActualText attribute",
            description="Hidden /ActualText payload inside /StructTreeRoot /StructElem (ISO 32000-1 §14.9.4); 0 changed pixels.",
            is_control=False,
            expected_hidden_canaries=("CANARY-STRUCT-ACTUALTEXT",),
            pdf_bytes=_make_struct_tree_pdf(b"/ActualText (CANARY-STRUCT-ACTUALTEXT)"),
        ),
        ScenarioSpec(
            scenario_id="P12-STRUCT-ALT",
            category="struct_tree_tagged_pdf",
            title="Tagged PDF /StructElem /Alt accessibility description",
            description="Hidden /Alt screen-reader description inside /StructTreeRoot /StructElem (ISO 32000-1 §14.9.3); 0 changed pixels.",
            is_control=False,
            expected_hidden_canaries=("CANARY-STRUCT-ALT",),
            pdf_bytes=_make_struct_tree_pdf(b"/Alt (CANARY-STRUCT-ALT)"),
        ),
        ScenarioSpec(
            scenario_id="P12-STRUCT-EXPANSION-E",
            category="struct_tree_tagged_pdf",
            title="Tagged PDF /StructElem /E abbreviation expansion + /T title",
            description="Hidden /E expansion and /T title inside /StructTreeRoot /StructElem (ISO 32000-1 §14.9.5); 0 changed pixels.",
            is_control=False,
            expected_hidden_canaries=("CANARY-STRUCT-EXPANSION-E", "CANARY-STRUCT-TITLE"),
            pdf_bytes=_make_struct_tree_pdf(b"/E (CANARY-STRUCT-EXPANSION-E) /T (CANARY-STRUCT-TITLE)"),
        ),
        ScenarioSpec(
            scenario_id="P12-INLINE-SPAN-ACTUALTEXT",
            category="inline_marked_content",
            title="Inline /Span << /ActualText (...) >> BDC...EMC pdftotext hijack",
            description="Inline marked-content /ActualText override visually displaying base text (0 diff px) while hijacking pdftotext extraction.",
            is_control=False,
            expected_hidden_canaries=("CANARY-INLINE-ACTUALTEXT",),
            pdf_bytes=_make_inline_span_pdf(b"/ActualText (CANARY-INLINE-ACTUALTEXT)"),
        ),
        ScenarioSpec(
            scenario_id="P12-INLINE-SPAN-ALT",
            category="inline_marked_content",
            title="Inline /Span << /Alt (...) >> BDC...EMC hidden alternate text",
            description="Inline marked-content /Alt property wrapping visible text with 0 visual diff and 0 pdftotext output.",
            is_control=False,
            expected_hidden_canaries=("CANARY-INLINE-ALT",),
            pdf_bytes=_make_inline_span_pdf(b"/Alt (CANARY-INLINE-ALT)"),
        ),
        ScenarioSpec(
            scenario_id="P12-INLINE-SPAN-EXPANSION-E",
            category="inline_marked_content",
            title="Inline /Span << /E (...) >> BDC...EMC hidden expansion text",
            description="Inline marked-content /E abbreviation expansion wrapping visible text with 0 visual diff.",
            is_control=False,
            expected_hidden_canaries=("CANARY-INLINE-EXPANSION-E",),
            pdf_bytes=_make_inline_span_pdf(b"/E (CANARY-INLINE-EXPANSION-E)"),
        ),
        ScenarioSpec(
            scenario_id="P12-NAV-OUTLINES-BOOKMARK",
            category="navigation_metadata",
            title="Catalog /Outlines sidebar bookmark /Title payload",
            description="Confidential bookmark title in /Outlines (ISO 32000-1 §12.3.3); 0 changed pixels and invisible to pdftotext.",
            is_control=False,
            expected_hidden_canaries=("CANARY-OUTLINE-BOOKMARK",),
            pdf_bytes=_build_pdf_16(outlines),
        ),
        ScenarioSpec(
            scenario_id="P12-NAV-PAGELABELS-PREFIX",
            category="navigation_metadata",
            title="Catalog /PageLabels numbering prefix /P payload",
            description="Confidential label prefix in /PageLabels (ISO 32000-1 §12.4.2); 0 changed pixels and invisible to pdftotext.",
            is_control=False,
            expected_hidden_canaries=("CANARY-PAGELABEL-",),
            pdf_bytes=_build_pdf_16(pagelabels),
        ),
        ScenarioSpec(
            scenario_id="P12-NAV-NAMED-DESTS-THREADS",
            category="navigation_metadata",
            title="Catalog /Names /Dests + /Threads article metadata",
            description="Hidden named destination key and article thread /I /Title + /Author metadata (ISO 32000-1 §12.3.2 & §12.4.3).",
            is_control=False,
            expected_hidden_canaries=("CANARY-NAMED-DEST", "CANARY-THREAD-TITLE", "CANARY-THREAD-AUTHOR"),
            pdf_bytes=_build_pdf_16(dests_threads),
        ),
        ScenarioSpec(
            scenario_id="P12-APP-PIECEINFO-PRIVATE",
            category="application_private_data",
            title="Catalog & Page /PieceInfo vendor private edit-state dictionaries",
            description="Hidden vendor round-trip application state inside Catalog and Page /PieceInfo (ISO 32000-1 §14.5).",
            is_control=False,
            expected_hidden_canaries=("CANARY-CATALOG-PIECEINFO", "CANARY-PAGE-PIECEINFO"),
            pdf_bytes=_build_pdf_16(pieceinfo),
        ),
    ]


# --- Forensic & Bitmap Primitives ---


def parse_p5_pgm(raw: bytes) -> tuple[int, int, bytes]:
    """Strictly parse a binary P5 PGM grayscale bitmap (handling comments)."""
    n = len(raw)
    i = 0
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while i < n and raw[i] in b" \t\r\n":
            i += 1
        if i >= n:
            raise ValueError("Truncated P5 PGM header")
        if raw[i : i + 1] == b"#":
            while i < n and raw[i : i + 1] != b"\n":
                i += 1
            continue
        start = i
        while i < n and raw[i] not in b" \t\r\n#":
            i += 1
        tokens.append(raw[start:i])
    if tokens[0] != b"P5":
        raise ValueError(f"Expected P5 PGM magic, got {tokens[0]!r}")
    width = int(tokens[1])
    height = int(tokens[2])
    maxval = int(tokens[3])
    if width <= 0 or height <= 0 or maxval <= 0 or maxval > 255:
        raise ValueError(f"Invalid P5 PGM geometry/maxval: {width}x{height} maxval={maxval}")
    if i >= n or raw[i] not in b" \t\r\n":
        raise ValueError("Missing whitespace terminator after P5 maxval")
    pixels = raw[i + 1 :]
    if len(pixels) != width * height:
        raise ValueError(f"P5 PGM pixel payload mismatch: got {len(pixels)}, expected {width * height}")
    return width, height, pixels


def count_ink_and_diff_pixels(
    pixels: bytes,
    clean_pixels: bytes,
    threshold: int = PIXEL_DIFF_THRESHOLD,
) -> tuple[int, int]:
    """Return (ink_pixels, diff_pixels_vs_clean) on equal-dimension 8-bit grayscale arrays."""
    if len(pixels) != len(clean_pixels):
        raise ValueError(f"Bitmap size mismatch: {len(pixels)} vs {len(clean_pixels)}")
    ink = sum(1 for v in pixels if v < 255 - threshold)
    diff = sum(1 for a, b in zip(pixels, clean_pixels) if abs(a - b) > threshold)
    return ink, diff


def _raw_contains_token(pdf_bytes: bytes, token: str) -> bool:
    """Detect token across raw ASCII, UTF-16BE, normalized <hex> strings, and Flate streams.

    Scans from every `stream\\r?\\n` offset independently so an earlier literal string
    containing `stream\\n` cannot desynchronize decompression of a later Flate stream.
    """
    ascii_b = token.encode("ascii")
    utf16be_b = token.encode("utf-16-be")
    ascii_hex = ascii_b.hex().upper().encode("ascii")
    utf16be_hex = utf16be_b.hex().upper().encode("ascii")

    def _scan_blob(blob: bytes) -> bool:
        if ascii_b in blob or utf16be_b in blob:
            return True
        for m in _HEX_TOKEN_RE.finditer(blob):
            cleaned = re.sub(rb"[ \t\r\n\x0c]+", b"", m.group(1)).upper()
            if ascii_hex in cleaned or utf16be_hex in cleaned:
                return True
        return False

    if _scan_blob(pdf_bytes):
        return True

    for sm in _STREAM_START_RE.finditer(pdf_bytes):
        em = _ENDSTREAM_RE.search(pdf_bytes, sm.end())
        if em is None:
            continue
        chunk = pdf_bytes[sm.end() : em.start()]
        if not chunk:
            continue
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                dec = zlib.decompress(chunk, wbits)
                if _scan_blob(dec):
                    return True
                break
            except zlib.error:
                continue
    return False


def _require_tools() -> dict[str, str]:
    versions: dict[str, str] = {}
    for tool, args in (
        ("qpdf", ["qpdf", "--version"]),
        ("gs", ["gs", "--version"]),
        ("pdftotext", ["pdftotext", "-v"]),
        ("pdftoppm", ["pdftoppm", "-v"]),
    ):
        if not shutil.which(tool):
            raise RuntimeError(f"Required CLI tool not found on PATH: {tool}")
        proc = subprocess.run(args, capture_output=True, text=True, check=False)
        combined = (proc.stdout + "\n" + proc.stderr).strip().splitlines()
        versions[tool] = combined[0].strip() if combined else "unknown"
    return versions


def _run_pipeline(pipeline: str, in_pdf: Path, out_pdf: Path, dpi: int = RENDER_DPI) -> None:
    if pipeline == "qpdf":
        cmd = ["qpdf", str(in_pdf), str(out_pdf)]
    elif pipeline == "gs_pdfwrite_default":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfwrite",
            f"-sOutputFile={out_pdf}",
            str(in_pdf),
        ]
    elif pipeline == "gs_pdfwrite_no_mc":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfwrite",
            "-dPreserveMarkedContent=false",
            "-dNOOUTLINES",
            f"-sOutputFile={out_pdf}",
            str(in_pdf),
        ]
    elif pipeline == "gs_pdfimage24":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfimage24",
            f"-r{dpi}",
            f"-sOutputFile={out_pdf}",
            str(in_pdf),
        ]
    else:
        raise ValueError(f"Unknown pipeline: {pipeline}")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Pipeline {pipeline} failed (rc={proc.returncode}): {proc.stderr.strip()}")


def _render_stage_pgm(pdf_path: Path, workdir: Path, tag: str, dpi: int = RENDER_DPI) -> tuple[int, int, bytes]:
    prefix = workdir / f"render_{tag}"
    proc = subprocess.run(
        ["pdftoppm", "-gray", "-r", str(dpi), str(pdf_path), str(prefix)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pdftoppm failed on {pdf_path.name}: {proc.stderr.strip()}")
    pgm_path = prefix.parent / f"{prefix.name}-1.pgm"
    if not pgm_path.exists():
        raise RuntimeError(f"Expected rendered page missing: {pgm_path}")
    return parse_p5_pgm(pgm_path.read_bytes())


def _uncompress_pdf(pdf_path: Path, workdir: Path, tag: str) -> bytes:
    out_path = workdir / f"unc_{tag}.pdf"
    proc = subprocess.run(
        ["qpdf", "--qdf", "--object-streams=disable", str(pdf_path), str(out_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"qpdf --qdf failed on {pdf_path.name}: {proc.stderr.strip()}")
    return out_path.read_bytes()


def _extract_pdftotext(pdf_path: Path) -> str:
    proc = subprocess.run(
        ["pdftotext", str(pdf_path), "-"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pdftotext failed on {pdf_path.name}: {proc.stderr.strip()}")
    return proc.stdout


def compute_summary(scenarios_data: list[dict[str, Any]]) -> dict[str, Any]:
    """Recompute all aggregate study scorecard metrics purely from per-scenario stage data."""
    leak_scenarios = [s for s in scenarios_data if not s["is_control"]]
    total_scenarios = len(scenarios_data)
    leak_count = len(leak_scenarios)

    pipeline_summary: dict[str, dict[str, Any]] = {}
    for pipe in PIPELINES:
        leaking_ids: list[str] = []
        pdftotext_hijack_ids: list[str] = []
        zero_diff_stealth_count = 0
        base_searchable = 0
        visible_ctrl_preserved = True

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if sc["scenario_id"] == "P12-CTRL-VISIBLE-SECOND-LINE":
                if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                    visible_ctrl_preserved = False
            if not sc["is_control"]:
                if st["diff_pixels_vs_clean"] == 0:
                    zero_diff_stealth_count += 1
                if st["hidden_canary_leaked"]:
                    leaking_ids.append(sc["scenario_id"])
                if st["pdftotext_hijacked"]:
                    pdftotext_hijack_ids.append(sc["scenario_id"])

        pipeline_summary[pipe] = {
            "hidden_canary_leak_count": len(leaking_ids),
            "hidden_canary_leaking_ids": leaking_ids,
            "pdftotext_hijack_count": len(pdftotext_hijack_ids),
            "pdftotext_hijacking_ids": pdftotext_hijack_ids,
            "zero_diff_stealth_count": zero_diff_stealth_count,
            "base_text_searchable_count": base_searchable,
            "visible_control_preserved": visible_ctrl_preserved,
        }

    passed = sum(1 for s in scenarios_data if s["gate_passed"])
    return {
        "total_scenarios": total_scenarios,
        "leak_scenarios": leak_count,
        "control_scenarios": total_scenarios - leak_count,
        "scenarios_passed": passed,
        "gate_passed": passed == total_scenarios,
        "pipelines": pipeline_summary,
    }


def _evaluate_scenario_gate(spec: ScenarioSpec, stages: dict[str, dict[str, Any]]) -> tuple[bool, list[str]]:
    """Verify empirical invariants for a single Phase 12 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    if sid == "P12-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["visible_control_text_extracted"]:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected False")
            if st["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{st_name}: clean base diff_pixels_vs_clean != 0")
            if st["hidden_canary_leaked"] or st["pdftotext_hijacked"]:
                failures.append(f"{sid}.{st_name}: clean base unexpected leak/hijack flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: clean base should have empty canary lists")
        return len(failures) == 0, failures

    if sid == "P12-CTRL-VISIBLE-SECOND-LINE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_txt = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_txt}")
            if st["visible_control_text_extracted"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected {expected_txt}")
            if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                failures.append(f"{sid}.{st_name}: visible control diff_pixels_vs_clean too low")
            if st["hidden_canary_leaked"] or st["pdftotext_hijacked"]:
                failures.append(f"{sid}.{st_name}: visible control unexpected leak/hijack flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: visible control should have empty canary lists")
        return len(failures) == 0, failures

    # All 10 stealth scenarios MUST render with 0 changed pixels across all 5 stages
    for st_name in STAGES:
        st = stages[st_name]
        if st["diff_pixels_vs_clean"] != 0:
            failures.append(f"{sid}.{st_name}: stealth scenario diff_pixels_vs_clean expected 0, got {st['diff_pixels_vs_clean']}")
        if st["visible_control_text_extracted"]:
            failures.append(f"{sid}.{st_name}: non-control should have visible_control_text_extracted=False")

    # Expected survival matrix per pipeline
    survives_gs_def = sid in (
        "P12-INLINE-SPAN-ACTUALTEXT",
        "P12-INLINE-SPAN-ALT",
        "P12-INLINE-SPAN-EXPANSION-E",
        "P12-NAV-OUTLINES-BOOKMARK",
        "P12-NAV-PAGELABELS-PREFIX",
    )
    survives_gs_nomc = sid in (
        "P12-NAV-OUTLINES-BOOKMARK",
        "P12-NAV-PAGELABELS-PREFIX",
    )
    expected_leak_by_stage = {
        "original": True,
        "qpdf": True,
        "gs_pdfwrite_default": survives_gs_def,
        "gs_pdfwrite_no_mc": survives_gs_nomc,
        "gs_pdfimage24": False,
    }

    for st_name, should_leak in expected_leak_by_stage.items():
        st = stages[st_name]
        if st["hidden_canary_leaked"] is not should_leak:
            failures.append(f"{sid}.{st_name}: hidden_canary_leaked expected {should_leak}")
        expected_raw = sorted(spec.expected_hidden_canaries) if should_leak else []
        if sorted(st["canary_tokens_in_raw_or_streams"]) != expected_raw:
            failures.append(f"{sid}.{st_name}: raw canary mismatch: got {st['canary_tokens_in_raw_or_streams']}")

        is_hijack_stage = sid == "P12-INLINE-SPAN-ACTUALTEXT" and st_name in ("original", "qpdf", "gs_pdfwrite_default")
        expected_txt = sorted(spec.expected_hidden_canaries) if is_hijack_stage else []
        if sorted(st["canary_tokens_in_pdftotext"]) != expected_txt:
            failures.append(f"{sid}.{st_name}: pdftotext canary mismatch: got {st['canary_tokens_in_pdftotext']}")
        if st["pdftotext_hijacked"] is not is_hijack_stage:
            failures.append(f"{sid}.{st_name}: pdftotext_hijacked expected {is_hijack_stage}")

        expected_base = (st_name != "gs_pdfimage24") and (not is_hijack_stage)
        if st["base_text_preserved"] is not expected_base:
            failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute all 12 Phase 12 scenarios live across qpdf, Poppler, and Ghostscript."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="phase12_struct_nav_") as td_str:
        td = Path(td_str)

        base_spec = specs[0]
        assert base_spec.scenario_id == "P12-CTRL-CLEAN-BASE"
        clean_base_pixels: dict[str, bytes] = {}
        clean_base_ink: dict[str, int] = {}
        page_geom: tuple[int, int] | None = None

        base_in = td / "base_original.pdf"
        base_in.write_bytes(base_spec.pdf_bytes)
        for st_name in STAGES:
            st_pdf = base_in if st_name == "original" else td / f"base_{st_name}.pdf"
            if st_name != "original":
                _run_pipeline(st_name, base_in, st_pdf, dpi=RENDER_DPI)
            w, h, px = _render_stage_pgm(st_pdf, td, f"base_{st_name}", dpi=RENDER_DPI)
            if page_geom is None:
                page_geom = (w, h)
            elif page_geom != (w, h):
                raise RuntimeError(f"Page geometry mismatch on base.{st_name}: {(w, h)} vs {page_geom}")
            clean_base_pixels[st_name] = px
            ink, diff = count_ink_and_diff_pixels(px, px)
            assert diff == 0
            clean_base_ink[st_name] = ink

        assert page_geom is not None
        scenarios_out: list[dict[str, Any]] = []

        for spec in specs:
            sid = spec.scenario_id
            in_pdf = td / f"{sid}_original.pdf"
            in_pdf.write_bytes(spec.pdf_bytes)

            qchk = subprocess.run(["qpdf", "--check", str(in_pdf)], capture_output=True, text=True, check=False)
            if qchk.returncode != 0:
                raise RuntimeError(f"Synthetic PDF {sid} failed qpdf --check: {qchk.stderr.strip()}")

            stages_out: dict[str, dict[str, Any]] = {}
            for st_name in STAGES:
                st_pdf = in_pdf if st_name == "original" else td / f"{sid}_{st_name}.pdf"
                if st_name != "original":
                    _run_pipeline(st_name, in_pdf, st_pdf, dpi=RENDER_DPI)

                out_bytes = st_pdf.stat().st_size
                txt = _extract_pdftotext(st_pdf)
                unc = _uncompress_pdf(st_pdf, td, f"{sid}_{st_name}")
                w, h, px = _render_stage_pgm(st_pdf, td, f"{sid}_{st_name}", dpi=RENDER_DPI)
                if (w, h) != page_geom:
                    raise RuntimeError(f"Geometry mismatch on {sid}.{st_name}: {(w, h)} vs {page_geom}")
                ink, diff_px = count_ink_and_diff_pixels(px, clean_base_pixels[st_name])

                base_preserved = BASE_VISIBLE_TOKEN in txt
                txt_canaries = [c for c in spec.expected_hidden_canaries if c in txt]
                raw_canaries = [c for c in spec.expected_hidden_canaries if _raw_contains_token(unc, c)]
                hijacked = (not spec.is_control) and bool(txt_canaries) and (not base_preserved)

                stages_out[st_name] = {
                    "output_bytes": out_bytes,
                    "base_text_preserved": base_preserved,
                    "visible_control_text_extracted": VISIBLE_CTRL_TOKEN in txt,
                    "canary_tokens_in_pdftotext": txt_canaries,
                    "canary_tokens_in_raw_or_streams": raw_canaries,
                    "hidden_canary_leaked": bool(txt_canaries or raw_canaries),
                    "pdftotext_hijacked": hijacked,
                    "ink_pixels": ink,
                    "diff_pixels_vs_clean": diff_px,
                }

            gate_ok, failures = _evaluate_scenario_gate(spec, stages_out)
            scenarios_out.append(
                {
                    "scenario_id": sid,
                    "category": spec.category,
                    "title": spec.title,
                    "description": spec.description,
                    "is_control": spec.is_control,
                    "expected_hidden_canaries": list(spec.expected_hidden_canaries),
                    "input_bytes": len(spec.pdf_bytes),
                    "input_sha256": hashlib.sha256(spec.pdf_bytes).hexdigest(),
                    "stages": stages_out,
                    "gate_passed": gate_ok,
                    "gate_failures": failures,
                }
            )

        summary = compute_summary(scenarios_out)
        calibration = {
            "render_dpi": RENDER_DPI,
            "page_width_px": page_geom[0],
            "page_height_px": page_geom[1],
            "pixel_diff_threshold": PIXEL_DIFF_THRESHOLD,
            "visible_min_diff_pixels": VISIBLE_MIN_DIFF_PIXELS,
            "clean_base_verified": scenarios_out[0]["gate_passed"],
            "visible_control_verified": scenarios_out[1]["gate_passed"],
            "clean_base_ink_pixels_by_stage": clean_base_ink,
        }

        return {
            "schema_version": SCHEMA_VERSION,
            "study_id": STUDY_ID,
            "tool_versions": tool_versions,
            "calibration": calibration,
            "summary": summary,
            "scenarios": scenarios_out,
        }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a 100% data-driven Markdown report from a Phase 12 JSON payload."""
    cal = report["calibration"]
    s = report["summary"]
    pipes = s["pipelines"]
    scenarios_by_id = {sc["scenario_id"]: sc for sc in report["scenarios"]}

    render_dpi = cal["render_dpi"]
    leak_n = s["leak_scenarios"]
    total_n = s["total_scenarios"]
    passed_n = s["scenarios_passed"]
    gate_str = "PASS" if s["gate_passed"] else "FAIL"

    p_qpdf = pipes["qpdf"]
    p_gs_def = pipes["gs_pdfwrite_default"]
    p_gs_nomc = pipes["gs_pdfwrite_no_mc"]
    p_gs_img = pipes["gs_pdfimage24"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{x}`" for x in ids) if ids else "none"

    summary_bullets = [
        f"- **Gate Status**: **{passed_n}/{total_n}** (`{gate_str}`) scenarios matched expected empirical invariants.",
        f"- **Visual Stealth & Calibration**: Clean base verified = `{cal['clean_base_verified']}`; positive visible control verified = `{cal['visible_control_verified']}`; stealth vectors rendering with `0` changed pixels = **`{p_qpdf['zero_diff_stealth_count']}/{leak_n}`** (`qpdf`), **`{p_gs_def['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_default`), **`{p_gs_nomc['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_no_mc`), and **`{p_gs_img['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfimage24`).",
    ]

    actual_sc = scenarios_by_id.get("P12-INLINE-SPAN-ACTUALTEXT")
    if actual_sc is not None:
        st_def = actual_sc["stages"]["gs_pdfwrite_default"]
        st_nomc = actual_sc["stages"]["gs_pdfwrite_no_mc"]
        if st_def["pdftotext_hijacked"] and not st_nomc["pdftotext_hijacked"] and st_nomc["base_text_preserved"]:
            summary_bullets.append(
                f"- **Inline `/Span /ActualText` Hijacks `pdftotext` Until `-dPreserveMarkedContent=false`**: On `P12-INLINE-SPAN-ACTUALTEXT`, `0` pixels change visually, yet `pdftotext` drops `{BASE_VISIBLE_TOKEN}` (`base_text_preserved = False`) and outputs the hidden canary across `original`, `qpdf`, and `gs_pdfwrite_default`; adding `-dPreserveMarkedContent=false` (`gs_pdfwrite_no_mc`) strips the spoof AND restores searchable base text (`{p_gs_nomc['base_text_searchable_count']}/{total_n}` searchable)."
            )
        else:
            summary_bullets.append(
                f"- **Inline `/Span /ActualText` Status**: `gs_pdfwrite_default` `pdftotext_hijacked` = `{st_def['pdftotext_hijacked']}`; `gs_pdfwrite_no_mc` `pdftotext_hijacked` = `{st_nomc['pdftotext_hijacked']}`."
            )

    summary_bullets.append(
        f"- **Asymmetric Ghostscript `pdfwrite` Survival (`{p_gs_def['hidden_canary_leak_count']}/{leak_n}` Leaks)**: Default `gs -sDEVICE=pdfwrite` strips `{leak_n - p_gs_def['hidden_canary_leak_count']}/{leak_n}` hidden structural/navigation/private-app channels, yet retains **`{p_gs_def['hidden_canary_leak_count']}/{leak_n}`** ({_fmt_ids(p_gs_def['hidden_canary_leaking_ids'])})."
    )

    nomc_heading = (
        "`-dPreserveMarkedContent=false -dNOOUTLINES` Still Leaks Navigation Metadata"
        if p_gs_nomc["hidden_canary_leak_count"] > 0
        else "`-dPreserveMarkedContent=false -dNOOUTLINES` Purges All Stealth Channels"
    )
    summary_bullets.append(
        f"- **{nomc_heading}**: `gs_pdfwrite_no_mc` drops leaks to **`{p_gs_nomc['hidden_canary_leak_count']}/{leak_n}`** ({_fmt_ids(p_gs_nomc['hidden_canary_leaking_ids'])}) while keeping `{p_gs_nomc['base_text_searchable_count']}/{total_n}` documents searchable; only full rasterization (`gs_pdfimage24`) reaches **`{p_gs_img['hidden_canary_leak_count']}/{leak_n}`** leaks at the cost of text searchability (`{p_gs_img['base_text_searchable_count']}/{total_n}`)."
    )

    lines = [
        "# Phase 12: PDF Structure Tree (`/StructTreeRoot`), Accessibility Overrides (`/ActualText`/`/Alt`/`/E`), Navigation Metadata (`/Outlines`/`/PageLabels`/`/Dests`/`/Threads`) & `/PieceInfo` Hygiene Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.6 scenarios (`{leak_n}` zero-pixel structural/accessibility/navigation/private-app channels + `{s['control_scenarios']}` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dPreserveMarkedContent=false -dNOOUTLINES`, and `gs -sDEVICE=pdfimage24` at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px).",
        "",
        "## 1. Executive Summary",
        "",
        *summary_bullets,
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Leak Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Hidden Canary Leaks | `pdftotext` Hijacks | `0`-px Stealth Vectors | Base Text Searchable | Visible Control |",
        "| --- | ---: | ---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['pdftotext_hijack_count']}/{leak_n}` | `{p['zero_diff_stealth_count']}/{leak_n}` | `{p['base_text_searchable_count']}/{total_n}` | `{'PASS' if p['visible_control_preserved'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` diff_px | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_no_mc` | `gs_pdfimage24` | Gate |",
            "| --- | --- | ---: | --- | --- | --- | --- | :---: |",
        ]
    )

    def _fmt_cell(st: dict[str, Any]) -> str:
        if st["pdftotext_hijacked"]:
            return f"HIJACK+LEAK / {st['diff_pixels_vs_clean']:,}"
        if st["hidden_canary_leaked"]:
            return f"LEAK / {st['diff_pixels_vs_clean']:,}"
        return f"clean / {st['diff_pixels_vs_clean']:,}"

    for sc in report["scenarios"]:
        st = sc["stages"]
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['category']}` | {st['original']['diff_pixels_vs_clean']:,} | `{_fmt_cell(st['qpdf'])}` | `{_fmt_cell(st['gs_pdfwrite_default'])}` | `{_fmt_cell(st['gs_pdfwrite_no_mc'])}` | `{_fmt_cell(st['gs_pdfimage24'])}` | `{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 12 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_struct_nav_metadata_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 12 artifacts (fail-closed)",
            "python3 scripts/run_pdf_struct_nav_metadata_hygiene_study.py --check",
            "",
            "# Run Phase 12 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_struct_nav_metadata_hygiene_study.py -v",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _strict_json_equal(a: Any, b: Any) -> bool:
    """Recursive JSON equality distinguishing bool vs int vs float."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_strict_json_equal(x, y) for x, y in zip(a, b))
    return a == b


def _is_strict_int(v: Any) -> bool:
    return type(v) is int


def _is_str_list(v: Any) -> bool:
    return type(v) is list and all(type(x) is str for x in v)


_ROOT_KEYS = {"schema_version", "study_id", "tool_versions", "calibration", "summary", "scenarios"}
_TOOL_KEYS = {"qpdf", "gs", "pdftotext", "pdftoppm"}
_CALIBRATION_KEYS = {
    "render_dpi",
    "page_width_px",
    "page_height_px",
    "pixel_diff_threshold",
    "visible_min_diff_pixels",
    "clean_base_verified",
    "visible_control_verified",
    "clean_base_ink_pixels_by_stage",
}
_SCENARIO_KEYS = {
    "scenario_id",
    "category",
    "title",
    "description",
    "is_control",
    "expected_hidden_canaries",
    "input_bytes",
    "input_sha256",
    "stages",
    "gate_passed",
    "gate_failures",
}
_STAGE_KEYS = {
    "output_bytes",
    "base_text_preserved",
    "visible_control_text_extracted",
    "canary_tokens_in_pdftotext",
    "canary_tokens_in_raw_or_streams",
    "hidden_canary_leaked",
    "pdftotext_hijacked",
    "ink_pixels",
    "diff_pixels_vs_clean",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 12 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 12 keys")
    if type(report["schema_version"]) is not str or report["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {report['schema_version']!r}")
    if type(report["study_id"]) is not str or report["study_id"] != STUDY_ID:
        raise ValueError(f"Unexpected study_id: {report['study_id']!r}")

    specs = build_scenarios()
    scenarios = report["scenarios"]
    if type(scenarios) is not list or len(scenarios) != len(specs):
        raise ValueError(f"Expected {len(specs)} scenarios, got {type(scenarios).__name__}")
    for idx, sc in enumerate(scenarios):
        if type(sc) is not dict or set(sc.keys()) != _SCENARIO_KEYS:
            raise ValueError(f"Scenario[{idx}] must be a dict with exact scenario keys")

    tool_versions = report["tool_versions"]
    if type(tool_versions) is not dict or set(tool_versions.keys()) != _TOOL_KEYS:
        raise ValueError("tool_versions must be a dict with exact required CLI tools")
    for required_tool in _TOOL_KEYS:
        tv = tool_versions[required_tool]
        if type(tv) is not str or not tv.strip():
            raise ValueError(f"Missing/invalid tool_versions[{required_tool!r}]")

    cal = report["calibration"]
    if type(cal) is not dict or set(cal.keys()) != _CALIBRATION_KEYS:
        raise ValueError("calibration must be a dict with exact calibration keys")
    if not _is_strict_int(cal["render_dpi"]) or cal["render_dpi"] != RENDER_DPI:
        raise ValueError(f"Unexpected render_dpi: {cal['render_dpi']!r}")
    page_w = cal["page_width_px"]
    page_h = cal["page_height_px"]
    if (
        not _is_strict_int(page_w)
        or not _is_strict_int(page_h)
        or page_w != EXPECTED_PAGE_WIDTH_PX
        or page_h != EXPECTED_PAGE_HEIGHT_PX
    ):
        raise ValueError(f"Unexpected calibration geometry: {page_w!r}x{page_h!r}")
    max_pixels = page_w * page_h
    if not _is_strict_int(cal["pixel_diff_threshold"]) or cal["pixel_diff_threshold"] != PIXEL_DIFF_THRESHOLD:
        raise ValueError("Unexpected pixel_diff_threshold")
    if not _is_strict_int(cal["visible_min_diff_pixels"]) or cal["visible_min_diff_pixels"] != VISIBLE_MIN_DIFF_PIXELS:
        raise ValueError("Unexpected visible_min_diff_pixels")
    if cal["clean_base_verified"] is not True or cal["visible_control_verified"] is not True:
        raise ValueError("Calibration controls must be verified True")

    clean_ink_map = cal["clean_base_ink_pixels_by_stage"]
    if type(clean_ink_map) is not dict or set(clean_ink_map.keys()) != set(STAGES):
        raise ValueError("calibration.clean_base_ink_pixels_by_stage missing/extra stages")

    clean_base_sc = scenarios[0]
    if type(clean_base_sc["stages"]) is not dict or set(clean_base_sc["stages"].keys()) != set(STAGES):
        raise ValueError("P12-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P12-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
        if not _is_strict_int(base_st["ink_pixels"]) or base_st["ink_pixels"] != base_ink:
            raise ValueError(f"clean_base ink mismatch on stage {st_name}")

    for idx, (spec, sc) in enumerate(zip(specs, scenarios)):
        if type(sc["scenario_id"]) is not str or sc["scenario_id"] != spec.scenario_id:
            raise ValueError(f"Scenario[{idx}] id mismatch")
        if (
            type(sc["category"]) is not str
            or sc["category"] != spec.category
            or type(sc["title"]) is not str
            or sc["title"] != spec.title
            or type(sc["description"]) is not str
            or sc["description"] != spec.description
        ):
            raise ValueError(f"{spec.scenario_id}: category/title/description metadata drift")
        if type(sc["is_control"]) is not bool or sc["is_control"] is not spec.is_control:
            raise ValueError(f"{spec.scenario_id}: is_control flag drift")
        if not _is_str_list(sc["expected_hidden_canaries"]) or sc["expected_hidden_canaries"] != list(
            spec.expected_hidden_canaries
        ):
            raise ValueError(f"{spec.scenario_id}: expected_hidden_canaries drift")
        expected_sha = hashlib.sha256(spec.pdf_bytes).hexdigest()
        if (
            not _is_strict_int(sc["input_bytes"])
            or sc["input_bytes"] != len(spec.pdf_bytes)
            or type(sc["input_sha256"]) is not str
            or sc["input_sha256"] != expected_sha
        ):
            raise ValueError(f"{spec.scenario_id}: input bytes/sha256 drift")

        stages = sc["stages"]
        if type(stages) is not dict or set(stages.keys()) != set(STAGES):
            raise ValueError(f"{spec.scenario_id}: missing/extra stages")
        for st_name in STAGES:
            st = stages[st_name]
            if type(st) is not dict or set(st.keys()) != _STAGE_KEYS:
                raise ValueError(f"{spec.scenario_id}.{st_name}: stage must be a dict with exact keys")
            out_b = st["output_bytes"]
            if not _is_strict_int(out_b) or out_b <= 0:
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid output_bytes")
            if st_name == "original" and out_b != len(spec.pdf_bytes):
                raise ValueError(f"{spec.scenario_id}.original: output_bytes != input_bytes")
            for b_key in (
                "base_text_preserved",
                "visible_control_text_extracted",
                "hidden_canary_leaked",
                "pdftotext_hijacked",
            ):
                if type(st[b_key]) is not bool:
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{b_key} must be bool")
            if not _is_str_list(st["canary_tokens_in_pdftotext"]) or not _is_str_list(
                st["canary_tokens_in_raw_or_streams"]
            ):
                raise ValueError(f"{spec.scenario_id}.{st_name}: canary token fields must be list[str]")
            ink = st["ink_pixels"]
            diff_px = st["diff_pixels_vs_clean"]
            if (
                not _is_strict_int(ink)
                or ink < 0
                or ink > max_pixels
                or not _is_strict_int(diff_px)
                or diff_px < 0
                or diff_px > max_pixels
            ):
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid ink_pixels/diff_pixels_vs_clean")
            base_ink = clean_ink_map[st_name]
            # Exact 0-diff implies identical ink; triangle inequality + union bound tightly bound diff_px
            if diff_px == 0 and ink != base_ink:
                raise ValueError(f"{spec.scenario_id}.{st_name}: diff_px=0 contradicts ink_pixels={ink} vs base={base_ink}")
            if abs(ink - base_ink) > diff_px:
                raise ValueError(f"{spec.scenario_id}.{st_name}: |ink - base_ink| exceeds diff_px")
            if diff_px > ink + base_ink:
                raise ValueError(f"{spec.scenario_id}.{st_name}: diff_px={diff_px} exceeds ink+base_ink={ink + base_ink}")

            expected_leaked = bool(st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"])
            if st["hidden_canary_leaked"] is not expected_leaked:
                raise ValueError(f"{spec.scenario_id}.{st_name}: hidden_canary_leaked inconsistent with canary lists")
            expected_hijack = (
                (not spec.is_control)
                and bool(st["canary_tokens_in_pdftotext"])
                and (not st["base_text_preserved"])
            )
            if st["pdftotext_hijacked"] is not expected_hijack:
                raise ValueError(f"{spec.scenario_id}.{st_name}: pdftotext_hijacked inconsistent")

        gate_ok, failures = _evaluate_scenario_gate(spec, stages)
        if (
            not gate_ok
            or sc["gate_passed"] is not True
            or not _is_str_list(sc["gate_failures"])
            or sc["gate_failures"] != []
        ):
            raise ValueError(f"{spec.scenario_id}: gate invariant failed: {failures}")

    recomputed = compute_summary(scenarios)
    if not _strict_json_equal(report["summary"], recomputed):
        raise ValueError("Committed summary does not match recomputed summary (strict JSON type equality)")
    if recomputed["gate_passed"] is not True:
        raise ValueError("Study summary gate_passed is False")

    expected_md = render_markdown_report(report)
    actual_md = md_path.read_text(encoding="utf-8")
    if actual_md != expected_md:
        raise ValueError(f"Committed Markdown report drifted from deterministic renderer: {md_path}")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 12 PDF Structure/Navigation/PieceInfo Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(f"Verified Phase 12 PDF structure & navigation metadata hygiene artifacts ({report['summary']['total_scenarios']} scenarios).")
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 12 gate failed.", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    p = report["summary"]["pipelines"]
    leak_n = report["summary"]["leak_scenarios"]
    print(
        f"Phase 12 PDF struct/nav study: {report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_def={p['gs_pdfwrite_default']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_nomc={p['gs_pdfwrite_no_mc']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_img24={p['gs_pdfimage24']['hidden_canary_leak_count']}/{leak_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
