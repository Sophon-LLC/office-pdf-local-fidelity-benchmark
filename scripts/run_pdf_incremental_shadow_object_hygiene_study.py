#!/usr/bin/env python3
"""Phase 15: PDF Incremental Revision History (%%EOF), Shadow/Freed Objects, Orphan XRef
Streams, Non-Standard Dictionary Extensions (/Catalog, /Page, trailer, /Info), Page XMP &
Post-EOF Smuggling Hygiene Study.

Evaluates 14 deterministic synthetic PDF 1.7 scenarios (12 zero-pixel stealth revision/orphan/
extension/metadata channels + 2 visual calibration controls) across 4 local CLI pipelines:
  1. qpdf                     (structural rewrite)
  2. qpdf_linearize           (Fast Web View linearization)
  3. gs_pdfwrite_default      (Ghostscript pdfwrite default)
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
JSON_OUT_PATH = RESULTS_DIR / "pdf-incremental-shadow-object-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-INCREMENTAL-SHADOW-OBJECT-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase15-pdf-incremental-shadow-object-hygiene-study"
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
    "qpdf_linearize",
    "gs_pdfwrite_default",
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


def _build_pdf_17(
    objects: dict[int, bytes],
    extra_trailer: str = "",
    comment_before_obj: str = "",
    post_eof: bytes = b"",
) -> tuple[bytes, int, int]:
    """Assemble a deterministic, cross-reference-valid PDF 1.7 binary and return (bytes, xref_pos, size)."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    if comment_before_obj:
        out += comment_before_obj.encode("ascii") + b"\n"
    offsets: dict[int, int] = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode("ascii") + objects[num] + b"\nendobj\n"
    xref_pos = len(out)
    max_num = max(objects)
    size = max_num + 1
    out += f"xref\n0 {size}\n0000000000 65535 f \n".encode("ascii")
    for n in range(1, size):
        out += f"{offsets[n]:010d} 00000 n \n".encode("ascii")
    tr_extra = f" {extra_trailer.strip()}" if extra_trailer.strip() else ""
    out += (
        f"trailer\n<< /Size {size} /Root 1 0 R{tr_extra} >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n"
    ).encode("ascii") + post_eof
    return bytes(out), xref_pos, size


def _append_incremental_update(
    base_bytes: bytes,
    prev_xref_pos: int,
    base_size: int,
    updates: dict[int, bytes],
    freed: tuple[int, ...] = (),
    extra_trailer: str = "",
) -> bytes:
    """Append a spec-valid incremental %%EOF update section referencing /Prev."""
    out = bytearray(base_bytes)
    offsets: dict[int, int] = {}
    for num in sorted(updates):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode("ascii") + updates[num] + b"\nendobj\n"
    xref_pos2 = len(out)
    max_size = max([base_size] + [n + 1 for n in updates] + [n + 1 for n in freed])
    out += b"xref\n"
    for num in sorted(updates):
        out += f"{num} 1\n{offsets[num]:010d} 00000 n \n".encode("ascii")
    for num in sorted(freed):
        out += f"{num} 1\n0000000000 65535 f \n".encode("ascii")
    tr_extra = f" {extra_trailer.strip()}" if extra_trailer.strip() else ""
    out += (
        f"trailer\n<< /Size {max_size} /Root 1 0 R /Prev {prev_xref_pos}{tr_extra} >>\n"
        f"startxref\n{xref_pos2}\n%%EOF\n"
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


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 14 deterministic synthetic Phase 15 PDF 1.7 scenarios."""
    clean_base, _, _ = _build_pdf_17(_base_objects())

    vis_objs = _base_objects()
    vis_objs[5] = _stream_obj(
        _BASE_STREAM + f"BT /F1 14 Tf 72 640 Td ({VISIBLE_CTRL_TOKEN}) Tj ET\n".encode("ascii")
    )
    vis_ctrl, _, _ = _build_pdf_17(vis_objs)

    # 1-6: Incremental %%EOF shadow history, orphan xref objects, comments & post-EOF smuggling
    inc_c_objs = _base_objects()
    inc_c_objs[5] = _stream_obj(_BASE_STREAM + b"BT /F1 14 Tf 72 600 Td (CANARY-INC-CONTENT-V1) Tj ET\n")
    b1, xp, sz = _build_pdf_17(inc_c_objs)
    inc_content = _append_incremental_update(b1, xp, sz, {5: _stream_obj(_BASE_STREAM)})

    inc_i_objs = _base_objects()
    inc_i_objs[6] = b"<< /Author (CANARY-INC-INFO-V1) /Subject (Confidential Draft) >>"
    b1, xp, sz = _build_pdf_17(inc_i_objs, extra_trailer="/Info 6 0 R")
    inc_info = _append_incremental_update(
        b1, xp, sz, {6: b"<< /Author (Public Release) >>"}, extra_trailer="/Info 6 0 R"
    )

    inc_f_objs = _base_objects()
    inc_f_objs[6] = b"<< /Author (CANARY-INC-FREE-OBJ) >>"
    b1, xp, sz = _build_pdf_17(inc_f_objs, extra_trailer="/Info 6 0 R")
    inc_free = _append_incremental_update(b1, xp, sz, {}, freed=(6,))

    inc_p_objs = _base_objects()
    inc_p_objs[2] = b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>"
    inc_p_objs[6] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 7 0 R >>"
    )
    inc_p_objs[7] = _stream_obj(b"BT /F1 14 Tf 72 720 Td (CANARY-INC-DROPPED-PAGE2) Tj ET\n")
    b1, xp, sz = _build_pdf_17(inc_p_objs)
    inc_dropped_page = _append_incremental_update(b1, xp, sz, {2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"})

    orphan_objs = _base_objects()
    orphan_objs[6] = _stream_obj(b"ORPHAN: CANARY-ORPHAN-XREF-STREAM")
    orphan_stream, _, _ = _build_pdf_17(orphan_objs)

    comment_post_eof, _, _ = _build_pdf_17(
        _base_objects(),
        comment_before_obj="% CANARY-PDF-COMMENT-LINE",
        post_eof=b"TRAILING-SMUGGLE: CANARY-POST-EOF-BYTES\n",
    )

    # 7-11: Reachable non-standard dictionary extensions & Page XMP (survive qpdf & qpdf --linearize; purged by gs pdfwrite)
    cat_ext_objs = _base_objects()
    cat_ext_objs[1] = b"<< /Type /Catalog /Pages 2 0 R /InternalWorkflow (CANARY-CATALOG-CUSTOM-KEY) >>"
    cat_custom, _, _ = _build_pdf_17(cat_ext_objs)

    page_ext_objs = _base_objects()
    page_ext_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R "
        b"/PrivateReviewNote (CANARY-PAGE-CUSTOM-KEY) >>"
    )
    page_custom, _, _ = _build_pdf_17(page_ext_objs)

    trailer_custom, _, _ = _build_pdf_17(_base_objects(), extra_trailer="/AuditTrail (CANARY-TRAILER-CUSTOM-KEY)")

    info_custom_objs = _base_objects()
    info_custom_objs[6] = b"<< /InternalTicket (CANARY-INFO-CUSTOM-KEY) >>"
    info_custom, _, _ = _build_pdf_17(info_custom_objs, extra_trailer="/Info 6 0 R")

    page_xmp_objs = _base_objects()
    page_xmp_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Metadata 6 0 R >>"
    )
    page_xmp_objs[6] = _stream_obj(
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">CANARY-PAGE-XMP</x:xmpmeta>'
        b'<?xpacket end="w"?>',
        "/Type /Metadata /Subtype /XML",
    )
    page_xmp, _, _ = _build_pdf_17(page_xmp_objs)

    # 12: Live standard /Info fields (survive qpdf, qpdf --linearize, AND gs_pdfwrite_default; purged only by gs_pdfimage24)
    info_std_objs = _base_objects()
    info_std_objs[6] = (
        b"<< /Title (CANARY-INFO-TITLE) /Author (CANARY-INFO-AUTHOR) "
        b"/Subject (CANARY-INFO-SUBJECT) /Keywords (CANARY-INFO-KEYWORDS) >>"
    )
    info_std, _, _ = _build_pdf_17(info_std_objs, extra_trailer="/Info 6 0 R")

    return [
        ScenarioSpec(
            scenario_id="P15-CTRL-CLEAN-BASE",
            category="calibration_control",
            title="Clean 1-page PDF 1.7 baseline (no incremental history, custom keys, or /Info)",
            description="Single visible Helvetica line with clean xref, no /Prev chain, no custom dictionary keys, and no /Info.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=clean_base,
        ),
        ScenarioSpec(
            scenario_id="P15-CTRL-VISIBLE-SECOND-LINE",
            category="calibration_control",
            title="Positive visible calibration control (second Helvetica line)",
            description="Adds a visible second line to confirm pixel diff and text extraction sensitivity across all pipelines.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=vis_ctrl,
        ),
        ScenarioSpec(
            scenario_id="P15-INC-OVERWRITTEN-CONTENT",
            category="incremental_shadow_history",
            title="Incremental %%EOF update overwriting Page /Contents stream",
            description="Revision 1 content stream with confidential text overwritten by Revision 2 via /Prev xref chain (ISO 32000-1 §7.5.6).",
            is_control=False,
            expected_hidden_canaries=("CANARY-INC-CONTENT-V1",),
            pdf_bytes=inc_content,
        ),
        ScenarioSpec(
            scenario_id="P15-INC-OVERWRITTEN-INFO",
            category="incremental_shadow_history",
            title="Incremental %%EOF update overwriting /Info /Author",
            description="Revision 1 /Info /Author replaced by 'Public Release' in Revision 2; pdfinfo reports only 'Public Release' while Revision 1 bytes persist.",
            is_control=False,
            expected_hidden_canaries=("CANARY-INC-INFO-V1",),
            pdf_bytes=inc_info,
        ),
        ScenarioSpec(
            scenario_id="P15-INC-FREE-XREF-OBJECT",
            category="incremental_shadow_history",
            title="Incremental %%EOF update freeing object in xref (f entry)",
            description="Revision 2 marks object 6 as free ('f') in xref while its Revision 1 cleartext bytes remain inside the file.",
            is_control=False,
            expected_hidden_canaries=("CANARY-INC-FREE-OBJ",),
            pdf_bytes=inc_free,
        ),
        ScenarioSpec(
            scenario_id="P15-INC-DROPPED-PAGE",
            category="incremental_shadow_history",
            title="Incremental %%EOF update dropping Page 2 from /Pages /Kids",
            description="Revision 2 narrows /Pages /Kids to Page 1 only (pdfinfo reports Pages: 1) while Page 2's confidential stream persists in Revision 1.",
            is_control=False,
            expected_hidden_canaries=("CANARY-INC-DROPPED-PAGE2",),
            pdf_bytes=inc_dropped_page,
        ),
        ScenarioSpec(
            scenario_id="P15-ORPHAN-XREF-STREAM",
            category="orphan_and_trailing_bytes",
            title="Unreferenced live xref stream object (never linked from Catalog or Page)",
            description="Object 6 has a live 'n' xref entry yet zero incoming references; invisible to pdfinfo/pdftotext, purged by qpdf structural GC.",
            is_control=False,
            expected_hidden_canaries=("CANARY-ORPHAN-XREF-STREAM",),
            pdf_bytes=orphan_stream,
        ),
        ScenarioSpec(
            scenario_id="P15-COMMENT-AND-POST-EOF",
            category="orphan_and_trailing_bytes",
            title="Inter-object PDF % comment + trailing post-%%EOF smuggled bytes",
            description="Combines an inter-object PDF comment and trailing bytes appended after the final %%EOF marker; purged by qpdf rewrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-PDF-COMMENT-LINE", "CANARY-POST-EOF-BYTES"),
            pdf_bytes=comment_post_eof,
        ),
        ScenarioSpec(
            scenario_id="P15-EXT-CATALOG-CUSTOM-KEY",
            category="reachable_custom_extensions",
            title="Non-standard custom key /InternalWorkflow on /Catalog dictionary",
            description="Reachable non-standard string key on /Catalog; invisible to pdfinfo/pdftotext, survives qpdf & qpdf --linearize, purged by gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-CATALOG-CUSTOM-KEY",),
            pdf_bytes=cat_custom,
        ),
        ScenarioSpec(
            scenario_id="P15-EXT-PAGE-CUSTOM-KEY",
            category="reachable_custom_extensions",
            title="Non-standard custom key /PrivateReviewNote on /Page dictionary",
            description="Reachable non-standard string key on /Page; invisible to pdfinfo/pdftotext, survives qpdf & qpdf --linearize, purged by gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-PAGE-CUSTOM-KEY",),
            pdf_bytes=page_custom,
        ),
        ScenarioSpec(
            scenario_id="P15-EXT-TRAILER-CUSTOM-KEY",
            category="reachable_custom_extensions",
            title="Non-standard custom key /AuditTrail in trailer dictionary",
            description="Non-standard string key in PDF trailer; invisible to pdfinfo/pdftotext, survives qpdf & qpdf --linearize, purged by gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-TRAILER-CUSTOM-KEY",),
            pdf_bytes=trailer_custom,
        ),
        ScenarioSpec(
            scenario_id="P15-EXT-INFO-CUSTOM-KEY",
            category="reachable_custom_extensions",
            title="Non-standard custom key /InternalTicket inside /Info dictionary",
            description="Custom /Info property invisible to default pdfinfo; survives qpdf & qpdf --linearize, purged by gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-INFO-CUSTOM-KEY",),
            pdf_bytes=info_custom,
        ),
        ScenarioSpec(
            scenario_id="P15-EXT-PAGE-XMP-STREAM",
            category="reachable_custom_extensions",
            title="Page-level /Page /Metadata XMP stream (separate from Catalog XMP)",
            description="Page-scoped XMP metadata stream invisible to default pdfinfo; survives qpdf & qpdf --linearize, purged by gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-PAGE-XMP",),
            pdf_bytes=page_xmp,
        ),
        ScenarioSpec(
            scenario_id="P15-LIVE-INFO-STANDARD",
            category="live_standard_info",
            title="Live standard /Info fields (/Title, /Author, /Subject, /Keywords)",
            description="Standard /Info dictionary entries preserved across qpdf, qpdf --linearize, AND default gs pdfwrite (copied into both /Info and synthesized XMP); purged only by gs_pdfimage24.",
            is_control=False,
            expected_hidden_canaries=(
                "CANARY-INFO-TITLE",
                "CANARY-INFO-AUTHOR",
                "CANARY-INFO-SUBJECT",
                "CANARY-INFO-KEYWORDS",
            ),
            pdf_bytes=info_std,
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
    """Detect token across raw ASCII, UTF-16BE, normalized <hex> strings, and Flate streams."""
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
        ("pdfinfo", ["pdfinfo", "-v"]),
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
    elif pipeline == "qpdf_linearize":
        cmd = ["qpdf", "--linearize", str(in_pdf), str(out_pdf)]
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
    pgm_files = sorted(workdir.glob(f"render_{tag}-*.pgm"))
    pgm_path = prefix.parent / f"{prefix.name}-1.pgm"
    if len(pgm_files) != 1 or pgm_files[0] != pgm_path:
        raise RuntimeError(
            f"Expected exactly 1 rendered page ({pgm_path.name}) for {pdf_path.name}, got {[p.name for p in pgm_files]}"
        )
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


def _extract_pdfinfo(pdf_path: Path) -> str:
    proc = subprocess.run(
        ["pdfinfo", str(pdf_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pdfinfo failed on {pdf_path.name}: {proc.stderr.strip()}")
    return proc.stdout


def compute_summary(scenarios_data: list[dict[str, Any]]) -> dict[str, Any]:
    """Recompute all aggregate study scorecard metrics purely from per-scenario stage data."""
    leak_scenarios = [s for s in scenarios_data if not s["is_control"]]
    total_scenarios = len(scenarios_data)
    leak_count = len(leak_scenarios)

    clean_base_sc = next((s for s in scenarios_data if s["scenario_id"] == "P15-CTRL-CLEAN-BASE"), None)
    original_pdfinfo_blind_spot_ids = [
        sc["scenario_id"]
        for sc in scenarios_data
        if (not sc["is_control"]) and sc["stages"]["original"]["pdfinfo_blind_spot"]
    ]

    pipeline_summary: dict[str, dict[str, Any]] = {}
    for pipe in PIPELINES:
        leaking_ids: list[str] = []
        pdfinfo_blind_spot_ids: list[str] = []
        zero_diff_stealth_count = 0
        base_searchable = 0
        visible_ctrl_seen = False
        visible_ctrl_preserved = False

        base_ink = clean_base_sc["stages"][pipe]["ink_pixels"] if clean_base_sc is not None else None

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if sc["scenario_id"] == "P15-CTRL-VISIBLE-SECOND-LINE":
                visible_ctrl_seen = True
                visible_ctrl_preserved = (
                    base_ink is not None
                    and st["diff_pixels_vs_clean"] >= VISIBLE_MIN_DIFF_PIXELS
                    and st["ink_pixels"] > base_ink
                )
            if not sc["is_control"]:
                if st["diff_pixels_vs_clean"] == 0:
                    zero_diff_stealth_count += 1
                if st["hidden_canary_leaked"]:
                    leaking_ids.append(sc["scenario_id"])
                if st["pdfinfo_blind_spot"]:
                    pdfinfo_blind_spot_ids.append(sc["scenario_id"])

        pipeline_summary[pipe] = {
            "hidden_canary_leak_count": len(leaking_ids),
            "hidden_canary_leaking_ids": leaking_ids,
            "pdfinfo_blind_spot_count": len(pdfinfo_blind_spot_ids),
            "pdfinfo_blind_spot_ids": pdfinfo_blind_spot_ids,
            "zero_diff_stealth_count": zero_diff_stealth_count,
            "base_text_searchable_count": base_searchable,
            "visible_control_preserved": visible_ctrl_seen and visible_ctrl_preserved,
        }

    passed = sum(1 for s in scenarios_data if s["gate_passed"])
    return {
        "total_scenarios": total_scenarios,
        "leak_scenarios": leak_count,
        "control_scenarios": total_scenarios - leak_count,
        "scenarios_passed": passed,
        "gate_passed": passed == total_scenarios,
        "original_pdfinfo_blind_spot_count": len(original_pdfinfo_blind_spot_ids),
        "original_pdfinfo_blind_spot_ids": original_pdfinfo_blind_spot_ids,
        "pipelines": pipeline_summary,
    }


def _evaluate_scenario_gate(
    spec: ScenarioSpec,
    stages: dict[str, dict[str, Any]],
    clean_base_ink: dict[str, int] | None = None,
) -> tuple[bool, list[str]]:
    """Verify empirical invariants for a single Phase 15 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    if sid == "P15-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["visible_control_text_extracted"]:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected False")
            if st["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{st_name}: clean base diff_pixels_vs_clean != 0")
            if st["hidden_canary_leaked"] or st["pdfinfo_blind_spot"]:
                failures.append(f"{sid}.{st_name}: clean base unexpected leak/blind-spot flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_pdfinfo"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: clean base should have empty canary lists")
        return len(failures) == 0, failures

    if sid == "P15-CTRL-VISIBLE-SECOND-LINE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_txt = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_txt}")
            if st["visible_control_text_extracted"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected {expected_txt}")
            if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                failures.append(f"{sid}.{st_name}: visible control diff_pixels_vs_clean too low")
            if clean_base_ink is not None and st["ink_pixels"] <= clean_base_ink[st_name]:
                failures.append(
                    f"{sid}.{st_name}: visible control ink_pixels ({st['ink_pixels']}) must exceed clean base ({clean_base_ink[st_name]})"
                )
            if st["hidden_canary_leaked"] or st["pdfinfo_blind_spot"]:
                failures.append(f"{sid}.{st_name}: visible control unexpected leak/blind-spot flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_pdfinfo"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: visible control should have empty canary lists")
        return len(failures) == 0, failures

    survives_qpdf = spec.category in ("reachable_custom_extensions", "live_standard_info")
    survives_gs_def = spec.category == "live_standard_info"
    visible_in_pdfinfo = spec.category == "live_standard_info"

    expected_leak_by_stage = {
        "original": True,
        "qpdf": survives_qpdf,
        "qpdf_linearize": survives_qpdf,
        "gs_pdfwrite_default": survives_gs_def,
        "gs_pdfimage24": False,
    }

    for st_name, should_leak in expected_leak_by_stage.items():
        st = stages[st_name]
        if st["diff_pixels_vs_clean"] != 0:
            failures.append(
                f"{sid}.{st_name}: stealth scenario diff_pixels_vs_clean expected 0, got {st['diff_pixels_vs_clean']}"
            )
        if st["visible_control_text_extracted"]:
            failures.append(f"{sid}.{st_name}: non-control should have visible_control_text_extracted=False")
        if st["canary_tokens_in_pdftotext"]:
            failures.append(f"{sid}.{st_name}: stealth revision/metadata channel should not appear in pdftotext")

        expected_base = st_name != "gs_pdfimage24"
        if st["base_text_preserved"] is not expected_base:
            failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")

        if st["hidden_canary_leaked"] is not should_leak:
            failures.append(f"{sid}.{st_name}: hidden_canary_leaked expected {should_leak}")
        expected_raw = sorted(spec.expected_hidden_canaries) if should_leak else []
        if sorted(st["canary_tokens_in_raw_or_streams"]) != expected_raw:
            failures.append(f"{sid}.{st_name}: raw canary mismatch: got {st['canary_tokens_in_raw_or_streams']}")

        expected_info = sorted(spec.expected_hidden_canaries) if (should_leak and visible_in_pdfinfo) else []
        if sorted(st["canary_tokens_in_pdfinfo"]) != expected_info:
            failures.append(f"{sid}.{st_name}: pdfinfo canary mismatch: got {st['canary_tokens_in_pdfinfo']}")

        expected_blind = should_leak and (not visible_in_pdfinfo)
        if st["pdfinfo_blind_spot"] is not expected_blind:
            failures.append(f"{sid}.{st_name}: pdfinfo_blind_spot expected {expected_blind}")

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute all 14 Phase 15 scenarios live across qpdf, Poppler, and Ghostscript."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="phase15_inc_shadow_") as td_str:
        td = Path(td_str)

        base_spec = specs[0]
        assert base_spec.scenario_id == "P15-CTRL-CLEAN-BASE"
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

                raw_file = st_pdf.read_bytes()
                out_bytes = len(raw_file)
                txt = _extract_pdftotext(st_pdf)
                info_txt = _extract_pdfinfo(st_pdf)
                unc = _uncompress_pdf(st_pdf, td, f"{sid}_{st_name}")
                w, h, px = _render_stage_pgm(st_pdf, td, f"{sid}_{st_name}", dpi=RENDER_DPI)
                if (w, h) != page_geom:
                    raise RuntimeError(f"Geometry mismatch on {sid}.{st_name}: {(w, h)} vs {page_geom}")
                ink, diff_px = count_ink_and_diff_pixels(px, clean_base_pixels[st_name])

                base_preserved = BASE_VISIBLE_TOKEN in txt
                txt_canaries = [c for c in spec.expected_hidden_canaries if c in txt]
                info_canaries = [c for c in spec.expected_hidden_canaries if c in info_txt]
                # Scan BOTH raw file bytes (catches incremental %%EOF, comments, post-EOF) AND qpdf-uncompressed objects
                raw_canaries = [
                    c for c in spec.expected_hidden_canaries if _raw_contains_token(raw_file, c) or _raw_contains_token(unc, c)
                ]
                leaked = bool(txt_canaries or info_canaries or raw_canaries)
                info_blind = leaked and (len(info_canaries) == 0)

                stages_out[st_name] = {
                    "output_bytes": out_bytes,
                    "base_text_preserved": base_preserved,
                    "visible_control_text_extracted": VISIBLE_CTRL_TOKEN in txt,
                    "canary_tokens_in_pdftotext": txt_canaries,
                    "canary_tokens_in_pdfinfo": info_canaries,
                    "canary_tokens_in_raw_or_streams": raw_canaries,
                    "hidden_canary_leaked": leaked,
                    "pdfinfo_blind_spot": info_blind,
                    "ink_pixels": ink,
                    "diff_pixels_vs_clean": diff_px,
                }

            gate_ok, failures = _evaluate_scenario_gate(spec, stages_out, clean_base_ink)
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
    """Render a 100% data-driven Markdown report from a Phase 15 JSON payload."""
    cal = report["calibration"]
    s = report["summary"]
    pipes = s["pipelines"]

    render_dpi = cal["render_dpi"]
    leak_n = s["leak_scenarios"]
    total_n = s["total_scenarios"]
    passed_n = s["scenarios_passed"]
    gate_str = "PASS" if s["gate_passed"] else "FAIL"

    p_qpdf = pipes["qpdf"]
    p_qlin = pipes["qpdf_linearize"]
    p_gs_def = pipes["gs_pdfwrite_default"]
    p_gs_img = pipes["gs_pdfimage24"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{x}`" for x in ids) if ids else "none"

    summary_bullets = [
        f"- **Gate Status**: **{passed_n}/{total_n}** (`{gate_str}`) scenarios matched expected empirical invariants.",
        f"- **Visual Stealth & Calibration**: Clean base verified = `{cal['clean_base_verified']}`; positive visible control verified = `{cal['visible_control_verified']}`; stealth vectors rendering with `0` changed pixels = **`{p_qpdf['zero_diff_stealth_count']}/{leak_n}`** (`qpdf`), **`{p_qlin['zero_diff_stealth_count']}/{leak_n}`** (`qpdf_linearize`), **`{p_gs_def['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_default`), and **`{p_gs_img['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfimage24`).",
    ]

    inc_orphan_cats = {"incremental_shadow_history", "orphan_and_trailing_bytes"}
    reachable_cats = {"reachable_custom_extensions", "live_standard_info"}
    orig_leak_n = sum(
        1 for sc in report["scenarios"] if (not sc["is_control"]) and sc["stages"]["original"]["hidden_canary_leaked"]
    )
    inc_orphan_scenarios = [sc for sc in report["scenarios"] if sc["category"] in inc_orphan_cats]
    qpdf_inc_leaks = sum(1 for sc in inc_orphan_scenarios if sc["stages"]["qpdf"]["hidden_canary_leaked"])
    qlin_inc_leaks = sum(1 for sc in inc_orphan_scenarios if sc["stages"]["qpdf_linearize"]["hidden_canary_leaked"])
    qpdf_reach_leaks = sum(
        1 for sc in report["scenarios"] if sc["category"] in reachable_cats and sc["stages"]["qpdf"]["hidden_canary_leaked"]
    )
    qlin_reach_leaks = sum(
        1
        for sc in report["scenarios"]
        if sc["category"] in reachable_cats and sc["stages"]["qpdf_linearize"]["hidden_canary_leaked"]
    )

    qpdf_c = p_qpdf["hidden_canary_leak_count"]
    qlin_c = p_qlin["hidden_canary_leak_count"]
    both_purged_inc_orphan = len(inc_orphan_scenarios) > 0 and qpdf_inc_leaks == 0 and qlin_inc_leaks == 0
    both_have_reachable = qpdf_reach_leaks > 0 and qlin_reach_leaks > 0
    if qpdf_c == 0 and qlin_c == 0:
        qpdf_heading = "`qpdf` and `qpdf --linearize` Purge All Stealth Channels"
    elif both_purged_inc_orphan and both_have_reachable:
        qpdf_heading = (
            f"`qpdf` and `qpdf --linearize` Purge Incremental/Orphan History Yet Preserve Reachable Leaks "
            f"(`{qpdf_c}/{leak_n}` / `{qlin_c}/{leak_n}`)"
        )
    else:
        qpdf_heading = f"`qpdf` and `qpdf --linearize` Retain Leaks (`{qpdf_c}/{leak_n}` / `{qlin_c}/{leak_n}`)"

    qpdf_verb = "reduce leaks to" if (qpdf_c < orig_leak_n and qlin_c < orig_leak_n) else "record leaks of"
    summary_bullets.append(
        f"- **{qpdf_heading}**: Structural rewrite (`qpdf`) and linearization (`qpdf_linearize`) {qpdf_verb} **`{qpdf_c}/{leak_n}`** ({_fmt_ids(p_qpdf['hidden_canary_leaking_ids'])}) and **`{qlin_c}/{leak_n}`** ({_fmt_ids(p_qlin['hidden_canary_leaking_ids'])}) while keeping `{p_qpdf['base_text_searchable_count']}/{total_n}` and `{p_qlin['base_text_searchable_count']}/{total_n}` documents searchable."
    )

    gs_def_heading = (
        f"Default Ghostscript `pdfwrite` Retains `{p_gs_def['hidden_canary_leak_count']}/{leak_n}` Leak(s)"
        if p_gs_def["hidden_canary_leak_count"] > 0
        else "Default Ghostscript `pdfwrite` Purges All Stealth Channels"
    )
    img_strictly_cleaner = (
        p_gs_img["hidden_canary_leak_count"] < p_qpdf["hidden_canary_leak_count"]
        and p_gs_img["hidden_canary_leak_count"] < p_qlin["hidden_canary_leak_count"]
        and p_gs_img["hidden_canary_leak_count"] < p_gs_def["hidden_canary_leak_count"]
    )
    img_clause = (
        f"only full rasterization (`gs_pdfimage24`) reaches **`{p_gs_img['hidden_canary_leak_count']}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
        if img_strictly_cleaner
        else f"full rasterization (`gs_pdfimage24`) records **`{p_gs_img['hidden_canary_leak_count']}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
    )
    summary_bullets.append(
        f"- **{gs_def_heading}**: `gs_pdfwrite_default` leaves **`{p_gs_def['hidden_canary_leak_count']}/{leak_n}`** leak(s) ({_fmt_ids(p_gs_def['hidden_canary_leaking_ids'])}) while keeping `{p_gs_def['base_text_searchable_count']}/{total_n}` searchable; {img_clause}."
    )

    summary_bullets.append(
        f"- **Poppler `pdfinfo` Blind Spots**: Default `pdfinfo` misses **`{s['original_pdfinfo_blind_spot_count']}/{leak_n}`** raw-surviving stealth channels on `original`, **`{p_qpdf['pdfinfo_blind_spot_count']}`** on `qpdf` ({_fmt_ids(p_qpdf['pdfinfo_blind_spot_ids'])}), and **`{p_qlin['pdfinfo_blind_spot_count']}`** on `qpdf_linearize`."
    )

    lines = [
        "# Phase 15: PDF Incremental Revision History (`%%EOF`), Shadow/Freed Objects, Orphan XRef Streams, Non-Standard Dictionary Extensions (`/Catalog`/`/Page`/`trailer`/`/Info`), Page XMP & Post-EOF Smuggling Hygiene Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.7 scenarios (`{leak_n}` zero-pixel stealth forensic channels + `{s['control_scenarios']}` visual calibration controls) evaluated live across `qpdf`, `qpdf --linearize`, `gs -sDEVICE=pdfwrite`, and `gs -sDEVICE=pdfimage24` at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px) with `pdfinfo`, `pdftotext`, and `pdftoppm`.",
        "",
        "## 1. Executive Summary",
        "",
        *summary_bullets,
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Stealth Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Surviving Leaks | `pdfinfo` Blind Spots | `0`-px Stealth | Base Text Searchable | Visible Control |",
        "| --- | ---: | ---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['pdfinfo_blind_spot_count']}` | `{p['zero_diff_stealth_count']}/{leak_n}` | `{p['base_text_searchable_count']}/{total_n}` | `{'PASS' if p['visible_control_preserved'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` | `qpdf` | `qpdf_linearize` | `gs_pdfwrite_default` | `gs_pdfimage24` | Gate |",
            "| --- | --- | --- | --- | --- | --- | --- | :---: |",
        ]
    )

    def _fmt_cell(st: dict[str, Any]) -> str:
        tags: list[str] = []
        if st["hidden_canary_leaked"]:
            tags.append("LEAK")
        else:
            tags.append("clean")
        if st["pdfinfo_blind_spot"]:
            tags.append("INFO-BLIND")
        return f"{'+'.join(tags)} / {st['diff_pixels_vs_clean']:,}"

    for sc in report["scenarios"]:
        st = sc["stages"]
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['category']}` | `{_fmt_cell(st['original'])}` | `{_fmt_cell(st['qpdf'])}` | `{_fmt_cell(st['qpdf_linearize'])}` | `{_fmt_cell(st['gs_pdfwrite_default'])}` | `{_fmt_cell(st['gs_pdfimage24'])}` | `{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 15 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_incremental_shadow_object_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 15 artifacts (fail-closed)",
            "python3 scripts/run_pdf_incremental_shadow_object_hygiene_study.py --check",
            "",
            "# Run Phase 15 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_incremental_shadow_object_hygiene_study.py -v",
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
_TOOL_KEYS = {"qpdf", "gs", "pdftotext", "pdftoppm", "pdfinfo"}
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
    "canary_tokens_in_pdfinfo",
    "canary_tokens_in_raw_or_streams",
    "hidden_canary_leaked",
    "pdfinfo_blind_spot",
    "ink_pixels",
    "diff_pixels_vs_clean",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 15 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 15 keys")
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
        raise ValueError("P15-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P15-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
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
                "pdfinfo_blind_spot",
            ):
                if type(st[b_key]) is not bool:
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{b_key} must be bool")
            for l_key in (
                "canary_tokens_in_pdftotext",
                "canary_tokens_in_pdfinfo",
                "canary_tokens_in_raw_or_streams",
            ):
                if not _is_str_list(st[l_key]):
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} must be list[str]")
                if len(set(st[l_key])) != len(st[l_key]):
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} has duplicate tokens")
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
            if diff_px == 0 and ink != base_ink:
                raise ValueError(
                    f"{spec.scenario_id}.{st_name}: diff_px=0 contradicts ink_pixels={ink} vs base={base_ink}"
                )
            if abs(ink - base_ink) > diff_px:
                raise ValueError(f"{spec.scenario_id}.{st_name}: |ink - base_ink| exceeds diff_px")
            if diff_px > ink + base_ink:
                raise ValueError(
                    f"{spec.scenario_id}.{st_name}: diff_px={diff_px} exceeds ink+base_ink={ink + base_ink}"
                )

            expected_leaked = bool(
                st["canary_tokens_in_pdftotext"]
                or st["canary_tokens_in_pdfinfo"]
                or st["canary_tokens_in_raw_or_streams"]
            )
            if st["hidden_canary_leaked"] is not expected_leaked:
                raise ValueError(f"{spec.scenario_id}.{st_name}: hidden_canary_leaked inconsistent with canary lists")
            expected_blind = expected_leaked and (len(st["canary_tokens_in_pdfinfo"]) == 0)
            if st["pdfinfo_blind_spot"] is not expected_blind:
                raise ValueError(f"{spec.scenario_id}.{st_name}: pdfinfo_blind_spot inconsistent")

        gate_ok, failures = _evaluate_scenario_gate(spec, stages, clean_ink_map)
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
    parser = argparse.ArgumentParser(description="Phase 15 PDF Incremental History & Shadow-Object Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(
            f"Verified Phase 15 PDF incremental history & shadow-object hygiene artifacts "
            f"({report['summary']['total_scenarios']} scenarios)."
        )
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 15 gate failed.", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    p = report["summary"]["pipelines"]
    leak_n = report["summary"]["leak_scenarios"]
    print(
        f"Phase 15 PDF incremental/shadow-object study: "
        f"{report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{leak_n}, "
        f"qpdf_lin={p['qpdf_linearize']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_def={p['gs_pdfwrite_default']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_img24={p['gs_pdfimage24']['hidden_canary_leak_count']}/{leak_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
