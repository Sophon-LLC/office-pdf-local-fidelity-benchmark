#!/usr/bin/env python3
"""Phase 14: PDF Graphics-State Concealment — Transparency Groups (/SMask, /ca 0, /BM Blend Modes),
Tiling Patterns (/PatternType 1), Form XObject /BBox & /Matrix Clipping, and PDF 1.3
Transparency-Flattening Survival Study.

Evaluates 14 deterministic synthetic PDF 1.7 scenarios (12 zero-pixel stealth graphics-state,
transparency, tiling-pattern, and Form XObject vectors + 2 visual calibration controls)
across 4 local CLI pipelines:
  1. qpdf                     (structural rewrite)
  2. gs_pdfwrite_default      (Ghostscript pdfwrite default)
  3. gs_pdfwrite_pdf13        (Ghostscript pdfwrite -dCompatibilityLevel=1.3 transparency flattener)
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
JSON_OUT_PATH = RESULTS_DIR / "pdf-graphics-transparency-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-GRAPHICS-TRANSPARENCY-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase14-pdf-graphics-transparency-hygiene-study"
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
    "gs_pdfwrite_pdf13",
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


def _build_pdf_17(objects: dict[int, bytes]) -> bytes:
    """Assemble a deterministic, cross-reference-valid PDF 1.7 binary."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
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


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 14 deterministic synthetic Phase 14 PDF 1.7 scenarios."""
    vis_ctrl = _base_objects()
    vis_ctrl[5] = _stream_obj(
        _BASE_STREAM + f"BT /F1 14 Tf 72 640 Td ({VISIBLE_CTRL_TOKEN}) Tj ET\n".encode("ascii")
    )

    # 1-4: Transparency & Blend-Mode Concealment
    smask = _base_objects()
    smask[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ExtGState << /GS1 6 0 R >> >> /Contents 5 0 R >>"
    )
    smask[5] = _stream_obj(_BASE_STREAM + b"q /GS1 gs 1 1 1 rg 100 300 200 40 re f Q\n")
    smask[6] = b"<< /Type /ExtGState /SMask << /Type /Mask /S /Luminosity /G 7 0 R >> >>"
    smask[7] = _stream_obj(
        b"0 0 0 rg 0 0 200 40 re f BT /F1 14 Tf 10 10 Td (CANARY-SMASK-GROUP-TEXT) Tj ET\n",
        "/Type /XObject /Subtype /Form /BBox [0 0 200 40] /Group << /S /Transparency /CS /DeviceRGB >> /Resources << /Font << /F1 4 0 R >> >>",
    )

    alpha0 = _base_objects()
    alpha0[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> "
        b"/ExtGState << /GS0 << /Type /ExtGState /ca 0 /CA 0 >> >> "
        b"/XObject << /Fm1 6 0 R >> >> /Contents 5 0 R >>"
    )
    alpha0[5] = _stream_obj(_BASE_STREAM + b"q /GS0 gs 1 0 0 1 100 400 cm /Fm1 Do Q\n")
    alpha0[6] = _stream_obj(
        b"BT /F1 14 Tf 10 20 Td (CANARY-ALPHA0-FORM-TEXT) Tj ET\n",
        "/Type /XObject /Subtype /Form /BBox [0 0 300 60] /Group << /S /Transparency /CS /DeviceRGB >> /Resources << /Font << /F1 4 0 R >> >>",
    )

    bm_screen = _base_objects()
    bm_screen[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ExtGState << /GS1 << /Type /ExtGState /BM /Screen >> >> >> /Contents 5 0 R >>"
    )
    bm_screen[5] = _stream_obj(
        _BASE_STREAM
        + b"q 1 1 1 rg 60 380 320 40 re f /GS1 gs 0 0 0 rg BT /F1 14 Tf 72 395 Td (CANARY-BM-SCREEN-TEXT) Tj ET Q\n"
    )

    bm_lighten = _base_objects()
    bm_lighten[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ExtGState << /GS1 << /Type /ExtGState /BM /Lighten >> >> >> /Contents 5 0 R >>"
    )
    bm_lighten[5] = _stream_obj(
        _BASE_STREAM
        + b"q 1 1 1 rg 60 380 320 40 re f /GS1 gs 0 0 0 rg BT /F1 14 Tf 72 395 Td (CANARY-BM-LIGHTEN-TEXT) Tj ET Q\n"
    )

    # 5-8: Tiling Patterns & Sub-Pixel Matrices
    pat_white = _base_objects()
    pat_white[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /Pattern << /P1 6 0 R >> >> /Contents 5 0 R >>"
    )
    pat_white[5] = _stream_obj(_BASE_STREAM + b"q /Pattern cs /P1 scn 100 300 200 50 re f Q\n")
    pat_white[6] = _stream_obj(
        b"1 1 1 rg BT /F1 14 Tf 10 20 Td (CANARY-WHITE-PATTERN-TEXT) Tj ET\n",
        "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 200 50] /XStep 200 /YStep 50 /Resources << /Font << /F1 4 0 R >> >>",
    )

    pat_tr3 = _base_objects()
    pat_tr3[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /Pattern << /P1 6 0 R >> >> /Contents 5 0 R >>"
    )
    pat_tr3[5] = _stream_obj(_BASE_STREAM + b"q /Pattern cs /P1 scn 100 300 200 50 re f Q\n")
    pat_tr3[6] = _stream_obj(
        b"BT /F1 14 Tf 3 Tr 10 20 Td (CANARY-TR3-PATTERN-TEXT) Tj ET\n",
        "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 200 50] /XStep 200 /YStep 50 /Resources << /Font << /F1 4 0 R >> >>",
    )

    form_micro = _base_objects()
    form_micro[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /XObject << /Fm1 6 0 R >> >> /Contents 5 0 R >>"
    )
    form_micro[5] = _stream_obj(_BASE_STREAM + b"q 1 0 0 1 100 400 cm /Fm1 Do Q\n")
    form_micro[6] = _stream_obj(
        b"BT /F1 14 Tf 10 20 Td (CANARY-FORM-MICRO-MATRIX) Tj ET\n",
        "/Type /XObject /Subtype /Form /BBox [0 0 300 60] /Matrix [0.0001 0 0 0.0001 0 0] /Resources << /Font << /F1 4 0 R >> >>",
    )

    ctm_micro = _base_objects()
    ctm_micro[5] = _stream_obj(
        _BASE_STREAM + b"q 0.0001 0 0 0.0001 100 400 cm BT /F1 14 Tf 0 0 Td (CANARY-MICRO-CTM-TEXT) Tj ET Q\n"
    )

    # 9-12: Form /BBox Clipping & Unreferenced Resources
    form_bbox = _base_objects()
    form_bbox[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /XObject << /Fm1 6 0 R >> >> /Contents 5 0 R >>"
    )
    form_bbox[5] = _stream_obj(_BASE_STREAM + b"q 1 0 0 1 100 500 cm /Fm1 Do Q\n")
    form_bbox[6] = _stream_obj(
        b"BT /F1 14 Tf 10 -200 Td (CANARY-FORM-BBOX-CLIP) Tj ET\n",
        "/Type /XObject /Subtype /Form /BBox [0 0 200 100] /Resources << /Font << /F1 4 0 R >> >>",
    )

    form_nested = _base_objects()
    form_nested[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /XObject << /Fm1 6 0 R >> >> /Contents 5 0 R >>"
    )
    form_nested[5] = _stream_obj(_BASE_STREAM + b"q 1 0 0 1 100 500 cm /Fm1 Do Q\n")
    form_nested[6] = _stream_obj(
        b"q /Fm2 Do Q\n",
        "/Type /XObject /Subtype /Form /BBox [0 0 200 100] /Resources << /XObject << /Fm2 7 0 R >> >>",
    )
    form_nested[7] = _stream_obj(
        b"BT /F1 14 Tf 10 10 Td (CANARY-FORM-MATRIX-CLIP) Tj ET\n",
        "/Type /XObject /Subtype /Form /BBox [0 0 400 100] /Matrix [1 0 0 1 500 500] /Resources << /Font << /F1 4 0 R >> >>",
    )

    orphan_form = _base_objects()
    orphan_form[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /XObject << /FmUnused 6 0 R >> >> /Contents 5 0 R >>"
    )
    orphan_form[6] = _stream_obj(
        b"BT /F1 14 Tf 10 20 Td (CANARY-ORPHAN-FORM-XOBJ) Tj ET\n",
        "/Type /XObject /Subtype /Form /BBox [0 0 200 100] /Resources << /Font << /F1 4 0 R >> >>",
    )

    orphan_pat = _base_objects()
    orphan_pat[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /Pattern << /P1 6 0 R >> >> /Contents 5 0 R >>"
    )
    orphan_pat[6] = _stream_obj(
        b"BT /F1 14 Tf 10 20 Td (CANARY-ORPHAN-PATTERN) Tj ET\n",
        "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 200 100] /XStep 200 /YStep 100 /Resources << /Font << /F1 4 0 R >> >>",
    )

    return [
        ScenarioSpec(
            scenario_id="P14-CTRL-CLEAN-BASE",
            category="calibration_control",
            title="Clean 1-page PDF 1.7 baseline (no transparency, patterns, or Form XObjects)",
            description="Single visible Helvetica line with no ExtGState transparency, patterns, or XObjects.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=_build_pdf_17(_base_objects()),
        ),
        ScenarioSpec(
            scenario_id="P14-CTRL-VISIBLE-SECOND-LINE",
            category="calibration_control",
            title="Positive visible calibration control (second Helvetica line)",
            description="Adds a visible second line to confirm pixel diff and text extraction sensitivity across all pipelines.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=_build_pdf_17(vis_ctrl),
        ),
        ScenarioSpec(
            scenario_id="P14-TRANS-SMASK-LUMINOSITY",
            category="transparency_and_blend_modes",
            title="ExtGState /SMask /Luminosity zero-opacity Form XObject text",
            description="Hidden text inside /SMask /Luminosity transparency group (ISO 32000-1 §11.6.5); survives default gs pdfwrite, purged by -dCompatibilityLevel=1.3 at the cost of whole-page rasterization.",
            is_control=False,
            expected_hidden_canaries=("CANARY-SMASK-GROUP-TEXT",),
            pdf_bytes=_build_pdf_17(smask),
        ),
        ScenarioSpec(
            scenario_id="P14-TRANS-ALPHA0-FORM",
            category="transparency_and_blend_modes",
            title="ExtGState /ca 0 /CA 0 Transparency Group Form XObject",
            description="Zero-alpha Transparency Group Form XObject (ISO 32000-1 §11.6.4); survives default gs pdfwrite, silently rasterized on -dCompatibilityLevel=1.3.",
            is_control=False,
            expected_hidden_canaries=("CANARY-ALPHA0-FORM-TEXT",),
            pdf_bytes=_build_pdf_17(alpha0),
        ),
        ScenarioSpec(
            scenario_id="P14-TRANS-BM-SCREEN",
            category="transparency_and_blend_modes",
            title="ExtGState /BM /Screen blend-mode black text over white backdrop",
            description="Standard black text rendered via /BM /Screen over explicit white backdrop (ISO 32000-1 §11.3.5); 0 diff pixels, survives default gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-BM-SCREEN-TEXT",),
            pdf_bytes=_build_pdf_17(bm_screen),
        ),
        ScenarioSpec(
            scenario_id="P14-TRANS-BM-LIGHTEN",
            category="transparency_and_blend_modes",
            title="ExtGState /BM /Lighten blend-mode black text over white backdrop",
            description="Standard black text rendered via /BM /Lighten over explicit white backdrop (ISO 32000-1 §11.3.5); 0 diff pixels, survives default gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-BM-LIGHTEN-TEXT",),
            pdf_bytes=_build_pdf_17(bm_lighten),
        ),
        ScenarioSpec(
            scenario_id="P14-PATTERN-WHITE-TEXT",
            category="tiling_pattern_and_micro_matrix",
            title="Active /PatternType 1 Tiling Pattern with white text (pdftotext blind spot)",
            description="Painted /PatternType 1 Tiling Pattern containing 1 1 1 rg text (ISO 32000-1 §8.7.3); invisible to pdftotext yet survives qpdf, default gs pdfwrite, and -dCompatibilityLevel=1.3.",
            is_control=False,
            expected_hidden_canaries=("CANARY-WHITE-PATTERN-TEXT",),
            pdf_bytes=_build_pdf_17(pat_white),
        ),
        ScenarioSpec(
            scenario_id="P14-PATTERN-TR3-INVISIBLE",
            category="tiling_pattern_and_micro_matrix",
            title="Active /PatternType 1 Tiling Pattern with 3 Tr invisible text (pdftotext blind spot)",
            description="Painted /PatternType 1 Tiling Pattern using invisible text render mode 3 Tr; invisible to pdftotext yet survives qpdf, default gs pdfwrite, and -dCompatibilityLevel=1.3.",
            is_control=False,
            expected_hidden_canaries=("CANARY-TR3-PATTERN-TEXT",),
            pdf_bytes=_build_pdf_17(pat_tr3),
        ),
        ScenarioSpec(
            scenario_id="P14-FORM-MICRO-MATRIX",
            category="tiling_pattern_and_micro_matrix",
            title="Form XObject /Matrix [0.0001 0 0 0.0001 0 0] sub-pixel scaling",
            description="Sub-pixel scaled Form XObject /Matrix (ISO 32000-1 §8.10.2); 0 diff pixels, survives qpdf, default gs pdfwrite, and -dCompatibilityLevel=1.3.",
            is_control=False,
            expected_hidden_canaries=("CANARY-FORM-MICRO-MATRIX",),
            pdf_bytes=_build_pdf_17(form_micro),
        ),
        ScenarioSpec(
            scenario_id="P14-CTM-MICRO-SCALE",
            category="tiling_pattern_and_micro_matrix",
            title="Inline 0.0001x CTM sub-pixel scaled text",
            description="Inline sub-pixel CTM scaling (0.0001 0 0 0.0001 cm); 0 diff pixels, survives qpdf, default gs pdfwrite, and -dCompatibilityLevel=1.3.",
            is_control=False,
            expected_hidden_canaries=("CANARY-MICRO-CTM-TEXT",),
            pdf_bytes=_build_pdf_17(ctm_micro),
        ),
        ScenarioSpec(
            scenario_id="P14-FORM-BBOX-CLIP",
            category="form_bbox_and_orphan_resources",
            title="Invoked Form XObject clipped outside its own /BBox",
            description="Form XObject placing text at y=-200 outside /BBox [0 0 200 100]; extracted by pdftotext on original/qpdf and purged by gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-FORM-BBOX-CLIP",),
            pdf_bytes=_build_pdf_17(form_bbox),
        ),
        ScenarioSpec(
            scenario_id="P14-FORM-NESTED-MATRIX-CLIP",
            category="form_bbox_and_orphan_resources",
            title="Nested Form XObject shifted outside outer /BBox via /Matrix (pdftotext blind spot)",
            description="Inner Form XObject translated to (500, 500) outside outer /BBox [0 0 200 100]; invisible to pdftotext yet persists through qpdf.",
            is_control=False,
            expected_hidden_canaries=("CANARY-FORM-MATRIX-CLIP",),
            pdf_bytes=_build_pdf_17(form_nested),
        ),
        ScenarioSpec(
            scenario_id="P14-ORPHAN-FORM-XOBJECT",
            category="form_bbox_and_orphan_resources",
            title="Unreferenced Form XObject in /Resources /XObject (pdftotext blind spot)",
            description="Form XObject declared in page /Resources /XObject without any Do operator; invisible to pdftotext yet persists through qpdf.",
            is_control=False,
            expected_hidden_canaries=("CANARY-ORPHAN-FORM-XOBJ",),
            pdf_bytes=_build_pdf_17(orphan_form),
        ),
        ScenarioSpec(
            scenario_id="P14-ORPHAN-TILING-PATTERN",
            category="form_bbox_and_orphan_resources",
            title="Unreferenced /PatternType 1 Tiling Pattern in /Resources /Pattern (pdftotext blind spot)",
            description="Tiling Pattern declared in page /Resources /Pattern without any scn paint call; invisible to pdftotext yet persists through qpdf.",
            is_control=False,
            expected_hidden_canaries=("CANARY-ORPHAN-PATTERN",),
            pdf_bytes=_build_pdf_17(orphan_pat),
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
    elif pipeline == "gs_pdfwrite_pdf13":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfwrite",
            "-dCompatibilityLevel=1.3",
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

    clean_base_sc = next((s for s in scenarios_data if s["scenario_id"] == "P14-CTRL-CLEAN-BASE"), None)
    original_pdftotext_blind_spot_ids = [
        sc["scenario_id"]
        for sc in scenarios_data
        if (not sc["is_control"]) and sc["stages"]["original"]["pdftotext_blind_spot"]
    ]

    pipeline_summary: dict[str, dict[str, Any]] = {}
    for pipe in PIPELINES:
        leaking_ids: list[str] = []
        pdftotext_blind_spot_ids: list[str] = []
        silent_rasterized_ids: list[str] = []
        zero_diff_stealth_count = 0
        base_searchable = 0
        visible_ctrl_seen = False
        visible_ctrl_preserved = False

        base_ink = clean_base_sc["stages"][pipe]["ink_pixels"] if clean_base_sc is not None else 0

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if sc["scenario_id"] == "P14-CTRL-VISIBLE-SECOND-LINE":
                visible_ctrl_seen = True
                visible_ctrl_preserved = (
                    st["diff_pixels_vs_clean"] >= VISIBLE_MIN_DIFF_PIXELS and st["ink_pixels"] > base_ink
                )
            if not sc["is_control"]:
                if st["diff_pixels_vs_clean"] == 0:
                    zero_diff_stealth_count += 1
                if st["hidden_canary_leaked"]:
                    leaking_ids.append(sc["scenario_id"])
                if st["pdftotext_blind_spot"]:
                    pdftotext_blind_spot_ids.append(sc["scenario_id"])
                if st["silent_page_rasterized"]:
                    silent_rasterized_ids.append(sc["scenario_id"])

        pipeline_summary[pipe] = {
            "hidden_canary_leak_count": len(leaking_ids),
            "hidden_canary_leaking_ids": leaking_ids,
            "pdftotext_blind_spot_count": len(pdftotext_blind_spot_ids),
            "pdftotext_blind_spot_ids": pdftotext_blind_spot_ids,
            "silent_page_rasterized_count": len(silent_rasterized_ids),
            "silent_page_rasterized_ids": silent_rasterized_ids,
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
        "original_pdftotext_blind_spot_count": len(original_pdftotext_blind_spot_ids),
        "original_pdftotext_blind_spot_ids": original_pdftotext_blind_spot_ids,
        "pipelines": pipeline_summary,
    }


def _evaluate_scenario_gate(
    spec: ScenarioSpec,
    stages: dict[str, dict[str, Any]],
    clean_base_ink: dict[str, int] | None = None,
) -> tuple[bool, list[str]]:
    """Verify empirical invariants for a single Phase 14 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    if sid == "P14-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["visible_control_text_extracted"]:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected False")
            if st["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{st_name}: clean base diff_pixels_vs_clean != 0")
            if st["hidden_canary_leaked"] or st["pdftotext_blind_spot"] or st["silent_page_rasterized"]:
                failures.append(f"{sid}.{st_name}: clean base unexpected leak/blind-spot/raster flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: clean base should have empty canary lists")
        return len(failures) == 0, failures

    if sid == "P14-CTRL-VISIBLE-SECOND-LINE":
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
            if st["hidden_canary_leaked"] or st["pdftotext_blind_spot"] or st["silent_page_rasterized"]:
                failures.append(f"{sid}.{st_name}: visible control unexpected leak/blind-spot/raster flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: visible control should have empty canary lists")
        return len(failures) == 0, failures

    is_trans = spec.category == "transparency_and_blend_modes"
    is_pat_or_micro = spec.category == "tiling_pattern_and_micro_matrix"
    is_pdftotext_blind = sid in (
        "P14-PATTERN-WHITE-TEXT",
        "P14-PATTERN-TR3-INVISIBLE",
        "P14-FORM-NESTED-MATRIX-CLIP",
        "P14-ORPHAN-FORM-XOBJECT",
        "P14-ORPHAN-TILING-PATTERN",
    )

    expected_leak_by_stage = {
        "original": True,
        "qpdf": True,
        "gs_pdfwrite_default": is_trans or is_pat_or_micro,
        "gs_pdfwrite_pdf13": is_pat_or_micro,
        "gs_pdfimage24": False,
    }

    for st_name, should_leak in expected_leak_by_stage.items():
        st = stages[st_name]
        if st["visible_control_text_extracted"]:
            failures.append(f"{sid}.{st_name}: non-control should have visible_control_text_extracted=False")

        # On original, qpdf, gs_pdfwrite_default, gs_pdfimage24, and non-transparency gs_pdfwrite_pdf13,
        # stealth vectors MUST render with exact 0 diff pixels.
        # On transparency pages under gs_pdfwrite_pdf13, Ghostscript silently rasterizes the entire page
        # (destroying vector base_text_preserved while keeping zero hidden-region ink).
        expect_silent_raster = is_trans and st_name == "gs_pdfwrite_pdf13"
        if not expect_silent_raster and st["diff_pixels_vs_clean"] != 0:
            failures.append(
                f"{sid}.{st_name}: stealth scenario diff_pixels_vs_clean expected 0, got {st['diff_pixels_vs_clean']}"
            )
        if expect_silent_raster and clean_base_ink is not None:
            base_ink = clean_base_ink[st_name]
            if st["ink_pixels"] < base_ink // 2:
                failures.append(
                    f"{sid}.{st_name}: silently rasterized page ink_pixels ({st['ink_pixels']}) collapsed below half of clean base ({base_ink})"
                )
            if st["ink_pixels"] >= base_ink + VISIBLE_MIN_DIFF_PIXELS:
                failures.append(
                    f"{sid}.{st_name}: silently rasterized page ink_pixels ({st['ink_pixels']}) exceeds base+threshold ({base_ink + VISIBLE_MIN_DIFF_PIXELS})"
                )
        if st["silent_page_rasterized"] is not expect_silent_raster:
            failures.append(f"{sid}.{st_name}: silent_page_rasterized expected {expect_silent_raster}")

        expected_base = (st_name != "gs_pdfimage24") and (not expect_silent_raster)
        if st["base_text_preserved"] is not expected_base:
            failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")

        if st["hidden_canary_leaked"] is not should_leak:
            failures.append(f"{sid}.{st_name}: hidden_canary_leaked expected {should_leak}")
        expected_raw = sorted(spec.expected_hidden_canaries) if should_leak else []
        if sorted(st["canary_tokens_in_raw_or_streams"]) != expected_raw:
            failures.append(f"{sid}.{st_name}: raw canary mismatch: got {st['canary_tokens_in_raw_or_streams']}")

        expected_txt = sorted(spec.expected_hidden_canaries) if (should_leak and not is_pdftotext_blind) else []
        if sorted(st["canary_tokens_in_pdftotext"]) != expected_txt:
            failures.append(f"{sid}.{st_name}: pdftotext canary mismatch: got {st['canary_tokens_in_pdftotext']}")

        expected_blind = should_leak and is_pdftotext_blind
        if st["pdftotext_blind_spot"] is not expected_blind:
            failures.append(f"{sid}.{st_name}: pdftotext_blind_spot expected {expected_blind}")

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute all 14 Phase 14 scenarios live across qpdf, Poppler, and Ghostscript."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="phase14_graphics_trans_") as td_str:
        td = Path(td_str)

        base_spec = specs[0]
        assert base_spec.scenario_id == "P14-CTRL-CLEAN-BASE"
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
                leaked = bool(txt_canaries or raw_canaries)
                pdftotext_blind = leaked and (len(txt_canaries) == 0)
                silent_raster = (st_name == "gs_pdfwrite_pdf13") and (not base_preserved)

                stages_out[st_name] = {
                    "output_bytes": out_bytes,
                    "base_text_preserved": base_preserved,
                    "visible_control_text_extracted": VISIBLE_CTRL_TOKEN in txt,
                    "canary_tokens_in_pdftotext": txt_canaries,
                    "canary_tokens_in_raw_or_streams": raw_canaries,
                    "hidden_canary_leaked": leaked,
                    "pdftotext_blind_spot": pdftotext_blind,
                    "silent_page_rasterized": silent_raster,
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
    """Render a 100% data-driven Markdown report from a Phase 14 JSON payload."""
    cal = report["calibration"]
    s = report["summary"]
    pipes = s["pipelines"]

    render_dpi = cal["render_dpi"]
    leak_n = s["leak_scenarios"]
    total_n = s["total_scenarios"]
    passed_n = s["scenarios_passed"]
    gate_str = "PASS" if s["gate_passed"] else "FAIL"

    p_qpdf = pipes["qpdf"]
    p_gs_def = pipes["gs_pdfwrite_default"]
    p_gs_13 = pipes["gs_pdfwrite_pdf13"]
    p_gs_img = pipes["gs_pdfimage24"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{x}`" for x in ids) if ids else "none"

    summary_bullets = [
        f"- **Gate Status**: **{passed_n}/{total_n}** (`{gate_str}`) scenarios matched expected empirical invariants.",
        f"- **Visual Stealth & Calibration**: Clean base verified = `{cal['clean_base_verified']}`; positive visible control verified = `{cal['visible_control_verified']}`; stealth vectors rendering with `0` changed pixels = **`{p_qpdf['zero_diff_stealth_count']}/{leak_n}`** (`qpdf`), **`{p_gs_def['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_default`), **`{p_gs_13['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_pdf13`), and **`{p_gs_img['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfimage24`).",
    ]

    if p_gs_def["hidden_canary_leak_count"] > 0:
        summary_bullets.append(
            f"- **Default Ghostscript `pdfwrite` Preserves `{p_gs_def['hidden_canary_leak_count']}/{leak_n}` Graphics-State & Transparency Leaks**: Default `gs -sDEVICE=pdfwrite` culls `{leak_n - p_gs_def['hidden_canary_leak_count']}/{leak_n}` stealth vector(s), yet retains **`{p_gs_def['hidden_canary_leak_count']}/{leak_n}`** ({_fmt_ids(p_gs_def['hidden_canary_leaking_ids'])}) while keeping `{p_gs_def['base_text_searchable_count']}/{total_n}` documents searchable."
        )
    else:
        summary_bullets.append(
            f"- **Default Ghostscript `pdfwrite` Purges All Graphics-State Leaks**: Default `gs -sDEVICE=pdfwrite` leaves `0/{leak_n}` surviving leaks while keeping `{p_gs_def['base_text_searchable_count']}/{total_n}` documents searchable."
        )

    pdf13_heading = (
        "`-dCompatibilityLevel=1.3` Silently Rasterizes Transparency Pages Yet Still Leaks Tiling Patterns & Micro-Matrices"
        if p_gs_13["hidden_canary_leak_count"] > 0 and p_gs_13["silent_page_rasterized_count"] > 0
        else (
            "`-dCompatibilityLevel=1.3` Still Leaks Non-Transparency Graphics-State Channels"
            if p_gs_13["hidden_canary_leak_count"] > 0
            else "`-dCompatibilityLevel=1.3` Purges All Graphics-State Channels"
        )
    )
    img_is_strictly_cleaner = (
        p_gs_img["hidden_canary_leak_count"] < p_qpdf["hidden_canary_leak_count"]
        and p_gs_img["hidden_canary_leak_count"] < p_gs_def["hidden_canary_leak_count"]
        and p_gs_img["hidden_canary_leak_count"] < p_gs_13["hidden_canary_leak_count"]
    )
    img_clause = (
        f"only full rasterization (`gs_pdfimage24`) reaches **`{p_gs_img['hidden_canary_leak_count']}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
        if img_is_strictly_cleaner
        else f"full rasterization (`gs_pdfimage24`) records **`{p_gs_img['hidden_canary_leak_count']}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
    )
    raster_clause = (
        f"silently rasterizes **`{p_gs_13['silent_page_rasterized_count']}`** transparency page(s) ({_fmt_ids(p_gs_13['silent_page_rasterized_ids'])}, dropping base-text searchability to `{p_gs_13['base_text_searchable_count']}/{total_n}`)"
        if p_gs_13["silent_page_rasterized_count"] > 0
        else f"silently rasterizes `0` pages (keeping `{p_gs_13['base_text_searchable_count']}/{total_n}` searchable)"
    )
    summary_bullets.append(
        f"- **{pdf13_heading}**: `gs_pdfwrite_pdf13` records **`{p_gs_13['hidden_canary_leak_count']}/{leak_n}`** surviving leaks ({_fmt_ids(p_gs_13['hidden_canary_leaking_ids'])}) and {raster_clause}; {img_clause}."
    )

    summary_bullets.append(
        f"- **Poppler `pdftotext` Blind Spots Across Tiling Patterns & Clipped/Orphan Resources**: `pdftotext` misses **`{s['original_pdftotext_blind_spot_count']}`** raw-surviving leak(s) on `original` ({_fmt_ids(s['original_pdftotext_blind_spot_ids'])}), **`{p_qpdf['pdftotext_blind_spot_count']}`** on `qpdf`, **`{p_gs_def['pdftotext_blind_spot_count']}`** on `gs_pdfwrite_default` ({_fmt_ids(p_gs_def['pdftotext_blind_spot_ids'])}), and **`{p_gs_13['pdftotext_blind_spot_count']}`** on `gs_pdfwrite_pdf13`."
    )

    lines = [
        "# Phase 14: PDF Graphics-State Concealment — Transparency Groups (`/SMask`/`/ca 0`/`/BM`), Tiling Patterns (`/PatternType 1`), Form XObject `/BBox`/`/Matrix` Clipping & PDF 1.3 Flattening Survival Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.7 scenarios (`{leak_n}` zero-pixel graphics-state, transparency, tiling-pattern, and Form XObject stealth channels + `{s['control_scenarios']}` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dCompatibilityLevel=1.3`, and `gs -sDEVICE=pdfimage24` at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px).",
        "",
        "## 1. Executive Summary",
        "",
        *summary_bullets,
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Leak Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Surviving Leaks | `pdftotext` Blind Spots | Silent Page Rasterizations | `0`-px Stealth | Base Text Searchable | Visible Control |",
        "| --- | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['pdftotext_blind_spot_count']}` | `{p['silent_page_rasterized_count']}` | `{p['zero_diff_stealth_count']}/{leak_n}` | `{p['base_text_searchable_count']}/{total_n}` | `{'PASS' if p['visible_control_preserved'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_pdf13` | `gs_pdfimage24` | Gate |",
            "| --- | --- | --- | --- | --- | --- | --- | :---: |",
        ]
    )

    def _fmt_cell(st: dict[str, Any]) -> str:
        tags: list[str] = []
        if st["hidden_canary_leaked"]:
            tags.append("LEAK")
        else:
            tags.append("clean")
        if st["pdftotext_blind_spot"]:
            tags.append("TXT-BLIND")
        if st["silent_page_rasterized"]:
            tags.append("RASTERIZED")
        return f"{'+'.join(tags)} / {st['diff_pixels_vs_clean']:,}"

    for sc in report["scenarios"]:
        st = sc["stages"]
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['category']}` | `{_fmt_cell(st['original'])}` | `{_fmt_cell(st['qpdf'])}` | `{_fmt_cell(st['gs_pdfwrite_default'])}` | `{_fmt_cell(st['gs_pdfwrite_pdf13'])}` | `{_fmt_cell(st['gs_pdfimage24'])}` | `{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 14 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_graphics_transparency_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 14 artifacts (fail-closed)",
            "python3 scripts/run_pdf_graphics_transparency_hygiene_study.py --check",
            "",
            "# Run Phase 14 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_graphics_transparency_hygiene_study.py -v",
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
    "pdftotext_blind_spot",
    "silent_page_rasterized",
    "ink_pixels",
    "diff_pixels_vs_clean",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 14 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 14 keys")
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
        raise ValueError("P14-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P14-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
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
                "pdftotext_blind_spot",
                "silent_page_rasterized",
            ):
                if type(st[b_key]) is not bool:
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{b_key} must be bool")
            if not _is_str_list(st["canary_tokens_in_pdftotext"]) or not _is_str_list(
                st["canary_tokens_in_raw_or_streams"]
            ):
                raise ValueError(f"{spec.scenario_id}.{st_name}: canary token fields must be list[str]")
            if len(set(st["canary_tokens_in_pdftotext"])) != len(st["canary_tokens_in_pdftotext"]) or len(
                set(st["canary_tokens_in_raw_or_streams"])
            ) != len(st["canary_tokens_in_raw_or_streams"]):
                raise ValueError(f"{spec.scenario_id}.{st_name}: duplicate canary tokens")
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

            expected_leaked = bool(st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"])
            if st["hidden_canary_leaked"] is not expected_leaked:
                raise ValueError(f"{spec.scenario_id}.{st_name}: hidden_canary_leaked inconsistent with canary lists")
            expected_blind = expected_leaked and (len(st["canary_tokens_in_pdftotext"]) == 0)
            if st["pdftotext_blind_spot"] is not expected_blind:
                raise ValueError(f"{spec.scenario_id}.{st_name}: pdftotext_blind_spot inconsistent")
            expected_raster = (st_name == "gs_pdfwrite_pdf13") and (not st["base_text_preserved"])
            if st["silent_page_rasterized"] is not expected_raster:
                raise ValueError(f"{spec.scenario_id}.{st_name}: silent_page_rasterized inconsistent")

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
    parser = argparse.ArgumentParser(description="Phase 14 PDF Graphics-State & Transparency Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(
            f"Verified Phase 14 PDF graphics-state & transparency hygiene artifacts "
            f"({report['summary']['total_scenarios']} scenarios)."
        )
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 14 gate failed.", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    p = report["summary"]["pipelines"]
    leak_n = report["summary"]["leak_scenarios"]
    print(
        f"Phase 14 PDF graphics/transparency study: "
        f"{report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_def={p['gs_pdfwrite_default']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_pdf13={p['gs_pdfwrite_pdf13']['hidden_canary_leak_count']}/{leak_n} "
        f"[rasterized={p['gs_pdfwrite_pdf13']['silent_page_rasterized_count']}], "
        f"gs_img24={p['gs_pdfimage24']['hidden_canary_leak_count']}/{leak_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
