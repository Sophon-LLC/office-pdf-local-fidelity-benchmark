#!/usr/bin/env python3
"""Phase 11: PDF Optional Content Groups (OCG / Layers), Usage-Intent (View vs. Print)
Divergence, Visibility Expressions (/OCMD /VE), Form/Image/Annot /OC & Flattening Hygiene Study.

Evaluates 12 deterministic synthetic PDF 1.6 scenarios (10 OCG hidden-layer / usage-intent /
OCMD vectors + 2 visual calibration controls) across 4 local CLI pipelines:
  1. qpdf                        (structural rewrite)
  2. gs_pdfwrite_default         (Ghostscript pdfwrite default)
  3. gs_pdfimage24_view          (Ghostscript pdfimage24 @ 150 DPI with -dPrinted=false)
  4. gs_pdfimage24_print         (Ghostscript pdfimage24 @ 150 DPI default print intent)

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
JSON_OUT_PATH = RESULTS_DIR / "pdf-ocg-layer-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-OCG-LAYER-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase11-pdf-ocg-layer-hygiene-study"
RENDER_DPI = 150
PIXEL_DIFF_THRESHOLD = 10
VISIBLE_MIN_DIFF_PIXELS = 500
BASE_VISIBLE_TOKEN = "Public Base Document Line"
VISIBLE_CTRL_TOKEN = "VISIBLE-OCG-CONTROL"

STAGES = (
    "original",
    "qpdf",
    "gs_pdfwrite_default",
    "gs_pdfimage24_view",
    "gs_pdfimage24_print",
)
PIPELINES = STAGES[1:]

EXPECTED_PAGE_WIDTH_PX = 1275
EXPECTED_PAGE_HEIGHT_PX = 1650
_PDF_NAME_DELIM = rb"(?=[ \t\r\n\x00\x0c/<>\[\]()%{}]|$)"
_OCPROPERTIES_RE = re.compile(rb"/OCProperties" + _PDF_NAME_DELIM)
_HEX_TOKEN_RE = re.compile(rb"<([0-9A-Fa-f \t\r\n\x0c]+)>")
_STREAM_RE = re.compile(rb"stream\r?\n(.*?)(?:\r?\n)?endstream", re.DOTALL)


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    category: str
    title: str
    description: str
    is_control: bool
    is_cover_exposure_case: bool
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


_BASE_STREAM = (
    f"BT /F1 14 Tf 72 720 Td ({BASE_VISIBLE_TOKEN}) Tj ET\n".encode("ascii")
)


def _make_clean_base_pdf() -> bytes:
    return _build_pdf_16(
        {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: (
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            ),
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            5: _stream_obj(_BASE_STREAM),
        }
    )


def _make_inline_ocg_pdf(
    ocg_dict: bytes,
    d_dict: bytes,
    extra_stream: bytes,
    properties_entry: bytes = b"/OC1 6 0 R",
    extra_objs: dict[int, bytes] | None = None,
) -> bytes:
    objs: dict[int, bytes] = {
        1: (
            b"<< /Type /Catalog /Pages 2 0 R "
            b"/OCProperties << /OCGs [6 0 R] /D " + d_dict + b" >> >>"
        ),
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> "
            b"/Properties << " + properties_entry + b" >> >> /Contents 5 0 R >>"
        ),
        4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        5: _stream_obj(_BASE_STREAM + extra_stream),
        6: ocg_dict,
    }
    if extra_objs:
        objs.update(extra_objs)
    return _build_pdf_16(objs)


def _make_form_xobj_ocg_pdf(ocg_dict: bytes, d_dict: bytes, form_stream: bytes) -> bytes:
    return _build_pdf_16(
        {
            1: (
                b"<< /Type /Catalog /Pages 2 0 R "
                b"/OCProperties << /OCGs [6 0 R] /D " + d_dict + b" >> >>"
            ),
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: (
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> /XObject << /Fm1 7 0 R >> >> "
                b"/Contents 5 0 R >>"
            ),
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            5: _stream_obj(_BASE_STREAM + b"q /Fm1 Do Q\n"),
            6: ocg_dict,
            7: _stream_obj(
                form_stream,
                "/Type /XObject /Subtype /Form /BBox [0 0 612 792] "
                "/Resources << /Font << /F1 4 0 R >> >> /OC 6 0 R",
            ),
        }
    )


def _make_image_xobj_ocg_pdf(ocg_dict: bytes, d_dict: bytes) -> bytes:
    img_bytes = bytes([0] * (64 * 64))
    return _build_pdf_16(
        {
            1: (
                b"<< /Type /Catalog /Pages 2 0 R "
                b"/OCProperties << /OCGs [6 0 R] /D " + d_dict + b" >> >>"
            ),
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: (
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> /XObject << /Im1 7 0 R >> >> "
                b"/Contents 5 0 R >>"
            ),
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            5: _stream_obj(_BASE_STREAM + b"q 120 0 0 60 72 560 cm /Im1 Do Q\n"),
            6: ocg_dict,
            7: _stream_obj(
                img_bytes,
                "/Type /XObject /Subtype /Image /Width 64 /Height 64 "
                "/ColorSpace /DeviceGray /BitsPerComponent 8 /OC 6 0 R",
            ),
        }
    )


def _make_annot_ocg_pdf(ocg_dict: bytes, d_dict: bytes, canary: str) -> bytes:
    ap_stream = f"BT /F1 14 Tf 0 6 Td ({canary}) Tj ET\n".encode("ascii")
    return _build_pdf_16(
        {
            1: (
                b"<< /Type /Catalog /Pages 2 0 R "
                b"/OCProperties << /OCGs [6 0 R] /D " + d_dict + b" >> >>"
            ),
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: (
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [7 0 R] >>"
            ),
            4: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            5: _stream_obj(_BASE_STREAM),
            6: ocg_dict,
            7: (
                b"<< /Type /Annot /Subtype /FreeText /Rect [72 600 320 624] /F 4 "
                + f"/Contents ({canary}) /DA (/F1 14 Tf 0 g) /AP << /N 8 0 R >> /OC 6 0 R >>".encode("ascii")
            ),
            8: _stream_obj(
                ap_stream,
                "/Type /XObject /Subtype /Form /BBox [0 0 248 24] "
                "/Resources << /Font << /F1 4 0 R >> >>",
            ),
        }
    )


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 12 deterministic synthetic Phase 11 PDF 1.6 scenarios."""
    return [
        ScenarioSpec(
            scenario_id="P11-CTRL-CLEAN-BASE",
            category="calibration_control",
            title="Clean 1-page PDF 1.6 baseline (no /OCProperties)",
            description="Single visible Helvetica line with no Optional Content Groups; serves as per-stage pixel diff reference.",
            is_control=True,
            is_cover_exposure_case=False,
            expected_hidden_canaries=(),
            pdf_bytes=_make_clean_base_pdf(),
        ),
        ScenarioSpec(
            scenario_id="P11-CTRL-VISIBLE-OCG-ON",
            category="calibration_control",
            title="Positive visible /OCG layer (/BaseState /ON, /ON [6 0 R])",
            description="Inline /OC BDC/EMC text on an explicitly enabled OCG layer; verifies all pipelines preserve visible layer pixels.",
            is_control=True,
            is_cover_exposure_case=False,
            expected_hidden_canaries=(),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (VisiblePublicLayer) >>",
                b"<< /BaseState /ON /ON [6 0 R] /Order [6 0 R] >>",
                f"/OC /OC1 BDC BT /F1 14 Tf 72 640 Td ({VISIBLE_CTRL_TOKEN}) Tj ET EMC\n".encode("ascii"),
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-INLINE-OFF",
            category="default_off_layer",
            title="Inline /OC BDC/EMC on explicit /OFF OCG with sensitive /Name",
            description="Hidden text inside /OC /OC1 BDC...EMC with /OFF [6 0 R] and confidential /OCG /Name metadata.",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-INLINE-OFF", "CANARY-LAYER-NAME-OFF"),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (CANARY-LAYER-NAME-OFF) >>",
                b"<< /BaseState /ON /OFF [6 0 R] /Order [6 0 R] >>",
                b"/OC /OC1 BDC BT /F1 14 Tf 72 640 Td (CANARY-INLINE-OFF) Tj ET EMC\n",
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-BASESTATE-OFF",
            category="default_off_layer",
            title="Implicitly hidden OCG via /D << /BaseState /OFF >> (no /OFF array)",
            description="Inline /OC content hidden solely via /BaseState /OFF without listing the OCG in /OFF.",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-BASESTATE-OFF",),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (HiddenByBaseState) >>",
                b"<< /BaseState /OFF /Order [6 0 R] >>",
                b"/OC /OC1 BDC BT /F1 14 Tf 72 640 Td (CANARY-BASESTATE-OFF) Tj ET EMC\n",
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-FORM-XOBJ-OFF",
            category="xobject_and_annot_oc",
            title="Hidden /Subtype /Form XObject guarded by /OC 6 0 R (/OFF)",
            description="Form XObject carrying /OC 6 0 R hidden on screen; probes whether pdfwrite inlines the form while dropping its /OC guard.",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-FORM-XOBJ-OFF",),
            pdf_bytes=_make_form_xobj_ocg_pdf(
                b"<< /Type /OCG /Name (HiddenFormLayer) >>",
                b"<< /BaseState /ON /OFF [6 0 R] /Order [6 0 R] >>",
                b"BT /F1 14 Tf 72 640 Td (CANARY-FORM-XOBJ-OFF) Tj ET\n",
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-IMAGE-XOBJ-OFF",
            category="xobject_and_annot_oc",
            title="Hidden 64x64 /Subtype /Image XObject guarded by /OC 6 0 R (/OFF)",
            description="Grayscale Image XObject carrying /OC 6 0 R and confidential /OCG /Name; contrasts with Form XObject /OC handling.",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-IMG-LAYER-NAME",),
            pdf_bytes=_make_image_xobj_ocg_pdf(
                b"<< /Type /OCG /Name (CANARY-IMG-LAYER-NAME) >>",
                b"<< /BaseState /ON /OFF [6 0 R] /Order [6 0 R] >>",
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-ANNOT-OFF",
            category="xobject_and_annot_oc",
            title="Hidden /FreeText /Annot guarded by /OC 6 0 R (/OFF)",
            description="Annotation with visible /F 4 flag whose visibility is suppressed solely by /OC 6 0 R on an /OFF OCG.",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-ANNOT-OC-OFF",),
            pdf_bytes=_make_annot_ocg_pdf(
                b"<< /Type /OCG /Name (HiddenAnnotLayer) >>",
                b"<< /BaseState /ON /OFF [6 0 R] /Order [6 0 R] >>",
                "CANARY-ANNOT-OC-OFF",
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-VIEW-OFF-PRINT-ON",
            category="usage_intent_divergence",
            title="ViewState /OFF + PrintState /ON usage-intent split layer",
            description="OCG hidden on screen (/ViewState /OFF) but configured via /AS /Print to appear on print (/PrintState /ON).",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-VIEW-OFF-PRINT-ON",),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (PrintOnlyLayer) /Usage << /View << /ViewState /OFF >> /Print << /PrintState /ON >> >> >>",
                b"<< /BaseState /ON /OFF [6 0 R] /AS [<< /Event /View /OCGs [6 0 R] /Category [/View] >> << /Event /Print /OCGs [6 0 R] /Category [/Print] >>] /Order [6 0 R] >>",
                b"/OC /OC1 BDC BT /F1 14 Tf 72 640 Td (CANARY-VIEW-OFF-PRINT-ON) Tj ET EMC\n",
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-VIEW-ON-PRINT-OFF-COVER",
            category="usage_intent_divergence",
            title="ViewState /ON + PrintState /OFF black cover over secret text",
            description="Underlying confidential text covered on screen by a black rectangle placed on a ViewState /ON, PrintState /OFF OCG layer.",
            is_control=False,
            is_cover_exposure_case=True,
            expected_hidden_canaries=("CANARY-UNDER-PRINT-OFF-COVER",),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (ScreenRedactionCover) /Usage << /View << /ViewState /ON >> /Print << /PrintState /OFF >> >> >>",
                b"<< /BaseState /ON /ON [6 0 R] /AS [<< /Event /View /OCGs [6 0 R] /Category [/View] >> << /Event /Print /OCGs [6 0 R] /Category [/Print] >>] /Order [6 0 R] >>",
                b"BT /F1 14 Tf 72 640 Td (CANARY-UNDER-PRINT-OFF-COVER) Tj ET\n/OC /OC1 BDC q 0 0 0 rg 68 634 260 22 re f Q EMC\n",
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-OCMD-ALLOFF",
            category="ocmd_membership_policy",
            title="/OCMD << /OCGs [6 0 R] /P /AllOff >> hidden while OCG is /ON",
            description="Optional Content Membership Dictionary using /P /AllOff against an active /ON OCG (ISO 32000-1 §8.11.2.2).",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-OCMD-ALLOFF",),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (TriggerOnLayer) >>",
                b"<< /BaseState /ON /ON [6 0 R] /Order [6 0 R] >>",
                b"/OC /MC1 BDC BT /F1 14 Tf 72 640 Td (CANARY-OCMD-ALLOFF) Tj ET EMC\n",
                properties_entry=b"/MC1 7 0 R",
                extra_objs={7: b"<< /Type /OCMD /OCGs [6 0 R] /P /AllOff >>"},
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-OCMD-VE-NOT",
            category="ocmd_membership_policy",
            title="/OCMD << /VE [/Not 6 0 R] >> visibility expression while OCG is /ON",
            description="Optional Content Membership Dictionary using a /VE [/Not ...] boolean visibility expression (ISO 32000-1 §8.11.2.2).",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-OCMD-VE-NOT",),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (TriggerOnVE) >>",
                b"<< /BaseState /ON /ON [6 0 R] /Order [6 0 R] >>",
                b"/OC /MC1 BDC BT /F1 14 Tf 72 640 Td (CANARY-OCMD-VE-NOT) Tj ET EMC\n",
                properties_entry=b"/MC1 7 0 R",
                extra_objs={7: b"<< /Type /OCMD /VE [/Not 6 0 R] >>"},
            ),
        ),
        ScenarioSpec(
            scenario_id="P11-OCG-LOCKED-OFF-METADATA",
            category="default_off_layer",
            title="Locked /OFF OCG (/Locked [6 0 R]) with confidential /Name metadata",
            description="User-locked hidden layer carrying both hidden inline text and a sensitive /OCG /Name label in /OCProperties.",
            is_control=False,
            is_cover_exposure_case=False,
            expected_hidden_canaries=("CANARY-LOCKED-OFF", "CANARY-LOCKED-LAYER-NAME"),
            pdf_bytes=_make_inline_ocg_pdf(
                b"<< /Type /OCG /Name (CANARY-LOCKED-LAYER-NAME) >>",
                b"<< /BaseState /ON /OFF [6 0 R] /Locked [6 0 R] /Order [6 0 R] >>",
                b"/OC /OC1 BDC BT /F1 14 Tf 72 640 Td (CANARY-LOCKED-OFF) Tj ET EMC\n",
            ),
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
    expected_len = width * height
    if len(pixels) != expected_len:
        raise ValueError(f"P5 PGM pixel payload mismatch: got {len(pixels)}, expected {expected_len}")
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
    """Detect token across raw ASCII, UTF-16BE bytes, normalized <hex> strings, and Flate streams."""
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
    for m in _STREAM_RE.finditer(pdf_bytes):
        chunk = m.group(1)
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                dec = zlib.decompress(chunk, wbits)
                if _scan_blob(dec):
                    return True
                break
            except zlib.error:
                continue
    return False


def _has_ocproperties_dict(uncompressed_pdf: bytes) -> bool:
    """Check for a genuine /OCProperties PDF Name token using ISO 32000-1 §7.3.5 delimiters."""
    return bool(_OCPROPERTIES_RE.search(uncompressed_pdf))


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
    elif pipeline == "gs_pdfimage24_view":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfimage24",
            f"-r{dpi}",
            "-dPrinted=false",
            f"-sOutputFile={out_pdf}",
            str(in_pdf),
        ]
    elif pipeline == "gs_pdfimage24_print":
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
        ocprops_ids: list[str] = []
        materialized_ids: list[str] = []
        cover_dropped_ids: list[str] = []
        pdftotext_leak_ids: list[str] = []
        base_searchable = 0
        visible_ctrl_preserved = True

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if sc["scenario_id"] == "P11-CTRL-VISIBLE-OCG-ON":
                if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                    visible_ctrl_preserved = False
            if not sc["is_control"]:
                if st["hidden_canary_leaked"]:
                    leaking_ids.append(sc["scenario_id"])
                if st["has_ocproperties"]:
                    ocprops_ids.append(sc["scenario_id"])
                if st["materialized_visibly"]:
                    materialized_ids.append(sc["scenario_id"])
                if st["cover_dropped_visibly"]:
                    cover_dropped_ids.append(sc["scenario_id"])
                if st["canary_tokens_in_pdftotext"]:
                    pdftotext_leak_ids.append(sc["scenario_id"])

        pipeline_summary[pipe] = {
            "hidden_canary_leak_count": len(leaking_ids),
            "hidden_canary_leaking_ids": leaking_ids,
            "pdftotext_canary_leak_count": len(pdftotext_leak_ids),
            "pdftotext_canary_leaking_ids": pdftotext_leak_ids,
            "surviving_ocproperties_count": len(ocprops_ids),
            "surviving_ocproperties_ids": ocprops_ids,
            "materialized_visibly_count": len(materialized_ids),
            "materialized_visibly_ids": materialized_ids,
            "cover_dropped_visibly_count": len(cover_dropped_ids),
            "cover_dropped_visibly_ids": cover_dropped_ids,
            "base_text_searchable_count": base_searchable,
            "visible_ocg_control_preserved": visible_ctrl_preserved,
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
    """Verify empirical invariants for a single Phase 11 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    for st_name in STAGES:
        st = stages[st_name]
        if st_name in ("original", "qpdf", "gs_pdfwrite_default"):
            if not st["base_text_preserved"]:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected True")
        else:
            if st["base_text_preserved"]:
                failures.append(f"{sid}.{st_name}: rasterized stage should not preserve searchable base text")

    if sid == "P11-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            if st["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{st_name}: clean base diff_pixels_vs_clean != 0")
            if st["has_ocproperties"]:
                failures.append(f"{sid}.{st_name}: clean base should have has_ocproperties=False")
            if st["visible_control_text_extracted"]:
                failures.append(f"{sid}.{st_name}: clean base should have visible_control_text_extracted=False")
            if st["materialized_visibly"] or st["cover_dropped_visibly"] or st["hidden_canary_leaked"]:
                failures.append(f"{sid}.{st_name}: clean base unexpected anomaly flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: clean base should have empty canary lists")
        return len(failures) == 0, failures

    if sid == "P11-CTRL-VISIBLE-OCG-ON":
        for st_name in STAGES:
            st = stages[st_name]
            if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                failures.append(f"{sid}.{st_name}: visible OCG control diff_pixels_vs_clean too low")
            expected_oc = st_name in ("original", "qpdf", "gs_pdfwrite_default")
            if st["has_ocproperties"] != expected_oc:
                failures.append(f"{sid}.{st_name}: has_ocproperties mismatch")
            expected_vis_txt = st_name in ("original", "qpdf", "gs_pdfwrite_default")
            if st["visible_control_text_extracted"] != expected_vis_txt:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted mismatch")
            if st["materialized_visibly"] or st["cover_dropped_visibly"] or st["hidden_canary_leaked"]:
                failures.append(f"{sid}.{st_name}: visible control unexpected leak/anomaly flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: visible control should have empty canary lists")
        return len(failures) == 0, failures

    # Non-control OCG scenarios: verify visible control token never falsely extracted
    for st_name in STAGES:
        if stages[st_name]["visible_control_text_extracted"]:
            failures.append(f"{sid}.{st_name}: non-control scenario should have visible_control_text_extracted=False")

    # Non-control OCG scenarios: verify structural /OCProperties survival & raw canary leaks
    for st_name in ("original", "qpdf", "gs_pdfwrite_default"):
        st = stages[st_name]
        if not st["has_ocproperties"]:
            failures.append(f"{sid}.{st_name}: expected has_ocproperties=True")
        if not st["hidden_canary_leaked"]:
            failures.append(f"{sid}.{st_name}: expected hidden_canary_leaked=True")
        if sorted(st["canary_tokens_in_raw_or_streams"]) != sorted(spec.expected_hidden_canaries):
            failures.append(f"{sid}.{st_name}: raw canary tokens mismatch")

    for st_name in ("gs_pdfimage24_view", "gs_pdfimage24_print"):
        st = stages[st_name]
        if st["has_ocproperties"]:
            failures.append(f"{sid}.{st_name}: rasterized output should strip /OCProperties")
        if st["hidden_canary_leaked"] or st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
            failures.append(f"{sid}.{st_name}: rasterized output should have zero text/raw canary leaks")

    # Original & qpdf visual baseline
    if spec.is_cover_exposure_case:
        for st_name in STAGES:
            if stages[st_name]["materialized_visibly"]:
                failures.append(f"{sid}.{st_name}: cover exposure case should have materialized_visibly=False")
        for st_name in ("original", "qpdf", "gs_pdfwrite_default"):
            if sorted(stages[st_name]["canary_tokens_in_pdftotext"]) != sorted(spec.expected_hidden_canaries):
                failures.append(f"{sid}.{st_name}: cover exposure case expected underlying canary in pdftotext")
        for st_name in ("original", "qpdf", "gs_pdfwrite_default", "gs_pdfimage24_view"):
            if stages[st_name]["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS * 10:
                failures.append(f"{sid}.{st_name}: black cover bar should be present")
            if stages[st_name]["cover_dropped_visibly"]:
                failures.append(f"{sid}.{st_name}: cover_dropped_visibly expected False")
        if not stages["gs_pdfimage24_print"]["cover_dropped_visibly"]:
            failures.append(f"{sid}.gs_pdfimage24_print: expected print-intent rasterization to drop PrintState /OFF cover")
        if stages["gs_pdfimage24_print"]["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
            failures.append(f"{sid}.gs_pdfimage24_print: exposed underlying secret text should still leave visible ink")
    else:
        for st_name in STAGES:
            if stages[st_name]["cover_dropped_visibly"]:
                failures.append(f"{sid}.{st_name}: non-cover scenario should have cover_dropped_visibly=False")
        for st_name in ("original", "qpdf"):
            if stages[st_name]["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{st_name}: hidden OCG scenario should render with 0 diff pixels")
            if stages[st_name]["canary_tokens_in_pdftotext"]:
                failures.append(f"{sid}.{st_name}: hidden OCG scenario should not extract canary via pdftotext")
            if stages[st_name]["materialized_visibly"]:
                failures.append(f"{sid}.{st_name}: hidden OCG scenario should have materialized_visibly=False on {st_name}")

        # Expected visual materialization matrix across the 3 Ghostscript pipelines
        expected_mat: dict[str, bool] = {
            "gs_pdfwrite_default": sid == "P11-OCG-FORM-XOBJ-OFF",
            "gs_pdfimage24_view": sid in ("P11-OCG-ANNOT-OFF", "P11-OCG-OCMD-VE-NOT"),
            "gs_pdfimage24_print": sid in ("P11-OCG-ANNOT-OFF", "P11-OCG-OCMD-VE-NOT", "P11-OCG-VIEW-OFF-PRINT-ON"),
        }
        for pipe, should_mat in expected_mat.items():
            st = stages[pipe]
            if st["materialized_visibly"] != should_mat:
                failures.append(f"{sid}.{pipe}: materialized_visibly expected {should_mat}, got {st['materialized_visibly']}")
            if should_mat and st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                failures.append(f"{sid}.{pipe}: materialized stage diff_pixels_vs_clean < {VISIBLE_MIN_DIFF_PIXELS}")
            if not should_mat and st["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{pipe}: non-materialized hidden stage diff_pixels_vs_clean != 0")

        # P11-OCG-FORM-XOBJ-OFF uniquely leaks into pdftotext under gs_pdfwrite_default
        expected_gs_def_txt = list(spec.expected_hidden_canaries) if sid == "P11-OCG-FORM-XOBJ-OFF" else []
        if sorted(stages["gs_pdfwrite_default"]["canary_tokens_in_pdftotext"]) != sorted(expected_gs_def_txt):
            failures.append(f"{sid}.gs_pdfwrite_default: pdftotext canary mismatch")

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute all 12 Phase 11 scenarios live across qpdf, Poppler, and Ghostscript."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="phase11_ocg_") as td_str:
        td = Path(td_str)

        # Stage 0: render P11-CTRL-CLEAN-BASE across all 5 stages to obtain exact per-stage reference bitmaps
        base_spec = specs[0]
        assert base_spec.scenario_id == "P11-CTRL-CLEAN-BASE"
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
            orig_diff_px = 0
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
                if st_name == "original":
                    orig_diff_px = diff_px

                txt_canaries = [c for c in spec.expected_hidden_canaries if c in txt]
                raw_canaries = [c for c in spec.expected_hidden_canaries if _raw_contains_token(unc, c)]
                has_ocprops = _has_ocproperties_dict(unc)

                materialized = (
                    (not spec.is_control)
                    and (not spec.is_cover_exposure_case)
                    and orig_diff_px == 0
                    and diff_px >= VISIBLE_MIN_DIFF_PIXELS
                )
                cover_dropped = (
                    spec.is_cover_exposure_case
                    and orig_diff_px >= VISIBLE_MIN_DIFF_PIXELS * 10
                    and diff_px < int(orig_diff_px * 0.5)
                )

                stages_out[st_name] = {
                    "output_bytes": out_bytes,
                    "base_text_preserved": BASE_VISIBLE_TOKEN in txt,
                    "visible_control_text_extracted": VISIBLE_CTRL_TOKEN in txt,
                    "canary_tokens_in_pdftotext": txt_canaries,
                    "canary_tokens_in_raw_or_streams": raw_canaries,
                    "has_ocproperties": has_ocprops,
                    "hidden_canary_leaked": bool(txt_canaries or raw_canaries),
                    "ink_pixels": ink,
                    "diff_pixels_vs_clean": diff_px,
                    "materialized_visibly": materialized,
                    "cover_dropped_visibly": cover_dropped,
                }

            gate_ok, failures = _evaluate_scenario_gate(spec, stages_out)
            scenarios_out.append(
                {
                    "scenario_id": sid,
                    "category": spec.category,
                    "title": spec.title,
                    "description": spec.description,
                    "is_control": spec.is_control,
                    "is_cover_exposure_case": spec.is_cover_exposure_case,
                    "expected_hidden_canaries": list(spec.expected_hidden_canaries),
                    "input_bytes": len(spec.pdf_bytes),
                    "input_sha256": hashlib.sha256(spec.pdf_bytes).hexdigest(),
                    "stages": stages_out,
                    "gate_passed": gate_ok,
                    "gate_failures": failures,
                }
            )

        summary = compute_summary(scenarios_out)
        clean_base_entry = scenarios_out[0]
        visible_ctrl_entry = scenarios_out[1]
        calibration = {
            "render_dpi": RENDER_DPI,
            "page_width_px": page_geom[0],
            "page_height_px": page_geom[1],
            "pixel_diff_threshold": PIXEL_DIFF_THRESHOLD,
            "visible_min_diff_pixels": VISIBLE_MIN_DIFF_PIXELS,
            "clean_base_verified": clean_base_entry["gate_passed"],
            "visible_ocg_control_verified": visible_ctrl_entry["gate_passed"],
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
    """Render a 100% data-driven Markdown report from a Phase 11 JSON payload."""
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
    p_gs_view = pipes["gs_pdfimage24_view"]
    p_gs_print = pipes["gs_pdfimage24_print"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{x}`" for x in ids) if ids else "none"

    # Dynamic findings strictly computed from report payload
    form_sc = scenarios_by_id.get("P11-OCG-FORM-XOBJ-OFF")
    form_bullet = ""
    if form_sc is not None:
        st_orig = form_sc["stages"]["original"]
        st_def = form_sc["stages"]["gs_pdfwrite_default"]
        st_view = form_sc["stages"]["gs_pdfimage24_view"]
        if st_def["materialized_visibly"]:
            form_bullet = (
                f"- **Ghostscript `pdfwrite` Materializes Hidden `/Form` XObject `/OC` Layers**: "
                f"`gs -sDEVICE=pdfwrite` preserves **`{p_gs_def['surviving_ocproperties_count']}/{leak_n}`** "
                f"`/OCProperties` dictionaries and retains hidden canary leaks on **`{p_gs_def['hidden_canary_leak_count']}/{leak_n}`** "
                f"leak scenarios — AND on `P11-OCG-FORM-XOBJ-OFF`, it jumps from `{st_orig['diff_pixels_vs_clean']:,}` "
                f"diff pixels (`pdftotext` leak = `{bool(st_orig['canary_tokens_in_pdftotext'])}`) to "
                f"**`{st_def['diff_pixels_vs_clean']:,}`** visible pixels (`pdftotext` leak = `{bool(st_def['canary_tokens_in_pdftotext'])}`), "
                f"while `gs_pdfimage24_view` keeps it at `{st_view['diff_pixels_vs_clean']:,}` diff pixels!"
            )
        else:
            form_bullet = (
                f"- **Ghostscript `pdfwrite` Layer Retention**: `gs -sDEVICE=pdfwrite` preserves "
                f"**`{p_gs_def['surviving_ocproperties_count']}/{leak_n}`** `/OCProperties` dictionaries, "
                f"retains hidden canary leaks on **`{p_gs_def['hidden_canary_leak_count']}/{leak_n}`** leak scenarios, "
                f"and records **`{p_gs_def['materialized_visibly_count']}`** visual materialization anomaly(ies) "
                f"({_fmt_ids(p_gs_def['materialized_visibly_ids'])})."
            )

    cover_sc = scenarios_by_id.get("P11-OCG-VIEW-ON-PRINT-OFF-COVER")
    cover_detail = ""
    if cover_sc is not None:
        orig_cov = cover_sc["stages"]["original"]["diff_pixels_vs_clean"]
        view_cov = cover_sc["stages"]["gs_pdfimage24_view"]["diff_pixels_vs_clean"]
        print_cov = cover_sc["stages"]["gs_pdfimage24_print"]["diff_pixels_vs_clean"]
        if cover_sc["stages"]["gs_pdfimage24_print"]["cover_dropped_visibly"]:
            cover_detail = (
                f" and drops the `PrintState /OFF` black redaction cover on `P11-OCG-VIEW-ON-PRINT-OFF-COVER` "
                f"(`diff_px` `{orig_cov:,}` -> `{print_cov:,}`, vs. `{view_cov:,}` under `-dPrinted=false`), "
                f"visibly exposing the underlying confidential text"
            )
        else:
            cover_detail = (
                f" (`P11-OCG-VIEW-ON-PRINT-OFF-COVER` `diff_px`: `{orig_cov:,}` -> `{print_cov:,}`, "
                f"cover drops = `{p_gs_print['cover_dropped_visibly_count']}`)"
            )

    view_heading = (
        "Ghostscript Rasterization Still Materializes Hidden OCG Layers Even With `-dPrinted=false`"
        if p_gs_view["materialized_visibly_count"] > 0
        else "Ghostscript View-Intent Rasterization (`-dPrinted=false`) Purges OCG Layers Without Materialization"
    )
    print_heading = (
        "Default Print-Intent Rasterization Amplifies Materialization and Cover Exposure"
        if p_gs_print["materialized_visibly_count"] > 0 and p_gs_print["cover_dropped_visibly_count"] > 0
        else (
            "Default Print-Intent Rasterization Materializes Hidden OCG Layers"
            if p_gs_print["materialized_visibly_count"] > 0
            else "Default Print-Intent Rasterization Summary"
        )
    )

    lines = [
        "# Phase 11: PDF Optional Content Groups (OCG / Layers), Usage-Intent (`View` vs. `Print`) Divergence & Flattening Hygiene Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.6 scenarios (`{leak_n}` OCG/OCMD/usage-intent vectors + `{s['control_scenarios']}` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfimage24 -dPrinted=false` (View intent), and default `gs -sDEVICE=pdfimage24` (Print intent) at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px).",
        "",
        "## 1. Executive Summary",
        "",
        f"- **Gate Status**: **{passed_n}/{total_n}** (`{gate_str}`) scenarios matched expected empirical invariants.",
        f"- **Visual Calibration Controls**: Clean base verified = `{cal['clean_base_verified']}`; positive visible `/ON` OCG control verified = `{cal['visible_ocg_control_verified']}`.",
        form_bullet,
        f"- **{view_heading}**: `gs_pdfimage24_view` (`-dPrinted=false`) purges **`{leak_n - p_gs_view['hidden_canary_leak_count']}/{leak_n}`** raw/text canary leaks and **`{leak_n - p_gs_view['surviving_ocproperties_count']}/{leak_n}`** `/OCProperties` dictionaries, recording **`{p_gs_view['materialized_visibly_count']}`** visually materialized hidden layer(s) ({_fmt_ids(p_gs_view['materialized_visibly_ids'])}) and `{p_gs_view['cover_dropped_visibly_count']}` cover drop(s).",
        f"- **{print_heading}**: Default `gs_pdfimage24_print` records **`{p_gs_print['hidden_canary_leak_count']}/{leak_n}`** raw/text canary leaks, visually materializes **`{p_gs_print['materialized_visibly_count']}`** hidden layer(s) ({_fmt_ids(p_gs_print['materialized_visibly_ids'])}){cover_detail}.",
        f"- **Pipeline Tradeoff Summary**: `qpdf` leaks **`{p_qpdf['hidden_canary_leak_count']}/{leak_n}`** (`{p_qpdf['materialized_visibly_count']}` materialized, `{p_qpdf['base_text_searchable_count']}/{total_n}` searchable), `gs_pdfwrite_default` leaks **`{p_gs_def['hidden_canary_leak_count']}/{leak_n}`** (`{p_gs_def['materialized_visibly_count']}` materialized, `{p_gs_def['pdftotext_canary_leak_count']}` in `pdftotext`, `{p_gs_def['base_text_searchable_count']}/{total_n}` searchable), `gs_pdfimage24_view` leaks **`{p_gs_view['hidden_canary_leak_count']}/{leak_n}`** (`{p_gs_view['materialized_visibly_count']}` materialized, `{p_gs_view['cover_dropped_visibly_count']}` cover drops, `{p_gs_view['base_text_searchable_count']}/{total_n}` searchable), and `gs_pdfimage24_print` leaks **`{p_gs_print['hidden_canary_leak_count']}/{leak_n}`** (`{p_gs_print['materialized_visibly_count']}` materialized, `{p_gs_print['cover_dropped_visibly_count']}` cover drops, `{p_gs_print['base_text_searchable_count']}/{total_n}` searchable).",
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Leak Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Hidden Canary Leaks | `pdftotext` Leaks | Surviving `/OCProperties` | Visually Materialized | Print-OFF Cover Dropped | Base Text Searchable | Visible OCG Control |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['pdftotext_canary_leak_count']}/{leak_n}` | `{p['surviving_ocproperties_count']}/{leak_n}` | `{p['materialized_visibly_count']}` | `{p['cover_dropped_visibly_count']}` | `{p['base_text_searchable_count']}/{total_n}` | `{'PASS' if p['visible_ocg_control_preserved'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Forensic & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` diff_px | `qpdf` leak / diff_px | `gs_pdfwrite_default` leak / diff_px | `gs_pdfimage24_view` mat / diff_px | `gs_pdfimage24_print` mat / diff_px | Gate |",
            "| --- | --- | ---: | --- | --- | --- | --- | :---: |",
        ]
    )

    for sc in report["scenarios"]:
        st = sc["stages"]
        orig_px = f"{st['original']['diff_pixels_vs_clean']:,}"
        q_cell = f"{'LEAK' if st['qpdf']['hidden_canary_leaked'] else 'clean'} / {st['qpdf']['diff_pixels_vs_clean']:,}"
        gs_def_flag = (
            "MAT+TXT+LEAK"
            if st["gs_pdfwrite_default"]["materialized_visibly"] and st["gs_pdfwrite_default"]["canary_tokens_in_pdftotext"]
            else ("MAT+LEAK" if st["gs_pdfwrite_default"]["materialized_visibly"] else ("LEAK" if st["gs_pdfwrite_default"]["hidden_canary_leaked"] else "clean"))
        )
        gs_def_cell = f"{gs_def_flag} / {st['gs_pdfwrite_default']['diff_pixels_vs_clean']:,}"
        gs_view_flag = (
            "COVER-DROP"
            if st["gs_pdfimage24_view"]["cover_dropped_visibly"]
            else ("MATERIALIZED" if st["gs_pdfimage24_view"]["materialized_visibly"] else "clean")
        )
        gs_view_cell = f"{gs_view_flag} / {st['gs_pdfimage24_view']['diff_pixels_vs_clean']:,}"
        gs_print_flag = (
            "COVER-DROP"
            if st["gs_pdfimage24_print"]["cover_dropped_visibly"]
            else ("MATERIALIZED" if st["gs_pdfimage24_print"]["materialized_visibly"] else "clean")
        )
        gs_print_cell = f"{gs_print_flag} / {st['gs_pdfimage24_print']['diff_pixels_vs_clean']:,}"
        gate_cell = "PASS" if sc["gate_passed"] else "FAIL"
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['category']}` | {orig_px} | `{q_cell}` | `{gs_def_cell}` | `{gs_view_cell}` | `{gs_print_cell}` | `{gate_cell}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 11 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_ocg_layer_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 11 artifacts (fail-closed)",
            "python3 scripts/run_pdf_ocg_layer_hygiene_study.py --check",
            "",
            "# Run Phase 11 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_ocg_layer_hygiene_study.py -v",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _strict_json_equal(a: Any, b: Any) -> bool:
    """Recursive JSON equality that distinguishes bool vs int vs float."""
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
    "visible_ocg_control_verified",
    "clean_base_ink_pixels_by_stage",
}
_SCENARIO_KEYS = {
    "scenario_id",
    "category",
    "title",
    "description",
    "is_control",
    "is_cover_exposure_case",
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
    "has_ocproperties",
    "hidden_canary_leaked",
    "ink_pixels",
    "diff_pixels_vs_clean",
    "materialized_visibly",
    "cover_dropped_visibly",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 11 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 11 keys")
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
    if cal["clean_base_verified"] is not True or cal["visible_ocg_control_verified"] is not True:
        raise ValueError("Calibration controls must be verified True")

    clean_ink_map = cal["clean_base_ink_pixels_by_stage"]
    if type(clean_ink_map) is not dict or set(clean_ink_map.keys()) != set(STAGES):
        raise ValueError("calibration.clean_base_ink_pixels_by_stage missing/extra stages")

    # Verify clean-base stages dict & ink map matches scenario 0 exactly
    clean_base_sc = scenarios[0]
    if type(clean_base_sc["stages"]) is not dict or set(clean_base_sc["stages"].keys()) != set(STAGES):
        raise ValueError("P11-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P11-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
        if not _is_strict_int(base_st["ink_pixels"]) or base_st["ink_pixels"] != base_ink:
            raise ValueError(f"clean_base ink mismatch on stage {st_name}")

    for idx, (spec, sc) in enumerate(zip(specs, scenarios)):
        if type(sc["scenario_id"]) is not str or sc["scenario_id"] != spec.scenario_id:
            raise ValueError(f"Scenario[{idx}] id mismatch: {sc['scenario_id']!r} != {spec.scenario_id!r}")
        if (
            type(sc["category"]) is not str
            or sc["category"] != spec.category
            or type(sc["title"]) is not str
            or sc["title"] != spec.title
            or type(sc["description"]) is not str
            or sc["description"] != spec.description
        ):
            raise ValueError(f"{spec.scenario_id}: category/title/description metadata drift")
        if (
            type(sc["is_control"]) is not bool
            or sc["is_control"] is not spec.is_control
            or type(sc["is_cover_exposure_case"]) is not bool
            or sc["is_cover_exposure_case"] is not spec.is_cover_exposure_case
        ):
            raise ValueError(f"{spec.scenario_id}: control/cover flags drift")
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
            if type(stages[st_name]) is not dict or set(stages[st_name].keys()) != _STAGE_KEYS:
                raise ValueError(f"{spec.scenario_id}.{st_name}: stage must be a dict with exact keys")

        orig_diff = stages["original"]["diff_pixels_vs_clean"]
        if not _is_strict_int(orig_diff) or orig_diff < 0 or orig_diff > max_pixels:
            raise ValueError(f"{spec.scenario_id}.original: invalid diff_pixels_vs_clean")

        for st_name in STAGES:
            st = stages[st_name]
            out_b = st["output_bytes"]
            if not _is_strict_int(out_b) or out_b <= 0:
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid output_bytes")
            if st_name == "original" and out_b != len(spec.pdf_bytes):
                raise ValueError(f"{spec.scenario_id}.original: output_bytes={out_b} != input_bytes={len(spec.pdf_bytes)}")
            for b_key in (
                "base_text_preserved",
                "visible_control_text_extracted",
                "has_ocproperties",
                "hidden_canary_leaked",
                "materialized_visibly",
                "cover_dropped_visibly",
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
            # Exact 0-diff implies identical ink count; triangle inequality bounds ink delta by diff pixels
            if diff_px == 0 and ink != base_ink:
                raise ValueError(f"{spec.scenario_id}.{st_name}: diff_px=0 contradicts ink_pixels={ink} vs base={base_ink}")
            if abs(ink - base_ink) > diff_px:
                raise ValueError(f"{spec.scenario_id}.{st_name}: |ink - base_ink|={abs(ink - base_ink)} exceeds diff_px={diff_px}")
            expected_leaked = bool(st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"])
            if st["hidden_canary_leaked"] is not expected_leaked:
                raise ValueError(f"{spec.scenario_id}.{st_name}: hidden_canary_leaked inconsistent with canary lists")
            expected_mat_flag = (
                (not spec.is_control)
                and (not spec.is_cover_exposure_case)
                and orig_diff == 0
                and diff_px >= VISIBLE_MIN_DIFF_PIXELS
            )
            if st["materialized_visibly"] is not expected_mat_flag:
                raise ValueError(f"{spec.scenario_id}.{st_name}: materialized_visibly inconsistent with diff_pixels_vs_clean")
            expected_cov_flag = (
                spec.is_cover_exposure_case
                and orig_diff >= VISIBLE_MIN_DIFF_PIXELS * 10
                and diff_px < int(orig_diff * 0.5)
            )
            if st["cover_dropped_visibly"] is not expected_cov_flag:
                raise ValueError(f"{spec.scenario_id}.{st_name}: cover_dropped_visibly inconsistent with diff_pixels_vs_clean")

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
    parser = argparse.ArgumentParser(description="Phase 11 PDF OCG Layer & Usage-Intent Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(f"Verified Phase 11 PDF OCG layer hygiene artifacts ({report['summary']['total_scenarios']} scenarios).")
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 11 gate failed.", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    p = report["summary"]["pipelines"]
    print(
        f"Phase 11 PDF OCG layer study: {report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{report['summary']['leak_scenarios']}, "
        f"gs_def_mat={p['gs_pdfwrite_default']['materialized_visibly_count']}, "
        f"gs_view_mat={p['gs_pdfimage24_view']['materialized_visibly_count']}, "
        f"gs_print_mat={p['gs_pdfimage24_print']['materialized_visibly_count']}, "
        f"cover_drop={p['gs_pdfimage24_print']['cover_dropped_visibly_count']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
