#!/usr/bin/env python3
"""Phase 17: PDF Color-Space & ICC Profile Forensics — Embedded `/ICCBased` Binary Tags
(`desc`/`cprt`/`dmnd`/Private `xPRV`), Catalog `/OutputIntents`, `/Separation /None` & Named
Spot Colorants (`/Separation`, `/DeviceN`), `/FunctionType 4` Streams, `/Indexed` LUTs &
`sRGB` Color-Conversion (`-sColorConversionStrategy=sRGB`) Hygiene Study.

Evaluates 15 deterministic synthetic PDF 1.7 scenarios (13 zero-pixel stealth color-space &
ICC forensic channels + 2 visual calibration controls) across 4 local CLI pipelines:
  1. qpdf                 (structural rewrite)
  2. gs_pdfwrite_default  (Ghostscript pdfwrite default)
  3. gs_pdfwrite_srgb     (Ghostscript pdfwrite -sColorConversionStrategy=sRGB -dProcessColorModel=/DeviceRGB)
  4. gs_pdfimage24        (Ghostscript pdfimage24 @ 72 DPI full rasterization)

Pure Python 3 stdlib; zero external Python dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "results"
JSON_OUT_PATH = RESULTS_DIR / "pdf-colorspace-icc-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-COLORSPACE-ICC-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase17-pdf-colorspace-icc-hygiene-study"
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
    "gs_pdfwrite_srgb",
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


def build_minimal_icc_rgb(
    desc: str = "SynthNeutralRGB",
    cprt: str = "Synthetic Neutral ICC Copyright",
    dmnd: str = "Synthetic Neutral Manufacturer",
    extra_tags: dict[bytes, bytes] | None = None,
) -> bytes:
    """Build a deterministic, spec-valid ICC.1:1998-09 / ICC v2.1.0 RGB monitor profile."""

    def _pad4(b: bytes) -> bytes:
        return b + b"\x00" * ((4 - len(b) % 4) % 4)

    def _make_desc(text: str) -> bytes:
        ab = text.encode("ascii") + b"\x00"
        return (
            b"desc\x00\x00\x00\x00"
            + struct.pack(">I", len(ab))
            + ab
            + struct.pack(">IIHB", 0, 0, 0, 0)
            + b"\x00" * 67
        )

    def _make_text(text: str) -> bytes:
        return b"text\x00\x00\x00\x00" + text.encode("ascii") + b"\x00"

    def _make_xyz(x: float, y: float, z: float) -> bytes:
        return b"XYZ \x00\x00\x00\x00" + struct.pack(
            ">iii",
            int(round(x * 65536)),
            int(round(y * 65536)),
            int(round(z * 65536)),
        )

    def _make_curv_gamma(gamma: float = 2.2) -> bytes:
        return b"curv\x00\x00\x00\x00" + struct.pack(">IH", 1, int(round(gamma * 256)))

    tags: dict[bytes, bytes] = {
        b"desc": _make_desc(desc),
        b"cprt": _make_text(cprt),
        b"dmnd": _make_desc(dmnd),
        b"wtpt": _make_xyz(0.95047, 1.0, 1.08883),
        b"rXYZ": _make_xyz(0.43607, 0.22249, 0.01392),
        b"gXYZ": _make_xyz(0.38515, 0.71687, 0.09708),
        b"bXYZ": _make_xyz(0.14307, 0.06061, 0.71410),
        b"rTRC": _make_curv_gamma(2.2),
        b"gTRC": _make_curv_gamma(2.2),
        b"bTRC": _make_curv_gamma(2.2),
    }
    if extra_tags:
        for sig, payload in extra_tags.items():
            if len(sig) != 4:
                raise ValueError(f"ICC tag signature must be 4 bytes, got {sig!r}")
            tags[sig] = payload

    tag_list = sorted(tags.keys())
    count = len(tag_list)
    offset = 128 + 4 + count * 12
    directory = bytearray(struct.pack(">I", count))
    body = bytearray()
    for sig in tag_list:
        data = tags[sig]
        directory += struct.pack(">4sII", sig, offset, len(data))
        padded = _pad4(data)
        body += padded
        offset += len(padded)

    total_size = offset
    hdr = bytearray(128)
    struct.pack_into(">I4sI4s4s4s", hdr, 0, total_size, b"SPHN", 0x02100000, b"mntr", b"RGB ", b"XYZ ")
    struct.pack_into(">HHHHHH", hdr, 24, 2026, 1, 1, 0, 0, 0)
    hdr[36:40] = b"acsp"
    hdr[40:44] = b"APPL"
    struct.pack_into(">iii", hdr, 68, int(round(0.9642 * 65536)), 65536, int(round(0.8249 * 65536)))
    hdr[80:84] = b"SPHN"
    return bytes(hdr) + bytes(directory) + bytes(body)


def _build_pdf_17(objects: dict[int, bytes]) -> bytes:
    """Assemble a deterministic, cross-reference-valid PDF 1.7 binary."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode("ascii") + objects[num] + b"\nendobj\n"
    xref_pos = len(out)
    size = max(objects) + 1
    out += f"xref\n0 {size}\n0000000000 65535 f \n".encode("ascii")
    for n in range(1, size):
        out += f"{offsets[n]:010d} 00000 n \n".encode("ascii")
    out += f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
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


def _active_icc_pdf(icc_bytes: bytes, extra_content: bytes = b"", icc_extra_dict: str = "") -> bytes:
    objs = _base_objects()
    objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CS1 [/ICCBased 6 0 R] >> >> /Contents 5 0 R >>"
    )
    objs[5] = _stream_obj(b"/CS1 cs 0 0 0 sc\n" + _BASE_STREAM + extra_content)
    extra = f"/N 3 {icc_extra_dict}".strip()
    objs[6] = _stream_obj(icc_bytes, extra)
    return _build_pdf_17(objs)


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 15 deterministic synthetic Phase 17 PDF 1.7 scenarios."""
    clean_base = _build_pdf_17(_base_objects())

    vis_objs = _base_objects()
    vis_objs[5] = _stream_obj(
        _BASE_STREAM + f"BT /F1 14 Tf 72 640 Td ({VISIBLE_CTRL_TOKEN}) Tj ET\n".encode("ascii")
    )
    vis_ctrl = _build_pdf_17(vis_objs)

    neutral_icc = build_minimal_icc_rgb()

    # Category 1 (5 scenarios): colorspace_dict_outputintent_and_none_channels
    # Survive qpdf; purged by gs_pdfwrite_default, gs_pdfwrite_srgb, gs_pdfimage24
    unused_icc = build_minimal_icc_rgb(desc="CANARY-UNUSED-ICC-RESOURCE")
    unused_objs = _base_objects()
    unused_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CS1 [/ICCBased 6 0 R] >> >> /Contents 5 0 R >>"
    )
    unused_objs[6] = _stream_obj(unused_icc, "/N 3")
    unused_icc_pdf = _build_pdf_17(unused_objs)

    oi_icc = build_minimal_icc_rgb(desc="CANARY-OI-ICC-DESC")
    oi_objs = _base_objects()
    oi_objs[1] = (
        b"<< /Type /Catalog /Pages 2 0 R /OutputIntents [<< /Type /OutputIntent /S /GTS_PDFA1 "
        b"/OutputCondition (CANARY-OI-CONDITION) /OutputConditionIdentifier (SynthProfile) "
        b"/RegistryName (https://registry.example) /Info (CANARY-OI-INFO) /DestOutputProfile 6 0 R >>] >>"
    )
    oi_objs[6] = _stream_obj(oi_icc, "/N 3")
    output_intent_pdf = _build_pdf_17(oi_objs)

    sep_none_objs = _base_objects()
    sep_none_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CSNone [/Separation /None /DeviceRGB 6 0 R] >> >> "
        b"/Contents 5 0 R >>"
    )
    sep_none_objs[5] = _stream_obj(
        _BASE_STREAM + b"q /CSNone cs 1 scn BT /F1 14 Tf 72 640 Td (CANARY-SEPARATION-NONE-TEXT) Tj ET Q\n"
    )
    sep_none_objs[6] = b"<< /FunctionType 2 /Domain [0 1] /C0 [1 1 1] /C1 [0 0 0] /N 1 >>"
    sep_none_pdf = _build_pdf_17(sep_none_objs)

    func4_objs = _base_objects()
    func4_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CSSpot [/Separation /SpotBlack /DeviceRGB 6 0 R] >> >> "
        b"/Contents 5 0 R >>"
    )
    func4_objs[5] = _stream_obj(b"/CSSpot cs 1 scn\n" + _BASE_STREAM)
    func4_objs[6] = _stream_obj(
        b"% CANARY-FUNC4-PS-COMMENT\n{ pop 0 0 0 }",
        "/FunctionType 4 /Domain [0 1] /Range [0 1 0 1 0 1]",
    )
    func4_pdf = _build_pdf_17(func4_objs)

    xmp_stream = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/">'
        b"<dc:description>CANARY-ICC-STREAM-XMP</dc:description>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta>"
        b'<?xpacket end="w"?>'
    )
    icc_xmp_objs = _base_objects()
    icc_xmp_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CS1 [/ICCBased 6 0 R] >> >> /Contents 5 0 R >>"
    )
    icc_xmp_objs[5] = _stream_obj(b"/CS1 cs 0 0 0 sc\n" + _BASE_STREAM)
    icc_xmp_objs[6] = _stream_obj(neutral_icc, "/N 3 /Metadata 7 0 R")
    icc_xmp_objs[7] = _stream_obj(xmp_stream, "/Type /Metadata /Subtype /XML")
    icc_xmp_pdf = _build_pdf_17(icc_xmp_objs)

    # Category 2 (4 scenarios): active_icc_binary_profile_tags
    # Survive qpdf AND gs_pdfwrite_default; purged by gs_pdfwrite_srgb & gs_pdfimage24
    icc_desc_pdf = _active_icc_pdf(build_minimal_icc_rgb(desc="CANARY-ICC-DESC-MONITOR"))
    icc_cprt_pdf = _active_icc_pdf(build_minimal_icc_rgb(cprt="CANARY-ICC-COPYRIGHT"))
    icc_dmnd_pdf = _active_icc_pdf(build_minimal_icc_rgb(dmnd="CANARY-ICC-DEVICE-MFG"))
    icc_priv_pdf = _active_icc_pdf(
        build_minimal_icc_rgb(extra_tags={b"xPRV": b"text\x00\x00\x00\x00CANARY-ICC-PRIVATE-TAG\x00"})
    )

    # Category 3 (4 scenarios): spot_indexed_and_white_text_surviving_srgb
    # Survive qpdf, gs_pdfwrite_default, AND gs_pdfwrite_srgb; purged ONLY by gs_pdfimage24
    sep_spot_objs = _base_objects()
    sep_spot_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CSSpot [/Separation /CANARY_SPOT_COLORANT /DeviceRGB 6 0 R] >> >> "
        b"/Contents 5 0 R >>"
    )
    sep_spot_objs[5] = _stream_obj(b"/CSSpot cs 1 scn\n" + _BASE_STREAM)
    sep_spot_objs[6] = b"<< /FunctionType 2 /Domain [0 1] /C0 [1 1 1] /C1 [0 0 0] /N 1 >>"
    sep_spot_pdf = _build_pdf_17(sep_spot_objs)

    devn_objs = _base_objects()
    devn_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CSDevN [/DeviceN [/CANARY_DEVN_INK1 /CANARY_DEVN_INK2] /DeviceRGB 6 0 R] >> >> "
        b"/Contents 5 0 R >>"
    )
    devn_objs[5] = _stream_obj(b"/CSDevN cs 1 1 scn\n" + _BASE_STREAM)
    devn_objs[6] = _stream_obj(
        b"{ pop pop 0 0 0 }",
        "/FunctionType 4 /Domain [0 1 0 1] /Range [0 1 0 1 0 1]",
    )
    devn_pdf = _build_pdf_17(devn_objs)

    idx_lut_objs = _base_objects()
    idx_lut_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> /ColorSpace << /CSIdx [/Indexed /DeviceRGB 7 6 0 R] >> >> "
        b"/Contents 5 0 R >>"
    )
    idx_lut_objs[5] = _stream_obj(b"/CSIdx cs 0 sc\n" + _BASE_STREAM)
    idx_lut_objs[6] = _stream_obj(b"\x00\x00\x00\xff\xff\xffCANARY-INDEXED-LUT")
    idx_lut_pdf = _build_pdf_17(idx_lut_objs)

    icc_white_pdf = _active_icc_pdf(
        neutral_icc,
        extra_content=b"q /CS1 cs 1 1 1 sc BT /F1 14 Tf 72 640 Td (CANARY-ICC-WHITE-TEXT) Tj ET Q\n",
    )

    return [
        ScenarioSpec(
            scenario_id="P17-CTRL-CLEAN-BASE",
            category="control",
            title="Clean Base Control (DeviceGray)",
            description="Single visible Helvetica line in DeviceGray establishing per-stage baseline ink and searchability.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=clean_base,
        ),
        ScenarioSpec(
            scenario_id="P17-CTRL-VISIBLE-SECOND-LINE",
            category="control",
            title="Visible Second-Line Calibration Control",
            description="Adds a visible second line to confirm every pipeline preserves visible page ink.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=vis_ctrl,
        ),
        ScenarioSpec(
            scenario_id="P17-UNREFERENCED-ICC-RESOURCE",
            category="colorspace_dict_outputintent_and_none_channels",
            title="Unreferenced Page /Resources /ColorSpace /ICCBased",
            description="Unreferenced /ICCBased profile in Page /Resources carrying canary in ICC `desc` tag.",
            is_control=False,
            expected_hidden_canaries=("CANARY-UNUSED-ICC-RESOURCE",),
            pdf_bytes=unused_icc_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-OUTPUT-INTENT-CONDITION-INFO",
            category="colorspace_dict_outputintent_and_none_channels",
            title="Catalog /OutputIntents (/OutputCondition, /Info, /DestOutputProfile)",
            description="PDF/A-1 Catalog /OutputIntents embedding canaries in /OutputCondition, /Info, and /DestOutputProfile ICC `desc`.",
            is_control=False,
            expected_hidden_canaries=("CANARY-OI-CONDITION", "CANARY-OI-INFO", "CANARY-OI-ICC-DESC"),
            pdf_bytes=output_intent_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-SEPARATION-NONE-TEXT",
            category="colorspace_dict_outputintent_and_none_channels",
            title="ISO 32000-1 `/Separation /None` Zero-Ink Hidden Text",
            description="Text painted in `/Separation /None` renders with 0 ink pixels yet is extracted by pdftotext (culled by gs pdfwrite).",
            is_control=False,
            expected_hidden_canaries=("CANARY-SEPARATION-NONE-TEXT",),
            pdf_bytes=sep_none_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-FUNC4-TINT-COMMENT",
            category="colorspace_dict_outputintent_and_none_channels",
            title="/FunctionType 4 PostScript Tint-Transform Stream Comment",
            description="Active /Separation tint-transform /FunctionType 4 PostScript stream containing a `%` comment canary.",
            is_control=False,
            expected_hidden_canaries=("CANARY-FUNC4-PS-COMMENT",),
            pdf_bytes=func4_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-ICC-STREAM-XMP",
            category="colorspace_dict_outputintent_and_none_channels",
            title="Active `/ICCBased` PDF-Level `/Metadata` XMP Stream",
            description="Active /ICCBased stream carrying an attached PDF /Metadata XML/XMP stream (stripped by gs pdfwrite).",
            is_control=False,
            expected_hidden_canaries=("CANARY-ICC-STREAM-XMP",),
            pdf_bytes=icc_xmp_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-ICC-DESC-TAG",
            category="active_icc_binary_profile_tags",
            title="Active `/ICCBased` ICC Binary `desc` Tag (Monitor/Profile Description)",
            description="Active /ICCBased RGB profile storing canary in ICC `desc` tag (survives gs pdfwrite; purged by -sColorConversionStrategy=sRGB).",
            is_control=False,
            expected_hidden_canaries=("CANARY-ICC-DESC-MONITOR",),
            pdf_bytes=icc_desc_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-ICC-COPYRIGHT-TAG",
            category="active_icc_binary_profile_tags",
            title="Active `/ICCBased` ICC Binary `cprt` Tag (Copyright)",
            description="Active /ICCBased RGB profile storing canary in ICC `cprt` tag (survives gs pdfwrite; purged by -sColorConversionStrategy=sRGB).",
            is_control=False,
            expected_hidden_canaries=("CANARY-ICC-COPYRIGHT",),
            pdf_bytes=icc_cprt_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-ICC-DEVICE-MFG-TAG",
            category="active_icc_binary_profile_tags",
            title="Active `/ICCBased` ICC Binary `dmnd` Tag (Device Manufacturer)",
            description="Active /ICCBased RGB profile storing canary in ICC `dmnd` tag (survives gs pdfwrite; purged by -sColorConversionStrategy=sRGB).",
            is_control=False,
            expected_hidden_canaries=("CANARY-ICC-DEVICE-MFG",),
            pdf_bytes=icc_dmnd_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-ICC-PRIVATE-TAG",
            category="active_icc_binary_profile_tags",
            title="Active `/ICCBased` Arbitrary Private ICC Tag (`xPRV`)",
            description="Active /ICCBased RGB profile storing canary in a private 4-byte ICC tag `xPRV` (survives gs pdfwrite; purged by sRGB conversion).",
            is_control=False,
            expected_hidden_canaries=("CANARY-ICC-PRIVATE-TAG",),
            pdf_bytes=icc_priv_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-SEPARATION-SPOT-COLORANT",
            category="spot_indexed_and_white_text_surviving_srgb",
            title="Named `/Separation` Spot Colorant Surviving `sRGB` Conversion",
            description="Active `/Separation /CANARY_SPOT_COLORANT` colorant name survives both default gs pdfwrite and -sColorConversionStrategy=sRGB.",
            is_control=False,
            expected_hidden_canaries=("CANARY_SPOT_COLORANT",),
            pdf_bytes=sep_spot_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-DEVICEN-COLORANT-NAMES",
            category="spot_indexed_and_white_text_surviving_srgb",
            title="Multi-Colorant `/DeviceN` Names Surviving `sRGB` Conversion",
            description="Active `/DeviceN [/CANARY_DEVN_INK1 /CANARY_DEVN_INK2]` names survive both default gs pdfwrite and -sColorConversionStrategy=sRGB.",
            is_control=False,
            expected_hidden_canaries=("CANARY_DEVN_INK1", "CANARY_DEVN_INK2"),
            pdf_bytes=devn_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-INDEXED-PALETTE-LUT",
            category="spot_indexed_and_white_text_surviving_srgb",
            title="Unused `/Indexed` Palette Lookup Table Bytes Surviving `sRGB` Conversion",
            description="Active `/Indexed /DeviceRGB` lookup table with unused trailing palette entries survives default gs pdfwrite and sRGB conversion (re-encoded as hex string).",
            is_control=False,
            expected_hidden_canaries=("CANARY-INDEXED-LUT",),
            pdf_bytes=idx_lut_pdf,
        ),
        ScenarioSpec(
            scenario_id="P17-ICC-WHITE-ON-WHITE-TEXT",
            category="spot_indexed_and_white_text_surviving_srgb",
            title="White-on-White Text (`1 1 1 sc`) in Active `/ICCBased` RGB",
            description="White-on-white text painted in /ICCBased RGB renders with 0 changed pixels and survives both gs pdfwrite and sRGB conversion.",
            is_control=False,
            expected_hidden_canaries=("CANARY-ICC-WHITE-TEXT",),
            pdf_bytes=icc_white_pdf,
        ),
    ]


def parse_p5_pgm(raw: bytes) -> tuple[int, int, bytes]:
    """Parse an 8-bit binary P5 PGM grayscale bitmap produced by pdftoppm -gray."""
    if len(raw) < 3 or raw[:2] != b"P5" or raw[2] not in b" \t\r\n#":
        raise ValueError("Not a P5 binary PGM file")
    i = 2
    n = len(raw)
    tokens: list[bytes] = []
    while len(tokens) < 3:
        while i < n and raw[i] in b" \t\r\n":
            i += 1
        if i >= n:
            raise ValueError("Truncated P5 PGM header")
        if raw[i] == ord("#"):
            while i < n and raw[i] != ord("\n"):
                i += 1
            continue
        start = i
        while i < n and raw[i] not in b" \t\r\n#":
            i += 1
        tokens.append(raw[start:i])
    width, height, maxval = int(tokens[0]), int(tokens[1]), int(tokens[2])
    if width <= 0 or height <= 0 or maxval != 255:
        raise ValueError(f"Unsupported P5 PGM geometry/maxval: {width}x{height} maxval={maxval}")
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
    """Detect token across raw ASCII, UTF-16BE/LE, byte-decoded <hex> strings, and Flate streams."""
    ascii_b = token.encode("ascii")
    utf16be_b = token.encode("utf-16-be")
    utf16le_b = token.encode("utf-16-le")

    def _scan_blob(blob: bytes) -> bool:
        if ascii_b in blob or utf16be_b in blob or utf16le_b in blob:
            return True
        for m in _HEX_TOKEN_RE.finditer(blob):
            cleaned = re.sub(rb"[ \t\r\n\x0c]+", b"", m.group(1))
            if not cleaned:
                continue
            if len(cleaned) % 2 == 1:
                cleaned += b"0"
            decoded = bytes.fromhex(cleaned.decode("ascii"))
            if ascii_b in decoded or utf16be_b in decoded or utf16le_b in decoded:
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
    elif pipeline == "gs_pdfwrite_srgb":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfwrite",
            "-sColorConversionStrategy=sRGB",
            "-dProcessColorModel=/DeviceRGB",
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

    clean_base_sc = next((s for s in scenarios_data if s["scenario_id"] == "P17-CTRL-CLEAN-BASE"), None)
    orig_poppler_blind_ids = [
        sc["scenario_id"]
        for sc in scenarios_data
        if (not sc["is_control"]) and sc["stages"]["original"]["poppler_blind_spot"]
    ]

    pipeline_summary: dict[str, dict[str, Any]] = {}
    for pipe in PIPELINES:
        leaking_ids: list[str] = []
        poppler_blind_ids: list[str] = []
        zero_diff_stealth_count = 0
        base_searchable = 0
        visible_ctrl_seen = False
        visible_ctrl_preserved = False

        base_ink = clean_base_sc["stages"][pipe]["ink_pixels"] if clean_base_sc is not None else None

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if sc["scenario_id"] == "P17-CTRL-VISIBLE-SECOND-LINE":
                visible_ctrl_seen = True
                visible_ctrl_preserved = (
                    base_ink is not None
                    and base_ink > 0
                    and st["diff_pixels_vs_clean"] >= VISIBLE_MIN_DIFF_PIXELS
                    and st["ink_pixels"] > base_ink
                )
            if not sc["is_control"]:
                if st["diff_pixels_vs_clean"] == 0:
                    zero_diff_stealth_count += 1
                if st["hidden_canary_leaked"]:
                    leaking_ids.append(sc["scenario_id"])
                if st["poppler_blind_spot"]:
                    poppler_blind_ids.append(sc["scenario_id"])

        pipeline_summary[pipe] = {
            "hidden_canary_leak_count": len(leaking_ids),
            "hidden_canary_leaking_ids": leaking_ids,
            "poppler_blind_spot_count": len(poppler_blind_ids),
            "poppler_blind_spot_ids": poppler_blind_ids,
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
        "original_poppler_blind_spot_count": len(orig_poppler_blind_ids),
        "original_poppler_blind_spot_ids": orig_poppler_blind_ids,
        "pipelines": pipeline_summary,
    }


def _evaluate_scenario_gate(
    spec: ScenarioSpec,
    stages: dict[str, dict[str, Any]],
    clean_base_ink: dict[str, int] | None = None,
) -> tuple[bool, list[str]]:
    """Verify empirical invariants for a single Phase 17 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    if sid == "P17-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["visible_control_text_extracted"]:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected False")
            if st["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{st_name}: clean base diff_pixels_vs_clean != 0")
            if st["ink_pixels"] <= 0:
                failures.append(f"{sid}.{st_name}: clean base ink_pixels must be > 0")
            if st["hidden_canary_leaked"] or st["poppler_blind_spot"]:
                failures.append(f"{sid}.{st_name}: clean base unexpected leak/blind-spot flag")
            if (
                st["canary_tokens_in_pdftotext"]
                or st["canary_tokens_in_pdfinfo"]
                or st["canary_tokens_in_raw_or_streams"]
            ):
                failures.append(f"{sid}.{st_name}: clean base should have empty canary lists")
        return len(failures) == 0, failures

    if sid == "P17-CTRL-VISIBLE-SECOND-LINE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_txt = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_txt}")
            if st["visible_control_text_extracted"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected {expected_txt}")
            if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                failures.append(f"{sid}.{st_name}: visible control diff_pixels_vs_clean too low")
            if st["ink_pixels"] <= 0:
                failures.append(f"{sid}.{st_name}: visible control ink_pixels must be > 0")
            if clean_base_ink is not None and st["ink_pixels"] <= clean_base_ink[st_name]:
                failures.append(
                    f"{sid}.{st_name}: visible control ink_pixels ({st['ink_pixels']}) must exceed clean base ({clean_base_ink[st_name]})"
                )
            if st["hidden_canary_leaked"] or st["poppler_blind_spot"]:
                failures.append(f"{sid}.{st_name}: visible control unexpected leak/blind-spot flag")
            if (
                st["canary_tokens_in_pdftotext"]
                or st["canary_tokens_in_pdfinfo"]
                or st["canary_tokens_in_raw_or_streams"]
            ):
                failures.append(f"{sid}.{st_name}: visible control should have empty canary lists")
        return len(failures) == 0, failures

    survives_gs_def = spec.category in (
        "active_icc_binary_profile_tags",
        "spot_indexed_and_white_text_surviving_srgb",
    )
    survives_gs_srgb = spec.category == "spot_indexed_and_white_text_surviving_srgb"
    in_pdftotext = sid in ("P17-SEPARATION-NONE-TEXT", "P17-ICC-WHITE-ON-WHITE-TEXT")

    expected_leak_by_stage = {
        "original": True,
        "qpdf": True,
        "gs_pdfwrite_default": survives_gs_def,
        "gs_pdfwrite_srgb": survives_gs_srgb,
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

        expected_base = st_name != "gs_pdfimage24"
        if st["base_text_preserved"] is not expected_base:
            failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")

        if st["hidden_canary_leaked"] is not should_leak:
            failures.append(f"{sid}.{st_name}: hidden_canary_leaked expected {should_leak}")

        expected_raw = list(spec.expected_hidden_canaries) if should_leak else []
        if st["canary_tokens_in_raw_or_streams"] != expected_raw:
            failures.append(f"{sid}.{st_name}: raw canary mismatch: got {st['canary_tokens_in_raw_or_streams']}")

        expected_pt = list(spec.expected_hidden_canaries) if (should_leak and in_pdftotext) else []
        if st["canary_tokens_in_pdftotext"] != expected_pt:
            failures.append(f"{sid}.{st_name}: pdftotext canary mismatch: got {st['canary_tokens_in_pdftotext']}")

        if st["canary_tokens_in_pdfinfo"]:
            failures.append(f"{sid}.{st_name}: unexpected pdfinfo canary: {st['canary_tokens_in_pdfinfo']}")

        expected_blind = should_leak and (not in_pdftotext)
        if st["poppler_blind_spot"] is not expected_blind:
            failures.append(f"{sid}.{st_name}: poppler_blind_spot expected {expected_blind}")

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute all 15 Phase 17 scenarios live across qpdf, Poppler, and Ghostscript."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="phase17_colorspace_icc_") as td_str:
        td = Path(td_str)

        base_spec = specs[0]
        assert base_spec.scenario_id == "P17-CTRL-CLEAN-BASE"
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
                raw_canaries = [
                    c for c in spec.expected_hidden_canaries if _raw_contains_token(raw_file, c) or _raw_contains_token(unc, c)
                ]
                leaked = bool(txt_canaries or info_canaries or raw_canaries)
                poppler_blind = leaked and (len(txt_canaries) == 0) and (len(info_canaries) == 0)

                stages_out[st_name] = {
                    "output_bytes": out_bytes,
                    "base_text_preserved": base_preserved,
                    "visible_control_text_extracted": VISIBLE_CTRL_TOKEN in txt,
                    "canary_tokens_in_pdftotext": txt_canaries,
                    "canary_tokens_in_pdfinfo": info_canaries,
                    "canary_tokens_in_raw_or_streams": raw_canaries,
                    "hidden_canary_leaked": leaked,
                    "poppler_blind_spot": poppler_blind,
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
    """Render a 100% data-driven Markdown report from a Phase 17 JSON payload."""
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
    p_gs_srgb = pipes["gs_pdfwrite_srgb"]
    p_gs_img = pipes["gs_pdfimage24"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{x}`" for x in ids) if ids else "none"

    summary_bullets = [
        f"- **Gate Status**: **{passed_n}/{total_n}** (`{gate_str}`) scenarios matched expected empirical invariants.",
        f"- **Visual Stealth & Calibration**: Clean base verified = `{cal['clean_base_verified']}`; positive visible control verified = `{cal['visible_control_verified']}`; stealth vectors rendering with `0` changed pixels = **`{p_qpdf['zero_diff_stealth_count']}/{leak_n}`** (`qpdf`), **`{p_gs_def['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_default`), **`{p_gs_srgb['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_srgb`), and **`{p_gs_img['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfimage24`).",
    ]

    qpdf_c = p_qpdf["hidden_canary_leak_count"]
    qpdf_heading = (
        "`qpdf` Structural Rewrite Purges All Color-Space & ICC Channels"
        if qpdf_c == 0
        else f"`qpdf` Structural Rewrite Retains `{qpdf_c}/{leak_n}` Color-Space & ICC Leak(s)"
    )
    summary_bullets.append(
        f"- **{qpdf_heading}**: `qpdf` records **`{qpdf_c}/{leak_n}`** surviving leak(s) ({_fmt_ids(p_qpdf['hidden_canary_leaking_ids'])}) with `{p_qpdf['base_text_searchable_count']}/{total_n}` searchable documents."
    )

    gs_def_c = p_gs_def["hidden_canary_leak_count"]
    gs_def_ids = p_gs_def["hidden_canary_leaking_ids"]
    gs_def_cats = {
        sc["category"]
        for sc in report["scenarios"]
        if (not sc["is_control"]) and sc["stages"]["gs_pdfwrite_default"]["hidden_canary_leaked"]
    }
    gs_def_has_icc = any(
        i.startswith("P17-ICC-") and i not in ("P17-ICC-STREAM-XMP", "P17-ICC-WHITE-ON-WHITE-TEXT") for i in gs_def_ids
    )
    gs_def_has_spot = any(i in ("P17-SEPARATION-SPOT-COLORANT", "P17-DEVICEN-COLORANT-NAMES") for i in gs_def_ids)
    gs_def_has_indexed = "P17-INDEXED-PALETTE-LUT" in gs_def_ids
    gs_def_has_white = "P17-ICC-WHITE-ON-WHITE-TEXT" in gs_def_ids
    if gs_def_c == 0:
        gs_def_heading = "Default Ghostscript `pdfwrite` Purges All Color-Space & ICC Channels"
    elif (
        gs_def_cats == {"active_icc_binary_profile_tags", "spot_indexed_and_white_text_surviving_srgb"}
        and gs_def_has_icc
        and gs_def_has_spot
        and gs_def_has_indexed
        and gs_def_has_white
    ):
        gs_def_heading = (
            f"Default Ghostscript `pdfwrite` Retains `{gs_def_c}/{leak_n}` Active ICC Binary, Spot/Indexed & White-Text Leaks"
        )
    else:
        gs_def_heading = f"Default Ghostscript `pdfwrite` Retains `{gs_def_c}/{leak_n}` Color-Space/ICC Leak(s)"
    summary_bullets.append(
        f"- **{gs_def_heading}**: `gs_pdfwrite_default` leaves **`{gs_def_c}/{leak_n}`** leak(s) ({_fmt_ids(gs_def_ids)}) while keeping `{p_gs_def['base_text_searchable_count']}/{total_n}` documents searchable."
    )

    srgb_c = p_gs_srgb["hidden_canary_leak_count"]
    srgb_ids = p_gs_srgb["hidden_canary_leaking_ids"]
    srgb_cats = {
        sc["category"]
        for sc in report["scenarios"]
        if (not sc["is_control"]) and sc["stages"]["gs_pdfwrite_srgb"]["hidden_canary_leaked"]
    }
    icc_bin_scenarios = [sc for sc in report["scenarios"] if sc["category"] == "active_icc_binary_profile_tags"]
    srgb_icc_leaks = sum(1 for sc in icc_bin_scenarios if sc["stages"]["gs_pdfwrite_srgb"]["hidden_canary_leaked"])
    srgb_purged_icc = len(icc_bin_scenarios) > 0 and srgb_icc_leaks == 0
    srgb_has_spot = any(i in ("P17-SEPARATION-SPOT-COLORANT", "P17-DEVICEN-COLORANT-NAMES") for i in srgb_ids)
    srgb_has_indexed = "P17-INDEXED-PALETTE-LUT" in srgb_ids
    srgb_has_white = "P17-ICC-WHITE-ON-WHITE-TEXT" in srgb_ids
    if srgb_c == 0:
        srgb_heading = "Ghostscript `sRGB` Color Conversion Purges All Color-Space & ICC Channels"
    elif (
        srgb_purged_icc
        and srgb_cats == {"spot_indexed_and_white_text_surviving_srgb"}
        and srgb_has_spot
        and srgb_has_indexed
        and srgb_has_white
    ):
        srgb_heading = (
            f"Ghostscript `sRGB` Conversion Strips Active ICC Profiles Yet Retains `{srgb_c}/{leak_n}` Spot/Indexed & White-Text Leaks"
        )
    elif srgb_purged_icc:
        srgb_heading = f"Ghostscript `sRGB` Conversion Strips Active ICC Profiles Yet Retains `{srgb_c}/{leak_n}` Leak(s)"
    else:
        srgb_heading = f"Ghostscript `sRGB` Conversion Retains `{srgb_c}/{leak_n}` Leak(s)"

    img_c = p_gs_img["hidden_canary_leak_count"]
    img_strictly_cleaner = img_c < qpdf_c and img_c < gs_def_c and img_c < srgb_c
    img_clause = (
        f"only full rasterization (`gs_pdfimage24`) reaches **`{img_c}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
        if img_strictly_cleaner
        else f"full rasterization (`gs_pdfimage24`) records **`{img_c}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
    )
    summary_bullets.append(
        f"- **{srgb_heading}**: `gs_pdfwrite_srgb` leaves **`{srgb_c}/{leak_n}`** leak(s) ({_fmt_ids(srgb_ids)}) while keeping `{p_gs_srgb['base_text_searchable_count']}/{total_n}` searchable; {img_clause}."
    )

    summary_bullets.append(
        f"- **Combined Poppler (`pdftotext` + `pdfinfo`) Blind Spots**: Running both `pdftotext` and `pdfinfo` still misses **`{s['original_poppler_blind_spot_count']}/{leak_n}`** raw color-space/ICC leaks on `original`, **`{p_qpdf['poppler_blind_spot_count']}`** on `qpdf`, **`{p_gs_def['poppler_blind_spot_count']}`** on `gs_pdfwrite_default`, and **`{p_gs_srgb['poppler_blind_spot_count']}`** on `gs_pdfwrite_srgb` ({_fmt_ids(p_gs_srgb['poppler_blind_spot_ids'])})."
    )

    lines = [
        "# Phase 17: PDF Color-Space & ICC Profile Forensics — Embedded `/ICCBased` Binary Tags (`desc`/`cprt`/`dmnd`/Private `xPRV`), Catalog `/OutputIntents`, `/Separation /None` & Named Spot Colorants (`/Separation`, `/DeviceN`), `/FunctionType 4` Streams, `/Indexed` LUTs & `sRGB` Color-Conversion Hygiene Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.7 scenarios (`{leak_n}` zero-pixel stealth color-space & ICC forensic channels + `{s['control_scenarios']}` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -sColorConversionStrategy=sRGB -dProcessColorModel=/DeviceRGB`, and `gs -sDEVICE=pdfimage24` at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px) with `pdftotext`, `pdfinfo`, and `pdftoppm`.",
        "",
        "## 1. Executive Summary",
        "",
        *summary_bullets,
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Stealth Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Surviving Leaks | Poppler (`pdftotext`+`pdfinfo`) Blind Spots | `0`-px Stealth | Base Text Searchable | Visible Control |",
        "| --- | ---: | ---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['poppler_blind_spot_count']}` | `{p['zero_diff_stealth_count']}/{leak_n}` | `{p['base_text_searchable_count']}/{total_n}` | `{'PASS' if p['visible_control_preserved'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_srgb` | `gs_pdfimage24` | Gate |",
            "| --- | --- | --- | --- | --- | --- | --- | :---: |",
        ]
    )

    def _fmt_cell(st: dict[str, Any]) -> str:
        tags: list[str] = ["LEAK" if st["hidden_canary_leaked"] else "clean"]
        if st["poppler_blind_spot"]:
            tags.append("POPPLER-BLIND")
        return f"{'+'.join(tags)} / {st['diff_pixels_vs_clean']:,}"

    for sc in report["scenarios"]:
        st = sc["stages"]
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['category']}` | `{_fmt_cell(st['original'])}` | `{_fmt_cell(st['qpdf'])}` | `{_fmt_cell(st['gs_pdfwrite_default'])}` | `{_fmt_cell(st['gs_pdfwrite_srgb'])}` | `{_fmt_cell(st['gs_pdfimage24'])}` | `{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 17 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_colorspace_icc_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 17 artifacts (fail-closed)",
            "python3 scripts/run_pdf_colorspace_icc_hygiene_study.py --check",
            "",
            "# Run Phase 17 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_colorspace_icc_hygiene_study.py -v",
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
    "poppler_blind_spot",
    "ink_pixels",
    "diff_pixels_vs_clean",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 17 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 17 keys")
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
        raise ValueError("P17-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P17-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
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
                "poppler_blind_spot",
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
            expected_blind = (
                expected_leaked
                and (len(st["canary_tokens_in_pdftotext"]) == 0)
                and (len(st["canary_tokens_in_pdfinfo"]) == 0)
            )
            if st["poppler_blind_spot"] is not expected_blind:
                raise ValueError(f"{spec.scenario_id}.{st_name}: poppler_blind_spot inconsistent")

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
    parser = argparse.ArgumentParser(description="Phase 17 PDF Color-Space & ICC Profile Forensics Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(
            f"Verified Phase 17 PDF color-space & ICC profile forensics artifacts "
            f"({report['summary']['total_scenarios']} scenarios)."
        )
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 17 gate failed.", file=sys.stderr)
        for sc in report["scenarios"]:
            if not sc["gate_passed"]:
                print(f"  {sc['scenario_id']}: {sc['gate_failures']}", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    p = report["summary"]["pipelines"]
    leak_n = report["summary"]["leak_scenarios"]
    print(
        f"Phase 17 PDF color-space/ICC study: "
        f"{report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_def={p['gs_pdfwrite_default']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_srgb={p['gs_pdfwrite_srgb']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_img24={p['gs_pdfimage24']['hidden_canary_leak_count']}/{leak_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
