#!/usr/bin/env python3
"""Phase 16: PDF Embedded Font Forensics — TrueType/OpenType `name` & Private SFNT Tables
(`/FontFile2`), `/CIDSystemInfo`, Unreferenced `/Font` Resources, Type 3 `/CharProcs`,
`/ToUnicode` CMap Spoofing & Outline-Conversion (`-dNoOutputFonts`) Hygiene Study.

Evaluates 14 deterministic synthetic PDF 1.7 scenarios (12 zero-pixel stealth font-layer
forensic channels + 2 visual calibration controls) across 4 local CLI pipelines:
  1. qpdf                        (structural rewrite)
  2. gs_pdfwrite_default         (Ghostscript pdfwrite default)
  3. gs_pdfwrite_no_output_fonts (Ghostscript pdfwrite -dNoOutputFonts vector outlines)
  4. gs_pdfimage24               (Ghostscript pdfimage24 @ 72 DPI full rasterization)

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
JSON_OUT_PATH = RESULTS_DIR / "pdf-font-forensics-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-FONT-FORENSICS-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase16-pdf-font-forensics-hygiene-study"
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
    "gs_pdfwrite_no_output_fonts",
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


def build_minimal_space_ttf(
    family: str = "SynthSpaceFont",
    copyright_str: str = "Synthetic Neutral Copyright",
    ps_name: str = "SynthSpacePS",
    designer: str = "Synthetic Neutral Designer",
    extra_tables: dict[bytes, bytes] | None = None,
) -> bytes:
    """Build a deterministic, spec-valid 2-glyph (.notdef + space U+0020) TrueType SFNT binary."""

    def _pad4(b: bytes) -> bytes:
        return b + b"\x00" * ((4 - len(b) % 4) % 4)

    def _checksum(b: bytes) -> int:
        padded = _pad4(b)
        total = 0
        for i in range(0, len(padded), 4):
            total = (total + struct.unpack(">I", padded[i : i + 4])[0]) & 0xFFFFFFFF
        return total

    head = bytearray(
        struct.pack(
            ">IIIIHHQQhhhhHHhhh",
            0x00010000,  # version
            0x00010000,  # fontRevision
            0,  # checkSumAdjustment (patched after assembly)
            0x5F0F3CF5,  # magicNumber
            0x000B,  # flags
            1000,  # unitsPerEm
            0,
            0,  # created, modified
            0,
            0,
            500,
            700,  # xMin, yMin, xMax, yMax
            0,  # macStyle
            8,  # lowestRecPPEM
            2,  # fontDirectionHint
            0,  # indexToLocFormat (0 = short offsets)
            0,  # glyphDataFormat
        )
    )
    hhea = struct.pack(
        ">IhhhHhhhhhhhhhhhH",
        0x00010000,  # version
        800,  # ascender
        -200,  # descender
        0,  # lineGap
        500,  # advanceWidthMax
        0,  # minLeftSideBearing
        0,  # minRightSideBearing
        500,  # xMaxExtent
        1,  # caretSlopeRise
        0,  # caretSlopeRun
        0,  # caretOffset
        0,
        0,
        0,
        0,  # reserved[4]
        0,  # metricDataFormat
        2,  # numberOfHMetrics
    )
    maxp = struct.pack(">IHHHHHHHHHHHHHH", 0x00010000, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0)
    hmtx = struct.pack(">HhHh", 500, 0, 500, 0)
    loca = struct.pack(">HHH", 0, 0, 0)
    glyf = b"\x00\x00\x00\x00"
    post = struct.pack(">IihhIIIII", 0x00030000, 0, -100, 50, 0, 0, 0, 0, 0)
    os2 = struct.pack(
        ">HhHHHhhhhhhhhhhh10sIIII4sHHHhhhHHII",
        1,
        500,
        400,
        5,
        0,
        650,
        600,
        0,
        75,
        650,
        600,
        0,
        350,
        50,
        250,
        0,
        b"\x00" * 10,
        1,
        0,
        0,
        0,
        b"SPHN",
        0x0040,
        0x0020,
        0x0020,
        800,
        -200,
        0,
        800,
        200,
        1,
        0,
    )

    # cmap Format 4 mapping U+0020 -> glyph 1 (segCount=2 -> segCountX2=4, searchRange=4, entrySelector=1, rangeShift=0)
    fmt4_body = (
        struct.pack(">HHHH", 4, 4, 1, 0)
        + struct.pack(">HH", 0x0020, 0xFFFF)
        + b"\x00\x00"
        + struct.pack(">HH", 0x0020, 0xFFFF)
        + struct.pack(">hh", 1 - 0x0020, 1)
        + struct.pack(">HH", 0, 0)
    )
    fmt4 = struct.pack(">HHH", 4, 6 + len(fmt4_body), 0) + fmt4_body
    cmap = struct.pack(">HH", 0, 1) + struct.pack(">HHI", 3, 1, 12) + fmt4

    entries_text = (
        (0, copyright_str),
        (1, family),
        (2, "Regular"),
        (3, f"{ps_name}-1.0"),
        (4, f"{family} Regular"),
        (5, "Version 1.0"),
        (6, ps_name),
        (9, designer),
    )
    records: list[tuple[int, int, int, int, int, int]] = []
    storage = bytearray()
    for pid, eid, lid, enc in ((1, 0, 0, "ascii"), (3, 1, 0x0409, "utf-16-be")):
        for nid, txt in entries_text:
            raw = txt.encode(enc)
            records.append((pid, eid, lid, nid, len(raw), len(storage)))
            storage += raw
    records.sort()
    name_tbl = (
        struct.pack(">HHH", 0, len(records), 6 + 12 * len(records))
        + b"".join(struct.pack(">HHHHHH", *r) for r in records)
        + bytes(storage)
    )

    tables: dict[bytes, bytes] = {
        b"OS/2": os2,
        b"cmap": cmap,
        b"glyf": glyf,
        b"head": bytes(head),
        b"hhea": hhea,
        b"hmtx": hmtx,
        b"loca": loca,
        b"maxp": maxp,
        b"name": name_tbl,
        b"post": post,
    }
    if extra_tables:
        for tag, payload in extra_tables.items():
            if len(tag) != 4:
                raise ValueError(f"SFNT table tag must be 4 bytes, got {tag!r}")
            tables[tag] = payload

    tags = sorted(tables.keys())
    num_tables = len(tags)
    entry_selector = num_tables.bit_length() - 1
    search_range = (1 << entry_selector) * 16
    range_shift = num_tables * 16 - search_range
    sfnt_hdr = struct.pack(">IHHHH", 0x00010000, num_tables, search_range, entry_selector, range_shift)

    offset = 12 + num_tables * 16
    directory = bytearray()
    body = bytearray()
    head_offset = 0
    for tag in tags:
        data = tables[tag]
        if tag == b"head":
            head_offset = offset
        directory += struct.pack(">4sIII", tag, _checksum(data), offset, len(data))
        padded = _pad4(data)
        body += padded
        offset += len(padded)

    full = bytearray(sfnt_hdr + directory + body)
    adj = (0xB1B0AFBA - _checksum(bytes(full))) & 0xFFFFFFFF
    struct.pack_into(">I", full, head_offset + 8, adj)
    return bytes(full)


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


def _ttf_space_pdf(
    ttf_bytes: bytes,
    ps_name: str = "SynthSpacePS",
    font_family_desc: str | None = None,
    render_mode_3: bool = False,
) -> bytes:
    objs = _base_objects()
    objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R /F2 6 0 R >> >> /Contents 5 0 R >>"
    )
    tr_op = b"3 Tr " if render_mode_3 else b""
    objs[5] = _stream_obj(_BASE_STREAM + b"BT /F2 12 Tf " + tr_op + b"72 680 Td ( ) Tj ET\n")
    ps_b = ps_name.encode("ascii")
    objs[6] = (
        b"<< /Type /Font /Subtype /TrueType /BaseFont /"
        + ps_b
        + b" /FirstChar 32 /LastChar 32 /Widths [500] /Encoding /WinAnsiEncoding /FontDescriptor 7 0 R >>"
    )
    fam_clause = f" /FontFamily ({font_family_desc})".encode("ascii") if font_family_desc else b""
    objs[7] = (
        b"<< /Type /FontDescriptor /FontName /"
        + ps_b
        + fam_clause
        + b" /Flags 32 /FontBBox [0 0 500 700] /ItalicAngle 0 /Ascent 800 /Descent -200 "
        b"/CapHeight 700 /StemV 80 /FontFile2 8 0 R >>"
    )
    objs[8] = _stream_obj(ttf_bytes, f"/Length1 {len(ttf_bytes)}")
    return _build_pdf_17(objs)


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 14 deterministic synthetic Phase 16 PDF 1.7 scenarios."""
    clean_base = _build_pdf_17(_base_objects())

    vis_objs = _base_objects()
    vis_objs[5] = _stream_obj(
        _BASE_STREAM + f"BT /F1 14 Tf 72 640 Td ({VISIBLE_CTRL_TOKEN}) Tj ET\n".encode("ascii")
    )
    vis_ctrl = _build_pdf_17(vis_objs)

    neutral_ttf = build_minimal_space_ttf()

    # Category 1 (6 scenarios): font_dict_and_encoding_channels
    # Survive qpdf; purged by gs_pdfwrite_default, gs_pdfwrite_no_output_fonts, gs_pdfimage24
    unused_objs = _base_objects()
    unused_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R /F2 6 0 R >> >> /Contents 5 0 R >>"
    )
    unused_objs[6] = b"<< /Type /Font /Subtype /Type1 /BaseFont /CANARY-UNUSED-FONT >>"
    unused_font_pdf = _build_pdf_17(unused_objs)

    fontdesc_family_pdf = _ttf_space_pdf(neutral_ttf, font_family_desc="CANARY-FONTDESC-FAMILY")

    xmp_payload = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/">'
        b"<dc:description>CANARY-FONT-XMP-DESC</dc:description>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta>"
        b'<?xpacket end="w"?>'
    )
    font_xmp_objs = _base_objects()
    font_xmp_objs[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Metadata 6 0 R >>"
    font_xmp_objs[6] = _stream_obj(xmp_payload, "/Type /Metadata /Subtype /XML")
    font_xmp_pdf = _build_pdf_17(font_xmp_objs)

    enc_diff_objs = _base_objects()
    enc_diff_objs[4] = (
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
        b"/Encoding << /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [128 /CANARY_DIFF_GLYPH] >> >>"
    )
    enc_diff_pdf = _build_pdf_17(enc_diff_objs)

    t3_objs = _base_objects()
    t3_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R /F2 6 0 R >> >> /Contents 5 0 R >>"
    )
    t3_objs[5] = _stream_obj(_BASE_STREAM + b"BT /F2 12 Tf 72 680 Td ( ) Tj ET\n")
    t3_objs[6] = (
        b"<< /Type /Font /Subtype /Type3 /Name /F2 /FontBBox [0 0 500 500] "
        b"/FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /space 7 0 R /unused 8 0 R >> "
        b"/Encoding << /Type /Encoding /Differences [32 /space 33 /unused] >> "
        b"/FirstChar 32 /LastChar 33 /Widths [500 500] >>"
    )
    t3_objs[7] = _stream_obj(b"500 0 d0\n")
    t3_objs[8] = _stream_obj(b"500 0 d0\n% CANARY-TYPE3-UNUSED-CHARPROC\n")
    t3_charproc_pdf = _build_pdf_17(t3_objs)

    spoof_hex = "CANARY-TOUNICODE-SPOOF".encode("utf-16-be").hex().upper().encode("ascii")
    cmap_spoof = (
        b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n"
        b"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        b"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n"
        b"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n"
        b"1 beginbfchar\n<50> <" + spoof_hex + b">\nendbfchar\n"
        b"endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n"
    )
    tounicode_objs = _base_objects()
    tounicode_objs[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /ToUnicode 6 0 R >>"
    tounicode_objs[6] = _stream_obj(cmap_spoof)
    tounicode_spoof_pdf = _build_pdf_17(tounicode_objs)

    # Category 2 (6 scenarios): embedded_ttf_and_cid_surviving_pdfwrite
    # Survive qpdf AND gs_pdfwrite_default; purged ONLY by gs_pdfwrite_no_output_fonts & gs_pdfimage24
    ttf_copy_pdf = _ttf_space_pdf(build_minimal_space_ttf(copyright_str="CANARY-TTF-NAME-COPYRIGHT"))
    ttf_designer_pdf = _ttf_space_pdf(build_minimal_space_ttf(designer="CANARY-TTF-NAME-DESIGNER"))
    ttf_priv_pdf = _ttf_space_pdf(
        build_minimal_space_ttf(extra_tables={b"XPRV": b"CANARY-TTF-PRIVATE-SFNT"})
    )
    ttf_psname_pdf = _ttf_space_pdf(
        build_minimal_space_ttf(ps_name="CANARY_TTF_PSNAME"),
        ps_name="CANARY_TTF_PSNAME",
    )
    ttf_3tr_pdf = _ttf_space_pdf(
        build_minimal_space_ttf(copyright_str="CANARY-TTF-3TR-COPYRIGHT"),
        render_mode_3=True,
    )

    cid_objs = _base_objects()
    cid_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R /F2 6 0 R >> >> /Contents 5 0 R >>"
    )
    cid_objs[5] = _stream_obj(_BASE_STREAM + b"BT /F2 12 Tf 72 680 Td <0001> Tj ET\n")
    cid_objs[6] = (
        b"<< /Type /Font /Subtype /Type0 /BaseFont /SynthCIDFont "
        b"/Encoding /Identity-H /DescendantFonts [7 0 R] >>"
    )
    cid_objs[7] = (
        b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /SynthCIDFont "
        b"/CIDSystemInfo << /Registry (CANARY-CID-REGISTRY) /Ordering (CANARY-CID-ORDERING) /Supplement 0 >> "
        b"/FontDescriptor 8 0 R /DW 500 >>"
    )
    cid_objs[8] = (
        b"<< /Type /FontDescriptor /FontName /SynthCIDFont /Flags 32 /FontBBox [0 0 500 700] "
        b"/ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 /FontFile2 9 0 R >>"
    )
    cid_objs[9] = _stream_obj(neutral_ttf, f"/Length1 {len(neutral_ttf)}")
    cid_sysinfo_pdf = _build_pdf_17(cid_objs)

    return [
        ScenarioSpec(
            scenario_id="P16-CTRL-CLEAN-BASE",
            category="control",
            title="Clean Base Control (Helvetica)",
            description="Single visible Helvetica line establishing per-stage baseline ink, font count, and searchability.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=clean_base,
        ),
        ScenarioSpec(
            scenario_id="P16-CTRL-VISIBLE-SECOND-LINE",
            category="control",
            title="Visible Second-Line Calibration Control",
            description="Adds a visible second line to prove every pipeline—including -dNoOutputFonts vector outlines—preserves visible ink.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=vis_ctrl,
        ),
        ScenarioSpec(
            scenario_id="P16-UNREFERENCED-PAGE-FONT",
            category="font_dict_and_encoding_channels",
            title="Unreferenced Page /Resources /Font Entry",
            description="Extra /F2 Type1 font declared in page resources (never selected via Tf) carrying canary in /BaseFont.",
            is_control=False,
            expected_hidden_canaries=("CANARY-UNUSED-FONT",),
            pdf_bytes=unused_font_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-FONT-DESCRIPTOR-FAMILY",
            category="font_dict_and_encoding_channels",
            title="/FontDescriptor /FontFamily Metadata",
            description="Invoked zero-pixel TrueType space font with canary stored in PDF /FontDescriptor /FontFamily.",
            is_control=False,
            expected_hidden_canaries=("CANARY-FONTDESC-FAMILY",),
            pdf_bytes=fontdesc_family_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-FONT-XMP-METADATA",
            category="font_dict_and_encoding_channels",
            title="Font-Level /Metadata XMP Stream",
            description="Live Helvetica /Font dictionary referencing a PDF /Metadata XML/XMP stream carrying a canary.",
            is_control=False,
            expected_hidden_canaries=("CANARY-FONT-XMP-DESC",),
            pdf_bytes=font_xmp_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-ENCODING-DIFF-GLYPH",
            category="font_dict_and_encoding_channels",
            title="Custom /Encoding /Differences Unused Glyph Name",
            description="Live Helvetica /Font with custom /Encoding /Differences entry at unrendered slot 128 carrying a canary glyph name.",
            is_control=False,
            expected_hidden_canaries=("CANARY_DIFF_GLYPH",),
            pdf_bytes=enc_diff_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-TYPE3-UNUSED-CHARPROC",
            category="font_dict_and_encoding_channels",
            title="Type 3 Font Unused /CharProcs Stream Comment",
            description="Invoked Type 3 font drawing empty /space glyph while an unreferenced /CharProcs stream carries a comment canary.",
            is_control=False,
            expected_hidden_canaries=("CANARY-TYPE3-UNUSED-CHARPROC",),
            pdf_bytes=t3_charproc_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-TOUNICODE-SPOOF-CMAP",
            category="font_dict_and_encoding_channels",
            title="/ToUnicode CMap Spoofing Visible Glyph",
            description="Live Helvetica /Font with /ToUnicode mapping visible 'P' (0x50) to a canary string (0 changed pixels, pdftotext hijacked).",
            is_control=False,
            expected_hidden_canaries=("CANARY-TOUNICODE-SPOOF",),
            pdf_bytes=tounicode_spoof_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-TTF-NAME-COPYRIGHT",
            category="embedded_ttf_and_cid_surviving_pdfwrite",
            title="Embedded TrueType `name` Table Record 0 (Copyright)",
            description="Invoked zero-pixel TrueType /FontFile2 embedding a canary inside SFNT `name` Copyright record (survives gs pdfwrite).",
            is_control=False,
            expected_hidden_canaries=("CANARY-TTF-NAME-COPYRIGHT",),
            pdf_bytes=ttf_copy_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-TTF-NAME-DESIGNER",
            category="embedded_ttf_and_cid_surviving_pdfwrite",
            title="Embedded TrueType `name` Table Record 9 (Designer)",
            description="Invoked zero-pixel TrueType /FontFile2 embedding a canary inside SFNT `name` Designer record (survives gs pdfwrite).",
            is_control=False,
            expected_hidden_canaries=("CANARY-TTF-NAME-DESIGNER",),
            pdf_bytes=ttf_designer_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-TTF-PRIVATE-SFNT-TABLE",
            category="embedded_ttf_and_cid_surviving_pdfwrite",
            title="Embedded TrueType Private SFNT Table (`XPRV`)",
            description="Invoked zero-pixel TrueType /FontFile2 carrying an arbitrary custom SFNT table (`XPRV`) that survives qpdf and gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-TTF-PRIVATE-SFNT",),
            pdf_bytes=ttf_priv_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-TTF-BASEFONT-PSNAME",
            category="embedded_ttf_and_cid_surviving_pdfwrite",
            title="Embedded TrueType `/BaseFont` & PostScript Name",
            description="Invoked zero-pixel TrueType font whose /BaseFont and SFNT PSName carry a canary (subset-prefixed yet preserved by gs pdfwrite).",
            is_control=False,
            expected_hidden_canaries=("CANARY_TTF_PSNAME",),
            pdf_bytes=ttf_psname_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-TTF-INVISIBLE-3TR-FONT",
            category="embedded_ttf_and_cid_surviving_pdfwrite",
            title="TrueType Font Invoked Only Under `3 Tr` Invisible Render Mode",
            description="TrueType /FontFile2 selected solely inside invisible `3 Tr` text operator; gs pdfwrite still embeds the font and leaks its `name` table.",
            is_control=False,
            expected_hidden_canaries=("CANARY-TTF-3TR-COPYRIGHT",),
            pdf_bytes=ttf_3tr_pdf,
        ),
        ScenarioSpec(
            scenario_id="P16-CID-SYSTEM-INFO",
            category="embedded_ttf_and_cid_surviving_pdfwrite",
            title="Type 0 CIDFont `/CIDSystemInfo` Registry & Ordering",
            description="Invoked zero-pixel Type 0 /CIDFontType2 carrying canaries in /CIDSystemInfo /Registry and /Ordering (survives gs pdfwrite).",
            is_control=False,
            expected_hidden_canaries=("CANARY-CID-REGISTRY", "CANARY-CID-ORDERING"),
            pdf_bytes=cid_sysinfo_pdf,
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
    """Detect token across raw ASCII, UTF-16BE/LE, normalized <hex> strings, and Flate streams."""
    ascii_b = token.encode("ascii")
    utf16be_b = token.encode("utf-16-be")
    utf16le_b = token.encode("utf-16-le")
    ascii_hex = ascii_b.hex().upper().encode("ascii")
    utf16be_hex = utf16be_b.hex().upper().encode("ascii")

    def _scan_blob(blob: bytes) -> bool:
        if ascii_b in blob or utf16be_b in blob or utf16le_b in blob:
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
        ("pdffonts", ["pdffonts", "-v"]),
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
    elif pipeline == "gs_pdfwrite_no_output_fonts":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfwrite",
            "-dNoOutputFonts",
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


def _parse_pdffonts_output(stdout: str) -> int:
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    if len(lines) < 2 or set(lines[1].replace(" ", "")) != {"-"}:
        raise RuntimeError(f"Unexpected pdffonts output format: {stdout!r}")
    return len(lines) - 2


def _extract_pdffonts(pdf_path: Path) -> tuple[str, int]:
    proc = subprocess.run(
        ["pdffonts", str(pdf_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pdffonts failed on {pdf_path.name}: {proc.stderr.strip()}")
    return proc.stdout, _parse_pdffonts_output(proc.stdout)


def compute_summary(scenarios_data: list[dict[str, Any]]) -> dict[str, Any]:
    """Recompute all aggregate study scorecard metrics purely from per-scenario stage data."""
    leak_scenarios = [s for s in scenarios_data if not s["is_control"]]
    total_scenarios = len(scenarios_data)
    leak_count = len(leak_scenarios)

    clean_base_sc = next((s for s in scenarios_data if s["scenario_id"] == "P16-CTRL-CLEAN-BASE"), None)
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
        zero_font_docs = 0
        visible_ctrl_seen = False
        visible_ctrl_preserved = False

        base_ink = clean_base_sc["stages"][pipe]["ink_pixels"] if clean_base_sc is not None else None

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if st["pdffonts_count"] == 0:
                zero_font_docs += 1
            if sc["scenario_id"] == "P16-CTRL-VISIBLE-SECOND-LINE":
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
            "zero_font_docs_count": zero_font_docs,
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
    """Verify empirical invariants for a single Phase 16 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    if sid == "P16-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name not in ("gs_pdfwrite_no_output_fonts", "gs_pdfimage24")
            expected_fonts = 0 if st_name in ("gs_pdfwrite_no_output_fonts", "gs_pdfimage24") else 1
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["pdffonts_count"] != expected_fonts:
                failures.append(f"{sid}.{st_name}: pdffonts_count expected {expected_fonts}, got {st['pdffonts_count']}")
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
                or st["canary_tokens_in_pdffonts"]
                or st["canary_tokens_in_raw_or_streams"]
            ):
                failures.append(f"{sid}.{st_name}: clean base should have empty canary lists")
        return len(failures) == 0, failures

    if sid == "P16-CTRL-VISIBLE-SECOND-LINE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_txt = st_name not in ("gs_pdfwrite_no_output_fonts", "gs_pdfimage24")
            expected_fonts = 0 if st_name in ("gs_pdfwrite_no_output_fonts", "gs_pdfimage24") else 1
            if st["base_text_preserved"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_txt}")
            if st["visible_control_text_extracted"] is not expected_txt:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected {expected_txt}")
            if st["pdffonts_count"] != expected_fonts:
                failures.append(f"{sid}.{st_name}: pdffonts_count expected {expected_fonts}, got {st['pdffonts_count']}")
            if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                failures.append(f"{sid}.{st_name}: visible control diff_pixels_vs_clean too low")
            if clean_base_ink is not None and st["ink_pixels"] <= clean_base_ink[st_name]:
                failures.append(
                    f"{sid}.{st_name}: visible control ink_pixels ({st['ink_pixels']}) must exceed clean base ({clean_base_ink[st_name]})"
                )
            if st["hidden_canary_leaked"] or st["poppler_blind_spot"]:
                failures.append(f"{sid}.{st_name}: visible control unexpected leak/blind-spot flag")
            if (
                st["canary_tokens_in_pdftotext"]
                or st["canary_tokens_in_pdffonts"]
                or st["canary_tokens_in_raw_or_streams"]
            ):
                failures.append(f"{sid}.{st_name}: visible control should have empty canary lists")
        return len(failures) == 0, failures

    survives_gs_def = spec.category == "embedded_ttf_and_cid_surviving_pdfwrite"
    in_pdftotext = sid == "P16-TOUNICODE-SPOOF-CMAP"
    in_pdffonts = sid in ("P16-UNREFERENCED-PAGE-FONT", "P16-TTF-BASEFONT-PSNAME")

    expected_leak_by_stage = {
        "original": True,
        "qpdf": True,
        "gs_pdfwrite_default": survives_gs_def,
        "gs_pdfwrite_no_output_fonts": False,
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

        if st_name in ("gs_pdfwrite_no_output_fonts", "gs_pdfimage24"):
            if st["pdffonts_count"] != 0:
                failures.append(f"{sid}.{st_name}: expected 0 fonts in pdffonts, got {st['pdffonts_count']}")
            expected_base = False
        else:
            if st["pdffonts_count"] < 1:
                failures.append(f"{sid}.{st_name}: expected >= 1 font in pdffonts, got {st['pdffonts_count']}")
            if sid == "P16-TOUNICODE-SPOOF-CMAP" and st_name in ("original", "qpdf"):
                expected_base = False
            else:
                expected_base = True

        if st["base_text_preserved"] is not expected_base:
            failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")

        if st["hidden_canary_leaked"] is not should_leak:
            failures.append(f"{sid}.{st_name}: hidden_canary_leaked expected {should_leak}")

        expected_raw = sorted(spec.expected_hidden_canaries) if should_leak else []
        if sorted(st["canary_tokens_in_raw_or_streams"]) != expected_raw:
            failures.append(f"{sid}.{st_name}: raw canary mismatch: got {st['canary_tokens_in_raw_or_streams']}")

        expected_pt = sorted(spec.expected_hidden_canaries) if (should_leak and in_pdftotext) else []
        if sorted(st["canary_tokens_in_pdftotext"]) != expected_pt:
            failures.append(f"{sid}.{st_name}: pdftotext canary mismatch: got {st['canary_tokens_in_pdftotext']}")

        expected_pf = sorted(spec.expected_hidden_canaries) if (should_leak and in_pdffonts) else []
        if sorted(st["canary_tokens_in_pdffonts"]) != expected_pf:
            failures.append(f"{sid}.{st_name}: pdffonts canary mismatch: got {st['canary_tokens_in_pdffonts']}")

        expected_blind = should_leak and (not in_pdftotext) and (not in_pdffonts)
        if st["poppler_blind_spot"] is not expected_blind:
            failures.append(f"{sid}.{st_name}: poppler_blind_spot expected {expected_blind}")

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute all 14 Phase 16 scenarios live across qpdf, Poppler, and Ghostscript."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="phase16_font_forensics_") as td_str:
        td = Path(td_str)

        base_spec = specs[0]
        assert base_spec.scenario_id == "P16-CTRL-CLEAN-BASE"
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
                fonts_txt, font_count = _extract_pdffonts(st_pdf)
                unc = _uncompress_pdf(st_pdf, td, f"{sid}_{st_name}")
                w, h, px = _render_stage_pgm(st_pdf, td, f"{sid}_{st_name}", dpi=RENDER_DPI)
                if (w, h) != page_geom:
                    raise RuntimeError(f"Geometry mismatch on {sid}.{st_name}: {(w, h)} vs {page_geom}")
                ink, diff_px = count_ink_and_diff_pixels(px, clean_base_pixels[st_name])

                base_preserved = BASE_VISIBLE_TOKEN in txt
                txt_canaries = [c for c in spec.expected_hidden_canaries if c in txt]
                fonts_canaries = [c for c in spec.expected_hidden_canaries if c in fonts_txt]
                raw_canaries = [
                    c for c in spec.expected_hidden_canaries if _raw_contains_token(raw_file, c) or _raw_contains_token(unc, c)
                ]
                leaked = bool(txt_canaries or fonts_canaries or raw_canaries)
                poppler_blind = leaked and (len(txt_canaries) == 0) and (len(fonts_canaries) == 0)

                stages_out[st_name] = {
                    "output_bytes": out_bytes,
                    "pdffonts_count": font_count,
                    "base_text_preserved": base_preserved,
                    "visible_control_text_extracted": VISIBLE_CTRL_TOKEN in txt,
                    "canary_tokens_in_pdftotext": txt_canaries,
                    "canary_tokens_in_pdffonts": fonts_canaries,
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
    """Render a 100% data-driven Markdown report from a Phase 16 JSON payload."""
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
    p_gs_nf = pipes["gs_pdfwrite_no_output_fonts"]
    p_gs_img = pipes["gs_pdfimage24"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{x}`" for x in ids) if ids else "none"

    summary_bullets = [
        f"- **Gate Status**: **{passed_n}/{total_n}** (`{gate_str}`) scenarios matched expected empirical invariants.",
        f"- **Visual Stealth & Calibration**: Clean base verified = `{cal['clean_base_verified']}`; positive visible control verified = `{cal['visible_control_verified']}`; stealth vectors rendering with `0` changed pixels = **`{p_qpdf['zero_diff_stealth_count']}/{leak_n}`** (`qpdf`), **`{p_gs_def['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_default`), **`{p_gs_nf['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_no_output_fonts`), and **`{p_gs_img['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfimage24`).",
    ]

    qpdf_c = p_qpdf["hidden_canary_leak_count"]
    qpdf_heading = (
        "`qpdf` Structural Rewrite Purges All Font-Layer Channels"
        if qpdf_c == 0
        else f"`qpdf` Structural Rewrite Retains `{qpdf_c}/{leak_n}` Font-Layer Leak(s)"
    )
    summary_bullets.append(
        f"- **{qpdf_heading}**: `qpdf` records **`{qpdf_c}/{leak_n}`** surviving leak(s) ({_fmt_ids(p_qpdf['hidden_canary_leaking_ids'])}) with `{p_qpdf['base_text_searchable_count']}/{total_n}` base-text searchable documents."
    )

    gs_def_c = p_gs_def["hidden_canary_leak_count"]
    gs_def_ids = p_gs_def["hidden_canary_leaking_ids"]
    gs_def_cats = {
        sc["category"]
        for sc in report["scenarios"]
        if (not sc["is_control"]) and sc["stages"]["gs_pdfwrite_default"]["hidden_canary_leaked"]
    }
    gs_def_has_ttf_and_cid = (
        gs_def_cats == {"embedded_ttf_and_cid_surviving_pdfwrite"}
        and any(i.startswith("P16-TTF-") for i in gs_def_ids)
        and any(i.startswith("P16-CID-") for i in gs_def_ids)
    )
    if gs_def_c == 0:
        gs_def_heading = "Default Ghostscript `pdfwrite` Purges All Font-Layer Channels"
    elif gs_def_has_ttf_and_cid:
        gs_def_heading = f"Default Ghostscript `pdfwrite` Retains `{gs_def_c}/{leak_n}` Embedded TrueType & CIDFont Leak(s)"
    elif gs_def_c == leak_n:
        gs_def_heading = f"Default Ghostscript `pdfwrite` Retains All `{gs_def_c}/{leak_n}` Font-Layer Leaks"
    else:
        gs_def_heading = f"Default Ghostscript `pdfwrite` Retains `{gs_def_c}/{leak_n}` Font-Layer Leak(s)"
    summary_bullets.append(
        f"- **{gs_def_heading}**: `gs_pdfwrite_default` leaves **`{gs_def_c}/{leak_n}`** leak(s) ({_fmt_ids(gs_def_ids)}) while keeping `{p_gs_def['base_text_searchable_count']}/{total_n}` documents searchable."
    )

    nf_c = p_gs_nf["hidden_canary_leak_count"]
    img_c = p_gs_img["hidden_canary_leak_count"]
    if nf_c == 0 and img_c == 0:
        nf_heading = "Vector Outline Conversion (`-dNoOutputFonts`) Matches Full Rasterization at `0` Font-Layer Leaks"
    else:
        nf_heading = f"Outline Conversion (`-dNoOutputFonts`) vs. Full Rasterization (`{nf_c}/{leak_n}` vs. `{img_c}/{leak_n}`)"
    nf_cmp = "matching" if nf_c == img_c else "compared to"
    summary_bullets.append(
        f"- **{nf_heading}**: `gs_pdfwrite_no_output_fonts` records **`{nf_c}/{leak_n}`** leaks (`{p_gs_nf['zero_font_docs_count']}/{total_n}` zero-font vector outputs, `{p_gs_nf['base_text_searchable_count']}/{total_n}` searchable), {nf_cmp} `gs_pdfimage24` (`{img_c}/{leak_n}` leaks, `{p_gs_img['zero_font_docs_count']}/{total_n}` zero-font outputs, `{p_gs_img['base_text_searchable_count']}/{total_n}` searchable) without {render_dpi} DPI bitmap rasterization."
    )

    summary_bullets.append(
        f"- **Combined Poppler (`pdftotext` + `pdffonts`) Blind Spots**: Running both `pdftotext` and `pdffonts` still misses **`{s['original_poppler_blind_spot_count']}/{leak_n}`** raw font-layer leaks on `original`, **`{p_qpdf['poppler_blind_spot_count']}`** on `qpdf`, and **`{p_gs_def['poppler_blind_spot_count']}`** on `gs_pdfwrite_default` ({_fmt_ids(p_gs_def['poppler_blind_spot_ids'])})."
    )

    lines = [
        "# Phase 16: PDF Embedded Font Forensics — TrueType/OpenType `name` & Private SFNT Tables (`/FontFile2`), `/CIDSystemInfo`, Unreferenced `/Font` Resources, Type 3 `/CharProcs`, `/ToUnicode` CMap Spoofing & Outline-Conversion (`-dNoOutputFonts`) Hygiene Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.7 scenarios (`{leak_n}` zero-pixel stealth font-layer forensic channels + `{s['control_scenarios']}` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dNoOutputFonts`, and `gs -sDEVICE=pdfimage24` at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px) with `pdffonts`, `pdftotext`, and `pdftoppm`.",
        "",
        "## 1. Executive Summary",
        "",
        *summary_bullets,
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Stealth Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Surviving Leaks | Poppler (`pdftotext`+`pdffonts`) Blind Spots | `0`-px Stealth | Zero-Font Docs | Base Text Searchable | Visible Control |",
        "| --- | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['poppler_blind_spot_count']}` | `{p['zero_diff_stealth_count']}/{leak_n}` | `{p['zero_font_docs_count']}/{total_n}` | `{p['base_text_searchable_count']}/{total_n}` | `{'PASS' if p['visible_control_preserved'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_no_output_fonts` | `gs_pdfimage24` | Gate |",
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
            f"| `{sc['scenario_id']}` | `{sc['category']}` | `{_fmt_cell(st['original'])}` | `{_fmt_cell(st['qpdf'])}` | `{_fmt_cell(st['gs_pdfwrite_default'])}` | `{_fmt_cell(st['gs_pdfwrite_no_output_fonts'])}` | `{_fmt_cell(st['gs_pdfimage24'])}` | `{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 16 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_font_forensics_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 16 artifacts (fail-closed)",
            "python3 scripts/run_pdf_font_forensics_hygiene_study.py --check",
            "",
            "# Run Phase 16 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_font_forensics_hygiene_study.py -v",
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
_TOOL_KEYS = {"qpdf", "gs", "pdftotext", "pdftoppm", "pdffonts"}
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
    "pdffonts_count",
    "base_text_preserved",
    "visible_control_text_extracted",
    "canary_tokens_in_pdftotext",
    "canary_tokens_in_pdffonts",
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
    """Fail-closed verifier validating committed Phase 16 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 16 keys")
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
        raise ValueError("P16-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P16-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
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
            if not _is_strict_int(st["pdffonts_count"]) or st["pdffonts_count"] < 0:
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid pdffonts_count")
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
                "canary_tokens_in_pdffonts",
                "canary_tokens_in_raw_or_streams",
            ):
                if not _is_str_list(st[l_key]):
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} must be list[str]")
                if len(set(st[l_key])) != len(st[l_key]):
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} has duplicate tokens")
            if (
                st["canary_tokens_in_pdffonts"]
                or st["base_text_preserved"]
                or st["visible_control_text_extracted"]
            ) and st["pdffonts_count"] < 1:
                raise ValueError(
                    f"{spec.scenario_id}.{st_name}: pdffonts_count must be >= 1 when text or font canaries are extracted"
                )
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
                or st["canary_tokens_in_pdffonts"]
                or st["canary_tokens_in_raw_or_streams"]
            )
            if st["hidden_canary_leaked"] is not expected_leaked:
                raise ValueError(f"{spec.scenario_id}.{st_name}: hidden_canary_leaked inconsistent with canary lists")
            expected_blind = (
                expected_leaked
                and (len(st["canary_tokens_in_pdftotext"]) == 0)
                and (len(st["canary_tokens_in_pdffonts"]) == 0)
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
    parser = argparse.ArgumentParser(description="Phase 16 PDF Embedded Font Forensics Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(
            f"Verified Phase 16 PDF embedded font forensics hygiene artifacts "
            f"({report['summary']['total_scenarios']} scenarios)."
        )
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 16 gate failed.", file=sys.stderr)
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
        f"Phase 16 PDF font forensics study: "
        f"{report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_def={p['gs_pdfwrite_default']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_nofonts={p['gs_pdfwrite_no_output_fonts']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_img24={p['gs_pdfimage24']['hidden_canary_leak_count']}/{leak_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
