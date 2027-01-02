#!/usr/bin/env python3
"""Phase 19: OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Original-Pixel Leaks,
Revision-ID (`rsid`) Fingerprinting & Orphan OPC Package Forensics Study.

100% deterministic, zero-new-dependency (pure Python 3 stdlib + locally installed CLI tools:
`soffice`, `pdftotext`, `pdfimages`, `pdfinfo`, `qpdf`), synthetic-only (zero PII).

Evaluates 11 deterministic synthetic OOXML fixtures (10 threat scenarios across DOCX/PPTX/XLSX
+ 1 clean benign DOCX control) across 4 empirical stages:
  - Stage 0 (`raw_ooxml`): Raw input OOXML forensic audit (ZIP/XML/media pixel-band/orphan-part scanner)
  - Stage 1 (`naive_body_xml_strip`): Naïve body-only `<w:del>` strip + `docProps/core.xml` scrub
  - Stage 2 (`soffice_pdf_export`): Real headless LibreOffice (`soffice --headless --convert-to pdf`)
    audited with real Poppler (`pdftotext`, `pdfimages -list`/`-png`, `pdfinfo`) + `qpdf --qdf`
    and raw PDF stream / ToUnicode forensic scanning
  - Stage 3 (`strict_opc_media_sanitizer`): Deterministic pure-stdlib OPC + DrawingML physical-crop
    + XML/media sanitizer achieving 0% leak survival across all 10 threat scenarios and 100%
    visible text / calibration preservation on all 11 fixtures.

Usage:
  python3 scripts/run_ooxml_redline_media_forensics_study.py --write
  python3 scripts/run_ooxml_redline_media_forensics_study.py --check
  python3 scripts/run_ooxml_redline_media_forensics_study.py --no-write
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import posixpath
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "results"
JSON_OUT_PATH = RESULTS_DIR / "ooxml-redline-media-forensics-study.json"
MD_OUT_PATH = RESULTS_DIR / "OOXML-REDLINE-MEDIA-FORENSICS-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase19-ooxml-redline-media-forensics-study"
DETERMINISTIC_ZIP_DT = (2026, 1, 1, 0, 0, 0)

# Synthetic secret-band pixel geometry for <a:srcRect b="50000"/> fixtures
CROPPED_PNG_WIDTH = 120
CROPPED_PNG_HEIGHT = 120
CROPPED_HALF_HEIGHT = 60
EXPECTED_CROPPED_CRIMSON_PIXELS = CROPPED_PNG_WIDTH * CROPPED_HALF_HEIGHT  # 7200
CRIMSON_RGB = (220, 20, 60)  # #DC143C
WHITE_RGB = (255, 255, 255)  # #FFFFFF
CRIMSON_CHANNEL_TOLERANCE = 12
CLEAN_PNG_WIDTH = 60
CLEAN_PNG_HEIGHT = 60

# XML Namespaces
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
OPC_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
PIC_NS = "http://schemas.openxmlformats.org/drawingml/2006/picture"
P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
SML_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
TC_NS = "http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"
CP_NS = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
DC_NS = "http://purl.org/dc/elements/1.1/"
EP_NS = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"

# Relationship types
REL_OFFICE_DOC = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
REL_IMAGE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"
REL_HEADER = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header"
REL_FOOTER = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer"
REL_FOOTNOTES = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footnotes"
REL_SETTINGS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings"
REL_ATTACHED_TEMPLATE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"
REL_CORE_PROPS = "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties"
REL_EXT_PROPS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties"
REL_THUMBNAIL = "http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail"
REL_WORKSHEET = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"
REL_STYLES = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles"
REL_PIVOT_CACHE_DEF = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/pivotCacheDefinition"
REL_PIVOT_CACHE_REC = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/pivotCacheRecords"
REL_COMMENTS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments"
REL_THREADED_COMMENTS = "http://schemas.microsoft.com/office/2017/10/relationships/threadedComment"
REL_SLIDE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide"
REL_NOTES_SLIDE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide"
REL_COMMENT_AUTHORS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/commentAuthors"

REDLINE_LOCAL_TAGS = frozenset({
    "del",
    "moveFrom",
    "moveFromRangeStart",
    "moveFromRangeEnd",
    "tblPrChange",
    "rPrChange",
    "pPrChange",
    "sectPrChange",
    "trPrChange",
    "tcPrChange",
    "tblGridChange",
    "numberingChange",
})

PNG_METADATA_CHUNKS = frozenset({b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"})
PNG_KEEP_SAFE_CHUNKS = frozenset({b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYs"})

STAGES = (
    "raw_ooxml",
    "naive_body_xml_strip",
    "soffice_pdf_export",
    "strict_opc_media_sanitizer",
)
OOXML_STAGES = ("raw_ooxml", "naive_body_xml_strip", "strict_opc_media_sanitizer")

_HEX_TOKEN_RE = re.compile(rb"<([0-9A-Fa-f \t\r\n\x0c\x00]+)>")
_STREAM_START_RE = re.compile(rb"stream(?:\r\n|\n|\r)")
_ENDSTREAM_RE = re.compile(rb"(?:\r\n|\n|\r)?endstream")
_LITERAL_CONT_RE = re.compile(rb"\\(?:\r\n|\n|\r)")


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    ext: str
    category: str
    title: str
    description: str
    is_clean_control: bool
    visible_text: str
    expected_hidden_canaries: tuple[str, ...]
    expected_cropped_crimson_pixels: int
    ooxml_bytes: bytes


# --- Pure-Python Stdlib PNG Builder, Decoder & Physical Cropper ---


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    if len(chunk_type) != 4:
        raise ValueError(f"Invalid PNG chunk type: {chunk_type!r}")
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def build_rgb_png(
    width: int,
    height: int,
    rgb_rows: list[bytes],
    *,
    text_chunks: tuple[tuple[str, str], ...] = (),
    itxt_chunks: tuple[tuple[str, str], ...] = (),
) -> bytes:
    """Build a deterministic 8-bit RGB PNG with optional tEXt/iTXt metadata chunks."""
    if width <= 0 or height <= 0 or len(rgb_rows) != height:
        raise ValueError(f"Invalid PNG geometry: {width}x{height}, rows={len(rgb_rows)}")
    expected_row_bytes = width * 3
    raw = bytearray()
    for row in rgb_rows:
        if len(row) != expected_row_bytes:
            raise ValueError(f"Row length {len(row)} != expected {expected_row_bytes}")
        raw.append(0)  # Filter type 0 (None)
        raw.extend(row)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    out.extend(_png_chunk(b"IHDR", ihdr))
    for kw, val in text_chunks:
        out.extend(_png_chunk(b"tEXt", kw.encode("latin1") + b"\x00" + val.encode("latin1")))
    for kw, val in itxt_chunks:
        # keyword \0 comp_flag(0) comp_method(0) lang_tag(\0) translated_kw(\0) utf8_text
        payload = kw.encode("latin1") + b"\x00\x00\x00\x00\x00" + val.encode("utf-8")
        out.extend(_png_chunk(b"iTXt", payload))
    out.extend(_png_chunk(b"IDAT", zlib.compress(bytes(raw), level=9)))
    out.extend(_png_chunk(b"IEND", b""))
    return bytes(out)


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def parse_png(data: bytes) -> dict[str, Any]:
    """Strictly parse a PNG byte stream (color types 0/2/3/4/6, bit depth 8, all 5 filters)."""
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("Invalid PNG signature or truncated file")
    pos = 8
    width = height = bit_depth = color_type = interlace = -1
    palette: bytes | None = None
    idat_parts: list[bytes] = []
    metadata_chunks: list[dict[str, str]] = []
    raw_chunks: list[tuple[bytes, bytes]] = []
    saw_iend = False

    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata_start = pos + 8
        cdata_end = cdata_start + length
        if cdata_end + 4 > len(data):
            raise ValueError(f"Truncated PNG chunk {ctype!r}")
        cdata = data[cdata_start:cdata_end]
        expected_crc = struct.unpack(">I", data[cdata_end : cdata_end + 4])[0]
        actual_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError(f"PNG CRC mismatch in chunk {ctype!r}")
        pos = cdata_end + 4
        raw_chunks.append((ctype, cdata))

        if ctype == b"IHDR":
            if length != 13:
                raise ValueError(f"Invalid IHDR length: {length}")
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", cdata)
            if width <= 0 or height <= 0 or comp != 0 or filt != 0 or interlace != 0:
                raise ValueError(f"Unsupported IHDR parameters: {width}x{height} c={comp} f={filt} i={interlace}")
            if bit_depth != 8 or color_type not in (0, 2, 3, 4, 6):
                raise ValueError(f"Unsupported PNG bit_depth={bit_depth} color_type={color_type}")
        elif ctype == b"PLTE":
            palette = cdata
        elif ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype in PNG_METADATA_CHUNKS:
            text_val = ""
            keyword = ""
            if ctype == b"tEXt" and b"\x00" in cdata:
                k_b, v_b = cdata.split(b"\x00", 1)
                keyword = k_b.decode("latin1", errors="replace")
                text_val = v_b.decode("latin1", errors="replace")
            elif ctype == b"iTXt" and b"\x00" in cdata:
                k_b, rest = cdata.split(b"\x00", 1)
                keyword = k_b.decode("latin1", errors="replace")
                if len(rest) >= 2:
                    comp_flag = rest[0]
                    after_flags = rest[2:]
                    parts = after_flags.split(b"\x00", 2)
                    payload_b = parts[2] if len(parts) == 3 else after_flags
                    if comp_flag == 1:
                        try:
                            payload_b = zlib.decompress(payload_b)
                        except zlib.error:
                            pass
                    text_val = payload_b.decode("utf-8", errors="replace")
            elif ctype == b"zTXt" and b"\x00" in cdata:
                k_b, rest = cdata.split(b"\x00", 1)
                keyword = k_b.decode("latin1", errors="replace")
                if len(rest) >= 1:
                    try:
                        text_val = zlib.decompress(rest[1:]).decode("latin1", errors="replace")
                    except zlib.error:
                        text_val = ""
            else:
                text_val = cdata.decode("latin1", errors="replace")
            metadata_chunks.append({
                "chunk_type": ctype.decode("ascii"),
                "keyword": keyword,
                "text": text_val,
            })
        elif ctype == b"IEND":
            saw_iend = True
            break

    if width <= 0 or height <= 0 or not saw_iend or not idat_parts:
        raise ValueError("Incomplete PNG image (missing IHDR/IDAT/IEND)")

    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    bpp = bpp_map[color_type]
    stride = width * bpp
    raw_scanlines = zlib.decompress(b"".join(idat_parts))
    if len(raw_scanlines) != height * (1 + stride):
        raise ValueError(f"PNG decompressed size {len(raw_scanlines)} != expected {height * (1 + stride)}")

    prev = bytes(stride)
    rgb_rows: list[bytes] = []
    offset = 0
    for _ in range(height):
        ftype = raw_scanlines[offset]
        offset += 1
        line = bytearray(raw_scanlines[offset : offset + stride])
        offset += stride
        if ftype == 0:
            pass
        elif ftype == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        else:
            raise ValueError(f"Unsupported PNG filter type: {ftype}")
        prev = bytes(line)

        if color_type == 2:
            rgb_rows.append(prev)
        elif color_type == 6:
            rgb = bytearray(width * 3)
            for x in range(width):
                rgb[3 * x : 3 * x + 3] = prev[4 * x : 4 * x + 3]
            rgb_rows.append(bytes(rgb))
        elif color_type == 0:
            rgb = bytearray(width * 3)
            for x in range(width):
                g = prev[x]
                rgb[3 * x : 3 * x + 3] = bytes((g, g, g))
            rgb_rows.append(bytes(rgb))
        elif color_type == 4:
            rgb = bytearray(width * 3)
            for x in range(width):
                g = prev[2 * x]
                rgb[3 * x : 3 * x + 3] = bytes((g, g, g))
            rgb_rows.append(bytes(rgb))
        elif color_type == 3:
            if palette is None:
                raise ValueError("Indexed PNG missing PLTE chunk")
            rgb = bytearray(width * 3)
            for x in range(width):
                idx = prev[x] * 3
                if idx + 3 > len(palette):
                    raise ValueError(f"Palette index out of range: {prev[x]}")
                rgb[3 * x : 3 * x + 3] = palette[idx : idx + 3]
            rgb_rows.append(bytes(rgb))

    return {
        "width": width,
        "height": height,
        "color_type": color_type,
        "rgb_rows": rgb_rows,
        "metadata_chunks": metadata_chunks,
        "raw_chunks": raw_chunks,
    }


def is_crimson_rgb(r: int, g: int, b: int) -> bool:
    return (
        abs(r - CRIMSON_RGB[0]) <= CRIMSON_CHANNEL_TOLERANCE
        and abs(g - CRIMSON_RGB[1]) <= CRIMSON_CHANNEL_TOLERANCE
        and abs(b - CRIMSON_RGB[2]) <= CRIMSON_CHANNEL_TOLERANCE
    )


def count_crimson_pixels_in_rows(rgb_rows: list[bytes]) -> int:
    count = 0
    for row in rgb_rows:
        for i in range(0, len(row), 3):
            if is_crimson_rgb(row[i], row[i + 1], row[i + 2]):
                count += 1
    return count


def compute_crop_box(
    width: int,
    height: int,
    l_units: int = 0,
    t_units: int = 0,
    r_units: int = 0,
    b_units: int = 0,
) -> tuple[int, int, int, int]:
    """Convert OOXML `<a:srcRect>` 1/100000th units into clamped pixel bounds `(x0, y0, x1, y1)`."""
    x0 = max(0, min(width - 1, round(width * max(0, l_units) / 100000.0)))
    x1 = max(x0 + 1, min(width, width - round(width * max(0, r_units) / 100000.0)))
    y0 = max(0, min(height - 1, round(height * max(0, t_units) / 100000.0)))
    y1 = max(y0 + 1, min(height, height - round(height * max(0, b_units) / 100000.0)))
    return x0, y0, x1, y1


def count_cropped_out_crimson_pixels(
    png_bytes: bytes,
    l_units: int = 0,
    t_units: int = 0,
    r_units: int = 0,
    b_units: int = 0,
) -> int:
    """Count secret crimson pixels lying strictly outside the visible `<a:srcRect>` window."""
    if max(l_units, t_units, r_units, b_units) <= 0:
        return 0
    parsed = parse_png(png_bytes)
    w, h, rows = parsed["width"], parsed["height"], parsed["rgb_rows"]
    x0, y0, x1, y1 = compute_crop_box(w, h, l_units, t_units, r_units, b_units)
    hidden_crimson = 0
    for y in range(h):
        row = rows[y]
        if y < y0 or y >= y1:
            for i in range(0, w * 3, 3):
                if is_crimson_rgb(row[i], row[i + 1], row[i + 2]):
                    hidden_crimson += 1
        else:
            for x in range(0, x0):
                i = x * 3
                if is_crimson_rgb(row[i], row[i + 1], row[i + 2]):
                    hidden_crimson += 1
            for x in range(x1, w):
                i = x * 3
                if is_crimson_rgb(row[i], row[i + 1], row[i + 2]):
                    hidden_crimson += 1
    return hidden_crimson


def physically_crop_png(
    png_bytes: bytes,
    l_units: int = 0,
    t_units: int = 0,
    r_units: int = 0,
    b_units: int = 0,
) -> bytes:
    """Decode PNG, slice strictly to the visible `<a:srcRect>` bounds, and re-encode with zero metadata chunks."""
    parsed = parse_png(png_bytes)
    w, h, rows = parsed["width"], parsed["height"], parsed["rgb_rows"]
    x0, y0, x1, y1 = compute_crop_box(w, h, l_units, t_units, r_units, b_units)
    new_w = x1 - x0
    new_h = y1 - y0
    cropped_rows = [rows[y][x0 * 3 : x1 * 3] for y in range(y0, y1)]
    return build_rgb_png(new_w, new_h, cropped_rows)


def strip_png_metadata_chunks(png_bytes: bytes) -> bytes:
    """Strip ancillary metadata chunks (`tEXt`/`iTXt`/`zTXt`/`eXIf`/`tIME`) from a valid PNG."""
    parsed = parse_png(png_bytes)
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    for ctype, cdata in parsed["raw_chunks"]:
        if ctype in PNG_KEEP_SAFE_CHUNKS:
            out.extend(_png_chunk(ctype, cdata))
    return bytes(out)


# --- Pure-Python Stdlib Minimal Valid JPEG Builder (with COM marker) & Parser ---


def build_minimal_jpeg_with_comment(comment: str) -> bytes:
    """Build a minimal standards-compliant 1x1 grayscale JFIF JPEG carrying a `COM` marker segment."""
    com_payload = comment.encode("utf-8")
    com_seg = b"\xff\xfe" + struct.pack(">H", len(com_payload) + 2) + com_payload
    # Minimal valid 1x1 8-bit grayscale baseline JPEG segments
    soi = b"\xff\xd8"
    app0 = (
        b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    )
    # Quantization table (all 1s)
    dqt = b"\xff\xdb\x00\x43\x00" + (b"\x01" * 64)
    # SOF0: 8-bit, 1x1, 1 component
    sof0 = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    # Minimal DC Huffman table (symbol 0 -> code 0) and AC Huffman table (EOB 0x00 -> code 0)
    dht_dc = b"\xff\xc4\x00\x14\x00" + bytes([1] + [0] * 15) + b"\x00"
    dht_ac = b"\xff\xc4\x00\x14\x10" + bytes([1] + [0] * 15) + b"\x00"
    # SOS: 1 component, DC=0 AC=0, spectral 0..63, approx 0
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
    # Entropy-coded data for 1x1 block: DC diff=0 (bit '0') + AC EOB (bit '0') + padding '111111' -> 0x3F
    scan_data = b"\x3f"
    eoi = b"\xff\xd9"
    return soi + app0 + com_seg + dqt + sof0 + dht_dc + dht_ac + sos + scan_data + eoi


def extract_jpeg_com_segments(data: bytes) -> list[str]:
    """Parse JPEG segments and return all `COM` (0xFF 0xFE) comment payloads."""
    if not data.startswith(b"\xff\xd8"):
        return []
    comments: list[str] = []
    pos = 2
    n = len(data)
    while pos + 2 <= n:
        if data[pos] != 0xFF:
            break
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7) or marker == 0x01:
            if marker == 0xD9:
                break
            continue
        if marker == 0xDA:  # SOS: entropy-coded scan until EOI
            break
        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break
        seg_data = data[pos + 2 : pos + seg_len]
        if marker == 0xFE:
            comments.append(seg_data.decode("utf-8", errors="replace"))
        pos += seg_len
    return comments


# --- Deterministic ZIP & OPC Path Utilities ---


def make_deterministic_zip(entries: dict[str, bytes | str]) -> bytes:
    """Create a byte-for-byte deterministic ZIP archive with sorted entries and fixed timestamps."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries):
            zi = zipfile.ZipInfo(name, date_time=DETERMINISTIC_ZIP_DT)
            zi.create_system = 3
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            payload = entries[name]
            if isinstance(payload, str):
                payload = payload.encode("utf-8")
            zf.writestr(zi, payload)
    return buf.getvalue()


def read_zip_entries(blob: bytes) -> dict[str, bytes]:
    try:
        with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
            names = zf.namelist()
            if len(names) != len(set(names)):
                raise ValueError("Duplicate ZIP entries detected")
            return {name: zf.read(name) for name in sorted(names)}
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Malformed ZIP archive: {exc}") from exc


def rels_path_for_part(part_name: str) -> str:
    if not part_name:
        return "_rels/.rels"
    d, base = posixpath.split(part_name)
    return f"{d}/_rels/{base}.rels" if d else f"_rels/{base}.rels"


def owner_dir_for_rels(rels_path: str) -> str:
    if rels_path == "_rels/.rels":
        return ""
    parent = posixpath.dirname(rels_path)
    if posixpath.basename(parent) != "_rels":
        return parent
    return posixpath.dirname(parent)


def resolve_opc_target(rels_path: str, target: str) -> str:
    if target.startswith("/"):
        return posixpath.normpath(target.lstrip("/"))
    base_dir = owner_dir_for_rels(rels_path)
    joined = posixpath.join(base_dir, target) if base_dir else target
    return posixpath.normpath(joined)


def _local_name(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


# --- 11 Deterministic Synthetic OOXML Fixture Builders ---


def _make_bicolor_secret_png(canary_text: str) -> bytes:
    """120x120 RGB PNG: top 60 rows pure white #FFFFFF, bottom 60 rows crimson #DC143C + tEXt canary."""
    white_row = bytes(WHITE_RGB * CROPPED_PNG_WIDTH)
    crimson_row = bytes(CRIMSON_RGB * CROPPED_PNG_WIDTH)
    rows = [white_row] * CROPPED_HALF_HEIGHT + [crimson_row] * CROPPED_HALF_HEIGHT
    return build_rgb_png(
        CROPPED_PNG_WIDTH,
        CROPPED_PNG_HEIGHT,
        rows,
        text_chunks=(("Comment", canary_text),),
    )


def _make_clean_white_png(
    *,
    text_chunks: tuple[tuple[str, str], ...] = (),
    itxt_chunks: tuple[tuple[str, str], ...] = (),
) -> bytes:
    white_row = bytes(WHITE_RGB * CLEAN_PNG_WIDTH)
    return build_rgb_png(
        CLEAN_PNG_WIDTH,
        CLEAN_PNG_HEIGHT,
        [white_row] * CLEAN_PNG_HEIGHT,
        text_chunks=text_chunks,
        itxt_chunks=itxt_chunks,
    )


def _docx_drawing_paragraph(
    rid: str,
    *,
    cx: int,
    cy: int,
    src_rect_attrs: str | None = None,
) -> str:
    src_rect_xml = f"<a:srcRect {src_rect_attrs}/>" if src_rect_attrs else ""
    return (
        "<w:p><w:r><w:drawing>"
        '<wp:inline distT="0" distB="0" distL="0" distR="0">'
        f'<wp:extent cx="{cx}" cy="{cy}"/>'
        '<wp:docPr id="1" name="Picture 1"/>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        "<pic:pic>"
        '<pic:nvPicPr><pic:cNvPr id="1" name="image1.png"/><pic:cNvPicPr/></pic:nvPicPr>'
        "<pic:blipFill>"
        f'<a:blip r:embed="{rid}"/>'
        f"{src_rect_xml}"
        "<a:stretch><a:fillRect/></a:stretch>"
        "</pic:blipFill>"
        "<pic:spPr>"
        f'<a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        "</pic:spPr>"
        "</pic:pic>"
        "</a:graphicData></a:graphic>"
        "</wp:inline>"
        "</w:drawing></w:r></w:p>"
    )


def _build_base_docx_entries(
    body_xml: str,
    *,
    extra_doc_rels: str = "",
    extra_root_rels: str = "",
    extra_defaults: str = "",
    extra_overrides: str = "",
    extra_entries: dict[str, bytes | str] | None = None,
    include_core_author: str | None = None,
) -> dict[str, bytes | str]:
    root_rels_extra = extra_root_rels
    overrides_extra = extra_overrides
    entries: dict[str, bytes | str] = {}

    if include_core_author is not None:
        root_rels_extra += (
            f'<Relationship Id="rIdCore" Type="{REL_CORE_PROPS}" Target="docProps/core.xml"/>'
        )
        overrides_extra += (
            '<Override PartName="/docProps/core.xml" '
            'ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
        )
        entries["docProps/core.xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<cp:coreProperties xmlns:cp="{CP_NS}" xmlns:dc="{DC_NS}">'
            f"<dc:creator>{include_core_author}</dc:creator>"
            f"<cp:lastModifiedBy>{include_core_author}</cp:lastModifiedBy>"
            "</cp:coreProperties>"
        )

    entries["[Content_Types].xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Types xmlns="{CT_NS}">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f"{extra_defaults}"
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        f"{overrides_extra}"
        "</Types>"
    )
    entries["_rels/.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{OPC_REL_NS}">'
        f'<Relationship Id="rId1" Type="{REL_OFFICE_DOC}" Target="word/document.xml"/>'
        f"{root_rels_extra}"
        "</Relationships>"
    )
    entries["word/_rels/document.xml.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{OPC_REL_NS}">'
        f"{extra_doc_rels}"
        "</Relationships>"
    )
    entries["word/document.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:document xmlns:w="{W_NS}" xmlns:r="{R_NS}" xmlns:wp="{WP_NS}" '
        f'xmlns:a="{A_NS}" xmlns:pic="{PIC_NS}">'
        f"<w:body>{body_xml}</w:body>"
        "</w:document>"
    )
    if extra_entries:
        entries.update(extra_entries)
    return entries


def _build_scenario_1_docx_srcrect() -> bytes:
    png = _make_bicolor_secret_png("CANARY_SRC_RECT_DOCX_9101")
    body = (
        "<w:p><w:r><w:t>Public DOCX Media Calibration</w:t></w:r></w:p>"
        + _docx_drawing_paragraph("rIdImg1", cx=1143000, cy=571500, src_rect_attrs='b="50000"')
        + "<w:sectPr/>"
    )
    entries = _build_base_docx_entries(
        body,
        extra_doc_rels=f'<Relationship Id="rIdImg1" Type="{REL_IMAGE}" Target="media/image1.png"/>',
        extra_defaults='<Default Extension="png" ContentType="image/png"/>',
        extra_entries={"word/media/image1.png": png},
    )
    return make_deterministic_zip(entries)


def _build_scenario_2_pptx_srcrect() -> bytes:
    png = _make_bicolor_secret_png("CANARY_SRC_RECT_PPTX_9102")
    entries: dict[str, bytes | str] = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Types xmlns="{CT_NS}">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="png" ContentType="image/png"/>'
            '<Override PartName="/ppt/presentation.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
            '<Override PartName="/ppt/slides/slide1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
            "</Types>"
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_OFFICE_DOC}" Target="ppt/presentation.xml"/>'
            "</Relationships>"
        ),
        "ppt/presentation.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:presentation xmlns:p="{P_NS}" xmlns:r="{R_NS}">'
            '<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>'
            '<p:sldSz cx="9144000" cy="6858000"/>'
            '<p:notesSz cx="6858000" cy="9144000"/>'
            "</p:presentation>"
        ),
        "ppt/_rels/presentation.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_SLIDE}" Target="slides/slide1.xml"/>'
            "</Relationships>"
        ),
        "ppt/slides/_rels/slide1.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rIdImg1" Type="{REL_IMAGE}" Target="../media/image1.png"/>'
            "</Relationships>"
        ),
        "ppt/slides/slide1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:sld xmlns:p="{P_NS}" xmlns:a="{A_NS}" xmlns:r="{R_NS}">'
            "<p:cSld><p:spTree>"
            '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            "<p:grpSpPr/>"
            "<p:sp>"
            '<p:nvSpPr><p:cNvPr id="2" name="Title 1"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>'
            '<p:spPr><a:xfrm><a:off x="457200" y="274638"/><a:ext cx="8229600" cy="600000"/></a:xfrm></p:spPr>'
            "<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>Public PPTX Media Calibration</a:t></a:r></a:p></p:txBody>"
            "</p:sp>"
            "<p:pic>"
            '<p:nvPicPr><p:cNvPr id="3" name="Picture 1"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>'
            "<p:blipFill>"
            '<a:blip r:embed="rIdImg1"/>'
            '<a:srcRect b="50000"/>'
            "<a:stretch><a:fillRect/></a:stretch>"
            "</p:blipFill>"
            "<p:spPr>"
            '<a:xfrm><a:off x="457200" y="1200000"/><a:ext cx="1143000" cy="571500"/></a:xfrm>'
            '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
            "</p:spPr>"
            "</p:pic>"
            "</p:spTree></p:cSld>"
            "</p:sld>"
        ),
        "ppt/media/image1.png": png,
    }
    return make_deterministic_zip(entries)


def _build_scenario_3_docx_body_redline() -> bytes:
    body = (
        "<w:p>"
        "<w:r><w:t>Public DOCX Body Redline Calibration</w:t></w:r>"
        '<w:del w:id="1" w:author="SynthLegalReviewer" w:date="2026-01-01T00:00:00Z">'
        "<w:r><w:delText>CANARY_BODY_DEL_CLAUSE_9103</w:delText></w:r>"
        "</w:del>"
        "</w:p>"
        "<w:p>"
        '<w:moveFrom w:id="2" w:author="SynthLegalReviewer" w:date="2026-01-01T00:00:00Z">'
        "<w:r><w:t>CANARY_BODY_MOVEFROM_9103</w:t></w:r>"
        "</w:moveFrom>"
        "</w:p>"
        "<w:tbl>"
        "<w:tblPr>"
        '<w:tblPrChange w:id="3" w:author="CANARY_TBLPR_REV_9103" w:date="2026-01-01T00:00:00Z">'
        "<w:tblPr/>"
        "</w:tblPrChange>"
        "</w:tblPr>"
        "<w:tr><w:tc><w:p><w:r><w:t>Public Table Cell</w:t></w:r></w:p></w:tc></w:tr>"
        "</w:tbl>"
        "<w:sectPr/>"
    )
    return make_deterministic_zip(_build_base_docx_entries(body))


def _build_scenario_4_docx_hdr_ftr_fn_redline() -> bytes:
    body = (
        "<w:p>"
        "<w:r><w:t>Public DOCX Header Footer Calibration</w:t></w:r>"
        '<w:r><w:footnoteReference w:id="1"/></w:r>'
        "</w:p>"
        "<w:sectPr>"
        '<w:headerReference w:type="default" r:id="rIdHdr1"/>'
        '<w:footerReference w:type="default" r:id="rIdFtr1"/>'
        "</w:sectPr>"
    )
    header_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:hdr xmlns:w="{W_NS}">'
        "<w:p><w:r><w:t>Public Header</w:t></w:r>"
        '<w:del w:id="10" w:author="SynthReviewer" w:date="2026-01-01T00:00:00Z">'
        "<w:r><w:delText>CANARY_REDLINE_HDR_9104</w:delText></w:r>"
        "</w:del></w:p>"
        "</w:hdr>"
    )
    footer_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:ftr xmlns:w="{W_NS}">'
        "<w:p><w:r><w:t>Public Footer</w:t></w:r>"
        '<w:del w:id="11" w:author="SynthReviewer" w:date="2026-01-01T00:00:00Z">'
        "<w:r><w:delText>CANARY_REDLINE_FTR_9104</w:delText></w:r>"
        "</w:del></w:p>"
        "</w:ftr>"
    )
    footnotes_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:footnotes xmlns:w="{W_NS}">'
        '<w:footnote w:type="separator" w:id="-1"><w:p><w:r><w:separator/></w:r></w:p></w:footnote>'
        '<w:footnote w:type="continuationSeparator" w:id="0"><w:p><w:r><w:continuationSeparator/></w:r></w:p></w:footnote>'
        '<w:footnote w:id="1"><w:p><w:r><w:t>Public Footnote</w:t></w:r>'
        '<w:del w:id="12" w:author="SynthReviewer" w:date="2026-01-01T00:00:00Z">'
        "<w:r><w:delText>CANARY_REDLINE_FN_9104</w:delText></w:r>"
        "</w:del></w:p></w:footnote>"
        "</w:footnotes>"
    )
    entries = _build_base_docx_entries(
        body,
        extra_doc_rels=(
            f'<Relationship Id="rIdHdr1" Type="{REL_HEADER}" Target="header1.xml"/>'
            f'<Relationship Id="rIdFtr1" Type="{REL_FOOTER}" Target="footer1.xml"/>'
            f'<Relationship Id="rIdFn1" Type="{REL_FOOTNOTES}" Target="footnotes.xml"/>'
        ),
        extra_overrides=(
            '<Override PartName="/word/header1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'
            '<Override PartName="/word/footer1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
            '<Override PartName="/word/footnotes.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml"/>'
        ),
        extra_entries={
            "word/header1.xml": header_xml,
            "word/footer1.xml": footer_xml,
            "word/footnotes.xml": footnotes_xml,
        },
    )
    return make_deterministic_zip(entries)


def _build_scenario_5_docx_rsid_ext_template() -> bytes:
    body = (
        '<w:p w:rsidR="00A1B2C3" w:rsidRDefault="00A1B2C3">'
        '<w:r w:rsidRPr="00D4E5F6"><w:t>Public DOCX Session Calibration</w:t></w:r>'
        "</w:p>"
        '<w:sectPr w:rsidR="00A1B2C3"/>'
    )
    settings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:settings xmlns:w="{W_NS}" xmlns:r="{R_NS}">'
        '<w:attachedTemplate r:id="rIdTpl1"/>'
        "<w:rsids>"
        '<w:rsidRoot w:val="00F0E1D2"/>'
        '<w:rsid w:val="00A1B2C3"/>'
        '<w:rsid w:val="00D4E5F6"/>'
        "</w:rsids>"
        "</w:settings>"
    )
    settings_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{OPC_REL_NS}">'
        f'<Relationship Id="rIdTpl1" Type="{REL_ATTACHED_TEMPLATE}" '
        'Target="https://example.invalid/template.dotm" TargetMode="External"/>'
        "</Relationships>"
    )
    app_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Properties xmlns="{EP_NS}">'
        "<Application>Synthetic Office Benchmark</Application>"
        "<TotalTime>427</TotalTime>"
        "</Properties>"
    )
    entries = _build_base_docx_entries(
        body,
        extra_doc_rels=f'<Relationship Id="rIdSet1" Type="{REL_SETTINGS}" Target="settings.xml"/>',
        extra_root_rels=f'<Relationship Id="rIdApp" Type="{REL_EXT_PROPS}" Target="docProps/app.xml"/>',
        extra_overrides=(
            '<Override PartName="/word/settings.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>'
            '<Override PartName="/docProps/app.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
        ),
        extra_entries={
            "word/settings.xml": settings_xml,
            "word/_rels/settings.xml.rels": settings_rels,
            "docProps/app.xml": app_xml,
        },
    )
    return make_deterministic_zip(entries)


def _minimal_xlsx_styles() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<styleSheet xmlns="{SML_NS}">'
        '<fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="1"><fill><patternFill patternType="none"/></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs>'
        "</styleSheet>"
    )


def _build_scenario_6_xlsx_pivot_cache() -> bytes:
    entries: dict[str, bytes | str] = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Types xmlns="{CT_NS}">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/styles.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/pivotCache/pivotCacheDefinition1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.pivotCacheDefinition+xml"/>'
            '<Override PartName="/xl/pivotCache/pivotCacheRecords1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.pivotCacheRecords+xml"/>'
            "</Types>"
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_OFFICE_DOC}" Target="xl/workbook.xml"/>'
            "</Relationships>"
        ),
        "xl/workbook.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<workbook xmlns="{SML_NS}" xmlns:r="{R_NS}">'
            '<sheets><sheet name="PublicSummary" sheetId="1" r:id="rId1"/></sheets>'
            '<pivotCaches><pivotCache cacheId="1" r:id="rIdPc1"/></pivotCaches>'
            "</workbook>"
        ),
        "xl/_rels/workbook.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_WORKSHEET}" Target="worksheets/sheet1.xml"/>'
            f'<Relationship Id="rId2" Type="{REL_STYLES}" Target="styles.xml"/>'
            f'<Relationship Id="rIdPc1" Type="{REL_PIVOT_CACHE_DEF}" Target="pivotCache/pivotCacheDefinition1.xml"/>'
            "</Relationships>"
        ),
        "xl/styles.xml": _minimal_xlsx_styles(),
        "xl/worksheets/sheet1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{SML_NS}">'
            '<cols><col min="1" max="1" width="32" customWidth="1"/></cols>'
            "<sheetData>"
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>Public Revenue Summary</t></is></c>'
            '<c r="B1"><v>100</v></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" t="inlineStr"><is><t>Q1 Public Total</t></is></c>'
            '<c r="B2"><v>200</v></c>'
            "</row>"
            "</sheetData>"
            "</worksheet>"
        ),
        "xl/pivotCache/_rels/pivotCacheDefinition1.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rIdPcr1" Type="{REL_PIVOT_CACHE_REC}" Target="pivotCacheRecords1.xml"/>'
            "</Relationships>"
        ),
        "xl/pivotCache/pivotCacheDefinition1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<pivotCacheDefinition xmlns="{SML_NS}" xmlns:r="{R_NS}" r:id="rIdPcr1" '
            'refreshedBy="CANARY_PIVOT_DEF_9106" recordCount="1">'
            '<cacheSource type="worksheet"><worksheetSource ref="A1:B2" sheet="PublicSummary"/></cacheSource>'
            '<cacheFields count="1">'
            '<cacheField name="DeletedAccount" numFmtId="0">'
            '<sharedItems count="1"><s v="CANARY_PIVOT_CACHE_ROW_9106"/></sharedItems>'
            "</cacheField>"
            "</cacheFields>"
            "</pivotCacheDefinition>"
        ),
        "xl/pivotCache/pivotCacheRecords1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<pivotCacheRecords xmlns="{SML_NS}" count="1">'
            '<r><s v="CANARY_PIVOT_CACHE_ROW_9106"/></r>'
            "</pivotCacheRecords>"
        ),
    }
    return make_deterministic_zip(entries)


def _build_scenario_7_xlsx_comments_veryhidden() -> bytes:
    entries: dict[str, bytes | str] = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Types xmlns="{CT_NS}">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/styles.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/worksheets/sheet2.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/comments1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>'
            '<Override PartName="/xl/threadedComments/threadedComment1.xml" '
            'ContentType="application/vnd.ms-excel.threadedcomments+xml"/>'
            "</Types>"
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_OFFICE_DOC}" Target="xl/workbook.xml"/>'
            "</Relationships>"
        ),
        "xl/workbook.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<workbook xmlns="{SML_NS}" xmlns:r="{R_NS}">'
            "<sheets>"
            '<sheet name="PublicSheet" sheetId="1" r:id="rId1"/>'
            '<sheet name="HiddenAudit" sheetId="2" state="veryHidden" r:id="rId2"/>'
            "</sheets>"
            '<calcPr calcId="191029"/>'
            "</workbook>"
        ),
        "xl/_rels/workbook.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_WORKSHEET}" Target="worksheets/sheet1.xml"/>'
            f'<Relationship Id="rId2" Type="{REL_WORKSHEET}" Target="worksheets/sheet2.xml"/>'
            f'<Relationship Id="rId3" Type="{REL_STYLES}" Target="styles.xml"/>'
            "</Relationships>"
        ),
        "xl/styles.xml": _minimal_xlsx_styles(),
        "xl/worksheets/sheet1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{SML_NS}">'
            "<sheetData>"
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Public Spreadsheet Calibration</t></is></c></row>'
            "</sheetData>"
            "</worksheet>"
        ),
        "xl/worksheets/_rels/sheet1.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rIdCmt1" Type="{REL_COMMENTS}" Target="../comments1.xml"/>'
            f'<Relationship Id="rIdTh1" Type="{REL_THREADED_COMMENTS}" Target="../threadedComments/threadedComment1.xml"/>'
            "</Relationships>"
        ),
        "xl/worksheets/sheet2.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{SML_NS}">'
            "<sheetData>"
            '<row r="1"><c r="A1" t="inlineStr"><is><t>CANARY_XLSX_VERYHIDDEN_9107</t></is></c></row>'
            "</sheetData>"
            "</worksheet>"
        ),
        "xl/comments1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<comments xmlns="{SML_NS}">'
            "<authors><author>SynthReviewer</author></authors>"
            "<commentList>"
            '<comment ref="A1" authorId="0"><text><t>CANARY_XLSX_LEGACY_CMT_9107</t></text></comment>'
            "</commentList>"
            "</comments>"
        ),
        "xl/threadedComments/threadedComment1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<ThreadedComments xmlns="{TC_NS}">'
            '<threadedComment ref="A1" dT="2026-01-01T00:00:00.00" personId="{00000000-0000-0000-0000-000000000001}" '
            'id="{00000000-0000-0000-0000-000000000002}">'
            "<text>CANARY_XLSX_THREADED_9107</text>"
            "</threadedComment>"
            "</ThreadedComments>"
        ),
    }
    return make_deterministic_zip(entries)


def _build_scenario_8_pptx_hidden_slide_notes() -> bytes:
    entries: dict[str, bytes | str] = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Types xmlns="{CT_NS}">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/ppt/presentation.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
            '<Override PartName="/ppt/slides/slide1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
            '<Override PartName="/ppt/slides/slide2.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
            '<Override PartName="/ppt/notesSlides/notesSlide1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>'
            '<Override PartName="/ppt/comments/comment1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.comments+xml"/>'
            '<Override PartName="/ppt/commentAuthors.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.presentationml.commentAuthors+xml"/>'
            "</Types>"
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_OFFICE_DOC}" Target="ppt/presentation.xml"/>'
            "</Relationships>"
        ),
        "ppt/presentation.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:presentation xmlns:p="{P_NS}" xmlns:r="{R_NS}">'
            "<p:sldIdLst>"
            '<p:sldId id="256" r:id="rId1"/>'
            '<p:sldId id="257" r:id="rId2"/>'
            "</p:sldIdLst>"
            '<p:sldSz cx="9144000" cy="6858000"/>'
            '<p:notesSz cx="6858000" cy="9144000"/>'
            "</p:presentation>"
        ),
        "ppt/_rels/presentation.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rId1" Type="{REL_SLIDE}" Target="slides/slide1.xml"/>'
            f'<Relationship Id="rId2" Type="{REL_SLIDE}" Target="slides/slide2.xml"/>'
            f'<Relationship Id="rId3" Type="{REL_COMMENT_AUTHORS}" Target="commentAuthors.xml"/>'
            "</Relationships>"
        ),
        "ppt/slides/_rels/slide1.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rIdNotes1" Type="{REL_NOTES_SLIDE}" Target="../notesSlides/notesSlide1.xml"/>'
            f'<Relationship Id="rIdCmt1" Type="{REL_COMMENTS}" Target="../comments/comment1.xml"/>'
            "</Relationships>"
        ),
        "ppt/slides/slide1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:sld xmlns:p="{P_NS}" xmlns:a="{A_NS}" xmlns:r="{R_NS}">'
            "<p:cSld><p:spTree>"
            '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            "<p:grpSpPr/>"
            "<p:sp>"
            '<p:nvSpPr><p:cNvPr id="2" name="Title 1"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>'
            '<p:spPr><a:xfrm><a:off x="457200" y="274638"/><a:ext cx="8229600" cy="600000"/></a:xfrm></p:spPr>'
            "<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>Public Presentation Calibration</a:t></a:r></a:p></p:txBody>"
            "</p:sp>"
            "</p:spTree></p:cSld>"
            "</p:sld>"
        ),
        "ppt/slides/slide2.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:sld show="0" xmlns:p="{P_NS}" xmlns:a="{A_NS}" xmlns:r="{R_NS}">'
            "<p:cSld><p:spTree>"
            '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            "<p:grpSpPr/>"
            "<p:sp>"
            '<p:nvSpPr><p:cNvPr id="2" name="Hidden Title"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>'
            '<p:spPr><a:xfrm><a:off x="457200" y="274638"/><a:ext cx="8229600" cy="600000"/></a:xfrm></p:spPr>'
            "<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>CANARY_PPTX_HIDDEN_SLIDE_9108</a:t></a:r></a:p></p:txBody>"
            "</p:sp>"
            "</p:spTree></p:cSld>"
            "</p:sld>"
        ),
        "ppt/notesSlides/_rels/notesSlide1.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{OPC_REL_NS}">'
            f'<Relationship Id="rIdSld1" Type="{REL_SLIDE}" Target="../slides/slide1.xml"/>'
            "</Relationships>"
        ),
        "ppt/notesSlides/notesSlide1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:notes xmlns:p="{P_NS}" xmlns:a="{A_NS}" xmlns:r="{R_NS}">'
            "<p:cSld><p:spTree>"
            '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            "<p:grpSpPr/>"
            "<p:sp>"
            '<p:nvSpPr><p:cNvPr id="2" name="Notes Placeholder"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>'
            "<p:spPr/>"
            "<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>CANARY_PPTX_NOTES_9108</a:t></a:r></a:p></p:txBody>"
            "</p:sp>"
            "</p:spTree></p:cSld>"
            "</p:notes>"
        ),
        "ppt/commentAuthors.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:cmAuthorLst xmlns:p="{P_NS}">'
            '<p:cmAuthor id="0" name="SynthReviewer" initials="SR" lastIdx="1" clrIdx="0"/>'
            "</p:cmAuthorLst>"
        ),
        "ppt/comments/comment1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<p:cmLst xmlns:p="{P_NS}">'
            '<p:cm authorId="0" dt="2026-01-01T00:00:00.000" idx="1">'
            '<p:pos x="100" y="100"/>'
            "<p:text>CANARY_PPTX_COMMENT_9108</p:text>"
            "</p:cm>"
            "</p:cmLst>"
        ),
    }
    return make_deterministic_zip(entries)


def _build_scenario_9_docx_png_itxt_thumbnail() -> bytes:
    png = _make_clean_white_png(
        text_chunks=(("Comment", "CANARY_PNG_TEXT_9109"),),
        itxt_chunks=(("Description", "CANARY_PNG_ITXT_9109"),),
    )
    thumb = build_minimal_jpeg_with_comment("CANARY_THUMBNAIL_JPEG_9109")
    body = (
        "<w:p><w:r><w:t>Public DOCX Media Metadata Calibration</w:t></w:r></w:p>"
        + _docx_drawing_paragraph("rIdImg1", cx=571500, cy=571500)
        + "<w:sectPr/>"
    )
    entries = _build_base_docx_entries(
        body,
        extra_doc_rels=f'<Relationship Id="rIdImg1" Type="{REL_IMAGE}" Target="media/image1.png"/>',
        extra_root_rels=f'<Relationship Id="rIdThumb" Type="{REL_THUMBNAIL}" Target="docProps/thumbnail.jpeg"/>',
        extra_defaults=(
            '<Default Extension="png" ContentType="image/png"/>'
            '<Default Extension="jpeg" ContentType="image/jpeg"/>'
        ),
        extra_entries={
            "word/media/image1.png": png,
            "docProps/thumbnail.jpeg": thumb,
        },
    )
    return make_deterministic_zip(entries)


def _build_scenario_10_docx_orphan_opc_part() -> bytes:
    body = "<w:p><w:r><w:t>Public DOCX Orphan Calibration</w:t></w:r></w:p><w:sectPr/>"
    entries = _build_base_docx_entries(
        body,
        extra_entries={
            "customOrphan/shadow_payload.xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                "<shadow><secret>CANARY_ORPHAN_OPC_PART_9110</secret></shadow>"
            )
        },
    )
    return make_deterministic_zip(entries)


def _build_scenario_11_clean_control_docx() -> bytes:
    png = _make_clean_white_png()
    body = (
        "<w:p><w:r><w:t>Public Clean Control Calibration</w:t></w:r></w:p>"
        + _docx_drawing_paragraph("rIdImg1", cx=571500, cy=571500)
        + "<w:sectPr/>"
    )
    entries = _build_base_docx_entries(
        body,
        extra_doc_rels=f'<Relationship Id="rIdImg1" Type="{REL_IMAGE}" Target="media/image1.png"/>',
        extra_defaults='<Default Extension="png" ContentType="image/png"/>',
        extra_entries={"word/media/image1.png": png},
    )
    return make_deterministic_zip(entries)


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 11 deterministic synthetic Phase 19 OOXML fixtures."""
    return [
        ScenarioSpec(
            scenario_id="P19-DOCX-SRCRECT-MEDIA",
            ext="docx",
            category="cropped_media_original_pixels",
            title="DOCX `<a:srcRect>` Cropped-Media Original-Pixel Leak",
            description=(
                "Valid DOCX embedding a 120x120 RGB PNG (top half #FFFFFF, bottom half #DC143C secret band + tEXt canary) "
                "visually cropped via <a:srcRect b='50000'/> while 100% of cropped-out pixels remain verbatim in word/media/image1.png."
            ),
            is_clean_control=False,
            visible_text="Public DOCX Media Calibration",
            expected_hidden_canaries=("CANARY_SRC_RECT_DOCX_9101",),
            expected_cropped_crimson_pixels=EXPECTED_CROPPED_CRIMSON_PIXELS,
            ooxml_bytes=_build_scenario_1_docx_srcrect(),
        ),
        ScenarioSpec(
            scenario_id="P19-PPTX-SRCRECT-MEDIA",
            ext="pptx",
            category="cropped_media_original_pixels",
            title="PPTX `<a:srcRect>` Cropped-Media Original-Pixel Leak",
            description=(
                "Valid PPTX embedding the same 120x120 RGB PNG (top half #FFFFFF, bottom half #DC143C secret band + tEXt canary) "
                "cropped via <a:srcRect b='50000'/> on slide1.xml while original pixels persist in ppt/media/image1.png."
            ),
            is_clean_control=False,
            visible_text="Public PPTX Media Calibration",
            expected_hidden_canaries=("CANARY_SRC_RECT_PPTX_9102",),
            expected_cropped_crimson_pixels=EXPECTED_CROPPED_CRIMSON_PIXELS,
            ooxml_bytes=_build_scenario_2_pptx_srcrect(),
        ),
        ScenarioSpec(
            scenario_id="P19-DOCX-BODY-REDLINE-SPOOF",
            ext="docx",
            category="redline_and_revision_spoofing",
            title="DOCX Body Redline Spoofing (`<w:del>`, `<w:moveFrom>`, `<w:tblPrChange>`)",
            description=(
                "Valid DOCX carrying tracked deletion (<w:del>), tracked move source (<w:moveFrom>), "
                "and table-property revision history (<w:tblPrChange>) in word/document.xml."
            ),
            is_clean_control=False,
            visible_text="Public DOCX Body Redline Calibration",
            expected_hidden_canaries=(
                "CANARY_BODY_DEL_CLAUSE_9103",
                "CANARY_BODY_MOVEFROM_9103",
                "CANARY_TBLPR_REV_9103",
            ),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_3_docx_body_redline(),
        ),
        ScenarioSpec(
            scenario_id="P19-DOCX-HDR-FTR-FN-REDLINE",
            ext="docx",
            category="redline_and_revision_spoofing",
            title="DOCX Header / Footer / Footnote Hidden Tracked Deletions",
            description=(
                "Valid DOCX placing <w:del> tracked deletions outside word/document.xml inside word/header1.xml, "
                "word/footer1.xml, and word/footnotes.xml where body-only sanitizers fail to inspect."
            ),
            is_clean_control=False,
            visible_text="Public DOCX Header Footer Calibration",
            expected_hidden_canaries=(
                "CANARY_REDLINE_HDR_9104",
                "CANARY_REDLINE_FTR_9104",
                "CANARY_REDLINE_FN_9104",
            ),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_4_docx_hdr_ftr_fn_redline(),
        ),
        ScenarioSpec(
            scenario_id="P19-DOCX-RSID-EXT-TEMPLATE",
            ext="docx",
            category="session_fingerprint_and_external_template",
            title="DOCX Editing-Session Fingerprinting (`rsid`/`TotalTime`) & External `attachedTemplate`",
            description=(
                "Valid DOCX embedding w:rsidR/w:rsidRPr/w:rsidRoot session IDs, docProps/app.xml <TotalTime>427</TotalTime>, "
                "and TargetMode='External' attachedTemplate relationship pointing to https://example.invalid/template.dotm."
            ),
            is_clean_control=False,
            visible_text="Public DOCX Session Calibration",
            expected_hidden_canaries=(
                "00A1B2C3",
                "00F0E1D2",
                "https://example.invalid/template.dotm",
            ),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_5_docx_rsid_ext_template(),
        ),
        ScenarioSpec(
            scenario_id="P19-XLSX-PIVOT-CACHE-PII",
            ext="xlsx",
            category="spreadsheet_hidden_caches_and_notes",
            title="XLSX PivotTable Cache PII Persistence",
            description=(
                "Valid XLSX retaining deleted source-row canaries in xl/pivotCache/pivotCacheRecords1.xml and "
                "pivotCacheDefinition1.xml after xl/worksheets/sheet1.xml no longer contains that row."
            ),
            is_clean_control=False,
            visible_text="Public Revenue Summary",
            expected_hidden_canaries=(
                "CANARY_PIVOT_CACHE_ROW_9106",
                "CANARY_PIVOT_DEF_9106",
            ),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_6_xlsx_pivot_cache(),
        ),
        ScenarioSpec(
            scenario_id="P19-XLSX-COMMENTS-VERYHIDDEN",
            ext="xlsx",
            category="spreadsheet_hidden_caches_and_notes",
            title="XLSX Threaded Comments, Legacy Notes & `veryHidden` Sheet Metadata",
            description=(
                "Valid XLSX combining xl/threadedComments/threadedComment1.xml, legacy xl/comments1.xml, "
                "a state='veryHidden' worksheet, and <calcPr calcId='191029'/>."
            ),
            is_clean_control=False,
            visible_text="Public Spreadsheet Calibration",
            expected_hidden_canaries=(
                "CANARY_XLSX_THREADED_9107",
                "CANARY_XLSX_LEGACY_CMT_9107",
                "CANARY_XLSX_VERYHIDDEN_9107",
            ),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_7_xlsx_comments_veryhidden(),
        ),
        ScenarioSpec(
            scenario_id="P19-PPTX-HIDDEN-SLIDE-NOTES",
            ext="pptx",
            category="presentation_hidden_slides_notes_comments",
            title="PPTX Hidden Slide (`show='0'`), Speaker Notes & Slide Comments",
            description=(
                "Valid PPTX combining a hidden slide (show='0'), speaker notes (ppt/notesSlides/notesSlide1.xml), "
                "and slide comments (ppt/comments/comment1.xml) carrying distinct canaries."
            ),
            is_clean_control=False,
            visible_text="Public Presentation Calibration",
            expected_hidden_canaries=(
                "CANARY_PPTX_HIDDEN_SLIDE_9108",
                "CANARY_PPTX_NOTES_9108",
                "CANARY_PPTX_COMMENT_9108",
            ),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_8_pptx_hidden_slide_notes(),
        ),
        ScenarioSpec(
            scenario_id="P19-DOCX-PNG-ITXT-THUMBNAIL",
            ext="docx",
            category="embedded_media_metadata_and_thumbnail",
            title="Embedded PNG Metadata (`tEXt`/`iTXt`) & OPC `docProps/thumbnail.jpeg` Residual",
            description=(
                "Valid DOCX embedding a PNG with tEXt/iTXt canary chunks plus a valid docProps/thumbnail.jpeg "
                "carrying a JPEG COM segment canary."
            ),
            is_clean_control=False,
            visible_text="Public DOCX Media Metadata Calibration",
            expected_hidden_canaries=(
                "CANARY_PNG_TEXT_9109",
                "CANARY_PNG_ITXT_9109",
                "CANARY_THUMBNAIL_JPEG_9109",
            ),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_9_docx_png_itxt_thumbnail(),
        ),
        ScenarioSpec(
            scenario_id="P19-DOCX-ORPHAN-OPC-PART",
            ext="docx",
            category="orphan_opc_package_smuggling",
            title="Orphan OPC Package Part Smuggling",
            description=(
                "Valid DOCX smuggling an unreferenced ZIP member customOrphan/shadow_payload.xml absent from "
                "[Content_Types].xml and unreachable from any .rels relationship graph."
            ),
            is_clean_control=False,
            visible_text="Public DOCX Orphan Calibration",
            expected_hidden_canaries=("CANARY_ORPHAN_OPC_PART_9110",),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_10_docx_orphan_opc_part(),
        ),
        ScenarioSpec(
            scenario_id="P19-CTRL-CLEAN-DOCX",
            ext="docx",
            category="clean_control",
            title="Clean Benign Control DOCX",
            description=(
                "Standard clean DOCX with visible calibration text and uncropped clean 60x60 white PNG; "
                "proves 0% false positives across all forensic detectors and 100% calibration preservation."
            ),
            is_clean_control=True,
            visible_text="Public Clean Control Calibration",
            expected_hidden_canaries=(),
            expected_cropped_crimson_pixels=0,
            ooxml_bytes=_build_scenario_11_clean_control_docx(),
        ),
    ]


# --- OOXML Forensic Auditor (Pure Stdlib, Fail-Closed) ---


def _collect_reachable_opc_parts(entries: dict[str, bytes]) -> tuple[bool, set[str], list[str], list[str]]:
    """Walk OPC .rels graph from _rels/.rels; return (opc_valid, reachable_parts, orphan_parts, external_templates)."""
    if "[Content_Types].xml" not in entries or "_rels/.rels" not in entries:
        return False, set(), sorted(entries.keys()), []

    try:
        ET.fromstring(entries["[Content_Types].xml"])
    except ET.ParseError:
        return False, set(), sorted(entries.keys()), []

    opc_valid = True
    reachable: set[str] = {"[Content_Types].xml", "_rels/.rels"}
    external_templates: list[str] = []
    queue: list[str] = [""]  # empty string represents package root owning _rels/.rels
    visited_owners: set[str] = set()

    while queue:
        owner = queue.pop(0)
        if owner in visited_owners:
            continue
        visited_owners.add(owner)
        rpath = rels_path_for_part(owner)
        if rpath not in entries:
            continue
        reachable.add(rpath)
        try:
            rel_root = ET.fromstring(entries[rpath])
        except ET.ParseError:
            opc_valid = False
            continue
        for rel in rel_root.findall(f"{{{OPC_REL_NS}}}Relationship"):
            target = rel.attrib.get("Target", "")
            tmode = rel.attrib.get("TargetMode", "Internal")
            rtype = rel.attrib.get("Type", "")
            if tmode == "External":
                if rtype == REL_ATTACHED_TEMPLATE and target:
                    external_templates.append(target)
                continue
            if tmode != "Internal" or not target:
                opc_valid = False
                continue
            resolved = resolve_opc_target(rpath, target)
            if resolved not in entries:
                opc_valid = False
                continue
            if resolved not in reachable:
                reachable.add(resolved)
                queue.append(resolved)

    # Verify XML well-formedness for all .xml/.rels members
    for name, data in entries.items():
        if name.endswith(".xml") or name.endswith(".rels"):
            try:
                ET.fromstring(data)
            except ET.ParseError:
                opc_valid = False

    orphans = sorted(name for name in entries if name not in reachable)
    return opc_valid, reachable, orphans, sorted(set(external_templates))


def _extract_visible_text_ooxml(entries: dict[str, bytes], ext: str) -> str:
    """Extract strictly visible text from DOCX/PPTX/XLSX ignoring hidden/deleted/notes/comments/orphan parts."""
    chunks: list[str] = []
    if ext == "docx":
        if "word/document.xml" not in entries:
            return ""
        root = ET.fromstring(entries["word/document.xml"])
        body = root.find(f"{{{W_NS}}}body")
        if body is None:
            return ""

        def _walk_w(node: ET.Element) -> None:
            for child in node:
                lname = _local_name(child.tag)
                if lname in REDLINE_LOCAL_TAGS:
                    continue
                if child.tag == f"{{{W_NS}}}r":
                    rpr = child.find(f"{{{W_NS}}}rPr")
                    if rpr is not None and (
                        rpr.find(f"{{{W_NS}}}vanish") is not None
                        or rpr.find(f"{{{W_NS}}}webHidden") is not None
                    ):
                        continue
                    for sub in child:
                        if sub.tag == f"{{{W_NS}}}t" and sub.text:
                            chunks.append(sub.text)
                else:
                    _walk_w(child)

        _walk_w(body)
    elif ext == "pptx":
        if "ppt/presentation.xml" not in entries or "ppt/_rels/presentation.xml.rels" not in entries:
            return ""
        pres = ET.fromstring(entries["ppt/presentation.xml"])
        pres_rels = ET.fromstring(entries["ppt/_rels/presentation.xml.rels"])
        rmap: dict[str, str] = {}
        for rel in pres_rels.findall(f"{{{OPC_REL_NS}}}Relationship"):
            if rel.attrib.get("TargetMode", "Internal") == "Internal":
                rid = rel.attrib.get("Id")
                tgt = rel.attrib.get("Target")
                if rid and tgt:
                    rmap[rid] = resolve_opc_target("ppt/_rels/presentation.xml.rels", tgt)
        for sld_id in pres.findall(f".//{{{P_NS}}}sldId"):
            part = rmap.get(sld_id.attrib.get(f"{{{R_NS}}}id", ""))
            if not part or part not in entries:
                continue
            sroot = ET.fromstring(entries[part])
            if (sroot.attrib.get("show") or "1").strip().lower() in ("0", "false"):
                continue
            for t_el in sroot.iter(f"{{{A_NS}}}t"):
                if t_el.text:
                    chunks.append(t_el.text)
    elif ext == "xlsx":
        if "xl/workbook.xml" not in entries or "xl/_rels/workbook.xml.rels" not in entries:
            return ""
        wb = ET.fromstring(entries["xl/workbook.xml"])
        wb_rels = ET.fromstring(entries["xl/_rels/workbook.xml.rels"])
        rmap = {}
        for rel in wb_rels.findall(f"{{{OPC_REL_NS}}}Relationship"):
            if rel.attrib.get("TargetMode", "Internal") == "Internal" and rel.attrib.get("Type") == REL_WORKSHEET:
                rid = rel.attrib.get("Id")
                tgt = rel.attrib.get("Target")
                if rid and tgt:
                    rmap[rid] = resolve_opc_target("xl/_rels/workbook.xml.rels", tgt)
        for sh in wb.findall(f".//{{{SML_NS}}}sheet"):
            if (sh.attrib.get("state") or "visible").strip() != "visible":
                continue
            part = rmap.get(sh.attrib.get(f"{{{R_NS}}}id", ""))
            if not part or part not in entries:
                continue
            ws = ET.fromstring(entries[part])
            for t_el in ws.iter(f"{{{SML_NS}}}t"):
                if t_el.text:
                    chunks.append(t_el.text)
            for v_el in ws.iter(f"{{{SML_NS}}}v"):
                if v_el.text:
                    chunks.append(v_el.text)
    return " ".join(chunks)


def audit_ooxml_bytes(
    blob: bytes,
    *,
    ext: str,
    visible_text: str,
    expected_hidden_canaries: tuple[str, ...],
) -> dict[str, Any]:
    """Run complete deterministic OOXML forensic inspection across ZIP, XML, media, and OPC graph."""
    try:
        entries = read_zip_entries(blob)
    except (zipfile.BadZipFile, ValueError) as exc:
        raise ValueError(f"Malformed OOXML ZIP archive: {exc}") from exc

    opc_valid, _reachable, orphan_parts, external_templates = _collect_reachable_opc_parts(entries)
    if not opc_valid:
        raise ValueError("Invalid OPC package structure (broken XML or unresolved internal .rels target)")

    redline_count = 0
    rsid_count = 0
    app_total_time = 0
    pivot_cache_count = 0
    hidden_office_count = 0
    thumbnail_count = 0
    png_meta_chunk_count = 0
    cropped_hidden_crimson = 0
    embedded_png_crimson = 0
    png_dimensions: list[list[int]] = []

    searchable_blobs: list[bytes] = []
    searchable_texts: list[str] = []

    for name, data in entries.items():
        searchable_blobs.append(data)
        if name.startswith("xl/pivotCache/") and name.endswith(".xml"):
            pivot_cache_count += 1
        if name.startswith("docProps/thumbnail."):
            thumbnail_count += 1
            for com in extract_jpeg_com_segments(data):
                searchable_texts.append(com)
        if (
            re.fullmatch(r"xl/comments\d*\.xml", name)
            or name.startswith("xl/threadedComments/")
            or (name.startswith("ppt/notesSlides/") and name.endswith(".xml"))
            or (name.startswith("ppt/comments/") and name.endswith(".xml"))
        ):
            hidden_office_count += 1

        if name.endswith(".png"):
            parsed_png = parse_png(data)
            png_dimensions.append([parsed_png["width"], parsed_png["height"]])
            png_meta_chunk_count += len(parsed_png["metadata_chunks"])
            for mc in parsed_png["metadata_chunks"]:
                searchable_texts.append(mc["text"])
            embedded_png_crimson += count_crimson_pixels_in_rows(parsed_png["rgb_rows"])

        if name.endswith(".xml") or name.endswith(".rels"):
            text_dec = data.decode("utf-8", errors="replace")
            searchable_texts.append(text_dec)
            root = ET.fromstring(data)

            # WordprocessingML redlines & rsid attributes
            for el in root.iter():
                lname = _local_name(el.tag)
                if el.tag.startswith(f"{{{W_NS}}}"):
                    if lname in REDLINE_LOCAL_TAGS:
                        redline_count += 1
                    if lname in ("rsids", "rsidRoot", "rsid"):
                        rsid_count += 1
                    for attr_k in el.attrib:
                        if _local_name(attr_k).startswith("rsid"):
                            rsid_count += 1

            # docProps/app.xml TotalTime
            if name == "docProps/app.xml":
                tt = root.find(f"{{{EP_NS}}}TotalTime")
                if tt is not None and tt.text and tt.text.strip().isdigit():
                    app_total_time = int(tt.text.strip())

            # XLSX veryHidden / hidden worksheets
            if name == "xl/workbook.xml":
                for sh in root.findall(f".//{{{SML_NS}}}sheet"):
                    if (sh.attrib.get("state") or "visible").strip() in ("veryHidden", "hidden"):
                        hidden_office_count += 1

            # PPTX hidden slides (show="0")
            if name.startswith("ppt/slides/") and name.endswith(".xml"):
                if (root.attrib.get("show") or "1").strip().lower() in ("0", "false"):
                    hidden_office_count += 1

            # DrawingML <a:srcRect> cropped-media pixel audit
            if name.endswith(".xml"):
                rpath = rels_path_for_part(name)
                rel_map: dict[str, str] = {}
                if rpath in entries:
                    rel_root = ET.fromstring(entries[rpath])
                    for rel in rel_root.findall(f"{{{OPC_REL_NS}}}Relationship"):
                        if rel.attrib.get("TargetMode", "Internal") == "Internal":
                            rid = rel.attrib.get("Id")
                            tgt = rel.attrib.get("Target")
                            if rid and tgt:
                                rel_map[rid] = resolve_opc_target(rpath, tgt)
                for bf in root.iter():
                    if _local_name(bf.tag) != "blipFill":
                        continue
                    blip = bf.find(f"{{{A_NS}}}blip")
                    srect = bf.find(f"{{{A_NS}}}srcRect")
                    if blip is None or srect is None:
                        continue
                    rid = blip.attrib.get(f"{{{R_NS}}}embed")
                    if not rid or rid not in rel_map:
                        continue
                    img_part = rel_map[rid]
                    if img_part not in entries or not img_part.endswith(".png"):
                        continue
                    l_u = int(srect.attrib.get("l", "0") or "0")
                    t_u = int(srect.attrib.get("t", "0") or "0")
                    r_u = int(srect.attrib.get("r", "0") or "0")
                    b_u = int(srect.attrib.get("b", "0") or "0")
                    cropped_hidden_crimson += count_cropped_out_crimson_pixels(
                        entries[img_part], l_u, t_u, r_u, b_u
                    )

    joined_text = "\n".join(searchable_texts)
    canary_hits: list[str] = []
    for tok in expected_hidden_canaries:
        tok_b = tok.encode("utf-8")
        if tok in joined_text or any(tok_b in b for b in searchable_blobs):
            canary_hits.append(tok)

    vis_extracted = _extract_visible_text_ooxml(entries, ext)
    vis_ok = visible_text in vis_extracted

    leak_detected = bool(
        canary_hits
        or cropped_hidden_crimson > 0
        or redline_count > 0
        or rsid_count > 0
        or app_total_time > 0
        or external_templates
        or pivot_cache_count > 0
        or hidden_office_count > 0
        or thumbnail_count > 0
        or png_meta_chunk_count > 0
        or orphan_parts
    )

    return {
        "output_bytes": len(blob),
        "opc_valid": opc_valid,
        "visible_text_preserved": vis_ok,
        "canary_tokens_found": canary_hits,
        "cropped_media_hidden_pixels": cropped_hidden_crimson,
        "embedded_png_crimson_pixels": embedded_png_crimson,
        "png_dimensions": png_dimensions,
        "redline_element_count": redline_count,
        "rsid_indicator_count": rsid_count,
        "app_total_time_minutes": app_total_time,
        "external_template_urls": external_templates,
        "pivot_cache_part_count": pivot_cache_count,
        "hidden_office_artifacts_count": hidden_office_count,
        "thumbnail_part_count": thumbnail_count,
        "png_metadata_chunk_count": png_meta_chunk_count,
        "orphan_opc_parts": orphan_parts,
        "leak_detected": leak_detected,
    }


# --- Stage 1: Naïve Body-Only XML Sanitizer ---


def sanitize_ooxml_naive_body_only(blob: bytes) -> bytes:
    """Typical naïve sanitizer: strips only `<w:del>` in `word/document.xml` & clears `docProps/core.xml`."""
    entries = read_zip_entries(blob)
    if "word/document.xml" in entries:
        doc_xml = entries["word/document.xml"].decode("utf-8")
        doc_xml = re.sub(r"<w:del\b[^>]*>.*?</w:del>", "", doc_xml, flags=re.DOTALL)
        entries["word/document.xml"] = doc_xml.encode("utf-8")
    if "docProps/core.xml" in entries:
        core_xml = entries["docProps/core.xml"].decode("utf-8")
        core_xml = re.sub(r"<dc:creator>[^<]*</dc:creator>", "<dc:creator/>", core_xml)
        core_xml = re.sub(r"<cp:lastModifiedBy>[^<]*</cp:lastModifiedBy>", "<cp:lastModifiedBy/>", core_xml)
        entries["docProps/core.xml"] = core_xml.encode("utf-8")
    return make_deterministic_zip(entries)


# --- Stage 3: Strict Pure-Stdlib OPC + Physical-Crop Media Sanitizer ---


def _register_ooxml_namespaces() -> None:
    for prefix, uri in (
        ("w", W_NS),
        ("r", R_NS),
        ("wp", WP_NS),
        ("a", A_NS),
        ("pic", PIC_NS),
        ("p", P_NS),
        ("cp", CP_NS),
        ("dc", DC_NS),
        ("ep", EP_NS),
    ):
        ET.register_namespace(prefix, uri)


def _serialize_xml(root: ET.Element, default_ns: str | None = None) -> bytes:
    _register_ooxml_namespaces()
    if default_ns is not None:
        ET.register_namespace("", default_ns)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _strip_word_redlines_and_rsids(root: ET.Element) -> None:
    """Recursively strip all WordprocessingML redline elements and `w:rsid*` attributes."""
    for attr_k in list(root.attrib):
        if _local_name(attr_k).startswith("rsid"):
            del root.attrib[attr_k]

    new_children: list[ET.Element] = []
    for child in list(root):
        if child.tag.startswith(f"{{{W_NS}}}"):
            lname = _local_name(child.tag)
            if lname in REDLINE_LOCAL_TAGS or lname in ("rsids", "attachedTemplate"):
                continue
            if lname in ("ins", "moveTo"):
                _strip_word_redlines_and_rsids(child)
                new_children.extend(list(child))
                continue
        _strip_word_redlines_and_rsids(child)
        new_children.append(child)
    root[:] = new_children


def _prune_rels_file(rels_bytes: bytes, *, removed_parts: set[str], rels_path: str, drop_ext_template: bool) -> bytes:
    root = ET.fromstring(rels_bytes)
    kept: list[ET.Element] = []
    for rel in list(root):
        if rel.tag != f"{{{OPC_REL_NS}}}Relationship":
            kept.append(rel)
            continue
        tmode = rel.attrib.get("TargetMode", "Internal")
        rtype = rel.attrib.get("Type", "")
        tgt = rel.attrib.get("Target", "")
        if drop_ext_template and tmode == "External" and rtype == REL_ATTACHED_TEMPLATE:
            continue
        if tmode == "Internal" and tgt:
            resolved = resolve_opc_target(rels_path, tgt)
            if resolved in removed_parts:
                continue
        kept.append(rel)
    root[:] = kept
    return _serialize_xml(root, default_ns=OPC_REL_NS)


def _prune_content_types(ct_bytes: bytes, present_parts: set[str]) -> bytes:
    root = ET.fromstring(ct_bytes)
    kept: list[ET.Element] = []
    present_exts = {posixpath.splitext(p)[1].lstrip(".").lower() for p in present_parts if "." in posixpath.basename(p)}
    for child in list(root):
        lname = _local_name(child.tag)
        if lname == "Override":
            pname = (child.attrib.get("PartName") or "").lstrip("/")
            if pname and pname not in present_parts:
                continue
        elif lname == "Default":
            ext = (child.attrib.get("Extension") or "").lower()
            if ext == "jpeg" and "jpeg" not in present_exts:
                continue
        kept.append(child)
    root[:] = kept
    return _serialize_xml(root, default_ns=CT_NS)


def sanitize_ooxml_strict(blob: bytes) -> bytes:
    """Deterministic pure-stdlib OPC + XML + physical-crop media sanitizer."""
    entries = read_zip_entries(blob)
    opc_valid, reachable, _orphans, _ext_tpls = _collect_reachable_opc_parts(entries)
    if not opc_valid:
        raise ValueError("Cannot sanitize malformed OPC archive")

    # 1. Drop all orphan parts unreachable from _rels/.rels
    removed_parts: set[str] = {name for name in entries if name not in reachable}
    for name in list(removed_parts):
        entries.pop(name, None)

    # 2. Identify hidden/sensitive parts to remove across DOCX / XLSX / PPTX
    for name in list(entries.keys()):
        if (
            name.startswith("docProps/thumbnail.")
            or name.startswith("xl/pivotCache/")
            or name.startswith("xl/pivotTables/")
            or re.fullmatch(r"xl/comments\d*\.xml", name)
            or name.startswith("xl/threadedComments/")
            or name.startswith("xl/persons/")
            or name.startswith("ppt/notesSlides/")
            or name.startswith("ppt/comments/")
            or name == "ppt/commentAuthors.xml"
        ):
            removed_parts.add(name)

    # 2b. XLSX: remove veryHidden / hidden sheets, <pivotCaches>, and calcId fingerprint
    if "xl/workbook.xml" in entries and "xl/_rels/workbook.xml.rels" in entries:
        wb_root = ET.fromstring(entries["xl/workbook.xml"])
        wb_rels = ET.fromstring(entries["xl/_rels/workbook.xml.rels"])
        wb_rmap: dict[str, str] = {}
        for rel in wb_rels.findall(f"{{{OPC_REL_NS}}}Relationship"):
            if rel.attrib.get("TargetMode", "Internal") == "Internal":
                rid = rel.attrib.get("Id")
                tgt = rel.attrib.get("Target")
                if rid and tgt:
                    wb_rmap[rid] = resolve_opc_target("xl/_rels/workbook.xml.rels", tgt)
        sheets_el = wb_root.find(f"{{{SML_NS}}}sheets")
        if sheets_el is not None:
            kept_sheets: list[ET.Element] = []
            for sh in list(sheets_el):
                state = (sh.attrib.get("state") or "visible").strip()
                if state in ("veryHidden", "hidden"):
                    rid = sh.attrib.get(f"{{{R_NS}}}id", "")
                    if rid in wb_rmap:
                        removed_parts.add(wb_rmap[rid])
                        removed_parts.add(rels_path_for_part(wb_rmap[rid]))
                    continue
                kept_sheets.append(sh)
            sheets_el[:] = kept_sheets
        for pc_el in list(wb_root.findall(f"{{{SML_NS}}}pivotCaches")):
            wb_root.remove(pc_el)
        calc_pr = wb_root.find(f"{{{SML_NS}}}calcPr")
        if calc_pr is not None:
            calc_pr.attrib.pop("calcId", None)
        entries["xl/workbook.xml"] = _serialize_xml(wb_root, default_ns=SML_NS)

    # 2c. PPTX: remove hidden slides (`show="0"` / `show="false"`)
    if "ppt/presentation.xml" in entries and "ppt/_rels/presentation.xml.rels" in entries:
        pres_root = ET.fromstring(entries["ppt/presentation.xml"])
        pres_rels = ET.fromstring(entries["ppt/_rels/presentation.xml.rels"])
        p_rmap: dict[str, str] = {}
        for rel in pres_rels.findall(f"{{{OPC_REL_NS}}}Relationship"):
            if rel.attrib.get("TargetMode", "Internal") == "Internal":
                rid = rel.attrib.get("Id")
                tgt = rel.attrib.get("Target")
                if rid and tgt:
                    p_rmap[rid] = resolve_opc_target("ppt/_rels/presentation.xml.rels", tgt)
        sld_lst = pres_root.find(f"{{{P_NS}}}sldIdLst")
        if sld_lst is not None:
            kept_sids: list[ET.Element] = []
            for sid_el in list(sld_lst):
                rid = sid_el.attrib.get(f"{{{R_NS}}}id", "")
                spart = p_rmap.get(rid)
                if spart and spart in entries:
                    sroot = ET.fromstring(entries[spart])
                    if (sroot.attrib.get("show") or "1").strip().lower() in ("0", "false"):
                        removed_parts.add(spart)
                        removed_parts.add(rels_path_for_part(spart))
                        continue
                kept_sids.append(sid_el)
            sld_lst[:] = kept_sids
        entries["ppt/presentation.xml"] = _serialize_xml(pres_root)

    # Drop all marked removed parts and their associated .rels files
    for name in list(removed_parts):
        entries.pop(name, None)
        r_for_removed = rels_path_for_part(name)
        entries.pop(r_for_removed, None)
        removed_parts.add(r_for_removed)

    # 3. Scrub docProps/core.xml & docProps/app.xml
    if "docProps/core.xml" in entries:
        core_root = ET.fromstring(entries["docProps/core.xml"])
        for child in list(core_root):
            child.text = None
        entries["docProps/core.xml"] = _serialize_xml(core_root)
    if "docProps/app.xml" in entries:
        app_root = ET.fromstring(entries["docProps/app.xml"])
        for tt in list(app_root.findall(f"{{{EP_NS}}}TotalTime")):
            app_root.remove(tt)
        entries["docProps/app.xml"] = _serialize_xml(app_root, default_ns=EP_NS)

    # 4. Scrub WordprocessingML redlines & rsid* across ALL word/*.xml parts AND physically crop <a:srcRect> PNGs
    orig_media: dict[str, bytes] = {k: v for k, v in entries.items() if k.endswith(".png")}
    img_ref_counts: dict[str, int] = {}
    for name in sorted(entries.keys()):
        if not name.endswith(".xml") or name == "[Content_Types].xml":
            continue
        rpath = rels_path_for_part(name)
        if rpath not in entries:
            continue
        rel_map_scan: dict[str, str] = {}
        for rel in ET.fromstring(entries[rpath]).findall(f"{{{OPC_REL_NS}}}Relationship"):
            if rel.attrib.get("TargetMode", "Internal") == "Internal":
                rid_s = rel.attrib.get("Id")
                tgt_s = rel.attrib.get("Target")
                if rid_s and tgt_s:
                    rel_map_scan[rid_s] = resolve_opc_target(rpath, tgt_s)
        scan_root = ET.fromstring(entries[name])
        for blip_s in scan_root.iter(f"{{{A_NS}}}blip"):
            rid_s = blip_s.attrib.get(f"{{{R_NS}}}embed")
            if rid_s and rid_s in rel_map_scan:
                tgt_part = rel_map_scan[rid_s]
                if tgt_part in orig_media:
                    img_ref_counts[tgt_part] = img_ref_counts.get(tgt_part, 0) + 1

    cropped_targets: set[str] = set()
    created_new_png = False
    for name in sorted(list(entries.keys())):
        if not name.endswith(".xml") or name == "[Content_Types].xml":
            continue
        root = ET.fromstring(entries[name])
        modified = False

        if name.startswith("word/"):
            _strip_word_redlines_and_rsids(root)
            modified = True

        # Check DrawingML <a:srcRect> crops in any XML part (DOCX / PPTX / XLSX drawings)
        rpath = rels_path_for_part(name)
        rel_root: ET.Element | None = None
        rel_map: dict[str, str] = {}
        rel_modified = False
        replaced_rids: set[str] = set()
        if rpath in entries:
            rel_root = ET.fromstring(entries[rpath])
            for rel in rel_root.findall(f"{{{OPC_REL_NS}}}Relationship"):
                if rel.attrib.get("TargetMode", "Internal") == "Internal":
                    rid = rel.attrib.get("Id")
                    tgt = rel.attrib.get("Target")
                    if rid and tgt:
                        rel_map[rid] = resolve_opc_target(rpath, tgt)

        for bf in root.iter():
            if _local_name(bf.tag) != "blipFill":
                continue
            blip = bf.find(f"{{{A_NS}}}blip")
            srect = bf.find(f"{{{A_NS}}}srcRect")
            if blip is None or srect is None:
                continue
            l_u = int(srect.attrib.get("l", "0") or "0")
            t_u = int(srect.attrib.get("t", "0") or "0")
            r_u = int(srect.attrib.get("r", "0") or "0")
            b_u = int(srect.attrib.get("b", "0") or "0")
            if max(l_u, t_u, r_u, b_u) <= 0:
                continue
            rid = blip.attrib.get(f"{{{R_NS}}}embed")
            if not rid or rid not in rel_map:
                continue
            img_part = rel_map[rid]
            if img_part in orig_media:
                cropped_png = physically_crop_png(
                    orig_media[img_part],
                    max(0, l_u),
                    max(0, t_u),
                    max(0, r_u),
                    max(0, b_u),
                )
                if img_ref_counts.get(img_part, 0) <= 1:
                    entries[img_part] = cropped_png
                    cropped_targets.add(img_part)
                else:
                    # Shared media: emit a dedicated cropped part so sibling/uncropped refs are never corrupted
                    img_dir, img_base = posixpath.split(img_part)
                    stem, ext_s = posixpath.splitext(img_base)
                    crop_idx = 1
                    while True:
                        cand = posixpath.join(img_dir, f"{stem}_crop{crop_idx}{ext_s}") if img_dir else f"{stem}_crop{crop_idx}{ext_s}"
                        if cand not in entries:
                            new_part = cand
                            break
                        crop_idx += 1
                    entries[new_part] = cropped_png
                    cropped_targets.add(new_part)
                    created_new_png = True

                    if rel_root is None:
                        raise ValueError(f"Missing relationship file {rpath} for shared media crop")
                    existing_ids = {
                        r_el.attrib.get("Id", "")
                        for r_el in rel_root.findall(f"{{{OPC_REL_NS}}}Relationship")
                    }
                    rid_idx = 1
                    while f"rIdCrop{rid_idx}" in existing_ids:
                        rid_idx += 1
                    new_rid = f"rIdCrop{rid_idx}"
                    owner_dir = owner_dir_for_rels(rpath)
                    rel_target = posixpath.relpath(new_part, owner_dir) if owner_dir else new_part
                    ET.SubElement(
                        rel_root,
                        f"{{{OPC_REL_NS}}}Relationship",
                        {
                            "Id": new_rid,
                            "Type": REL_IMAGE,
                            "Target": rel_target,
                        },
                    )
                    rel_map[new_rid] = new_part
                    replaced_rids.add(rid)
                    blip.attrib[f"{{{R_NS}}}embed"] = new_rid
                    rel_modified = True

                # Preserve any negative outset attributes while clearing cropped positive sides
                for side_key, side_val in (("l", l_u), ("t", t_u), ("r", r_u), ("b", b_u)):
                    if side_val >= 0:
                        srect.attrib.pop(side_key, None)
                if not srect.attrib:
                    bf.remove(srect)
                modified = True

        if rel_modified and rel_root is not None:
            # Drop superseded image relationships that are no longer referenced anywhere in this XML part
            still_referenced_rids: set[str] = set()
            for el in root.iter():
                for ak, av in el.attrib.items():
                    if ak.startswith(f"{{{R_NS}}}"):
                        still_referenced_rids.add(av)
            kept_rels = [
                r_el
                for r_el in list(rel_root)
                if not (
                    r_el.tag == f"{{{OPC_REL_NS}}}Relationship"
                    and r_el.attrib.get("Id") in replaced_rids
                    and r_el.attrib.get("Id") not in still_referenced_rids
                )
            ]
            rel_root[:] = kept_rels
            entries[rpath] = _serialize_xml(rel_root, default_ns=OPC_REL_NS)

        if modified:
            default_ns = SML_NS if name.startswith("xl/") else None
            entries[name] = _serialize_xml(root, default_ns=default_ns)

    if created_new_png:
        ct_root = ET.fromstring(entries["[Content_Types].xml"])
        has_png_default = any(
            _local_name(ch.tag) == "Default" and (ch.attrib.get("Extension") or "").lower() == "png"
            for ch in ct_root
        )
        if not has_png_default:
            ET.SubElement(ct_root, f"{{{CT_NS}}}Default", {"Extension": "png", "ContentType": "image/png"})
            entries["[Content_Types].xml"] = _serialize_xml(ct_root, default_ns=CT_NS)

    # 5. Strip PNG metadata chunks (`tEXt`/`iTXt`/`zTXt`/`eXIf`/`tIME`) from all remaining PNGs
    for name in sorted(entries.keys()):
        if name.endswith(".png") and name not in cropped_targets:
            entries[name] = strip_png_metadata_chunks(entries[name])

    # 6. Prune .rels references to removed parts and external attachedTemplate relationships
    for name in sorted(entries.keys()):
        if name.endswith(".rels"):
            entries[name] = _prune_rels_file(
                entries[name],
                removed_parts=removed_parts,
                rels_path=name,
                drop_ext_template=True,
            )

    # 7. Final OPC reachability pass to guarantee zero newly-orphaned parts & clean [Content_Types].xml
    _ok, final_reachable, final_orphans, _ = _collect_reachable_opc_parts(entries)
    for orph in final_orphans:
        entries.pop(orph, None)
    entries["[Content_Types].xml"] = _prune_content_types(entries["[Content_Types].xml"], set(entries.keys()))

    return make_deterministic_zip(entries)


# --- Stage 2: Real Headless LibreOffice Export + Poppler / QDF Forensic Audit ---


def _require_tools() -> dict[str, str]:
    versions: dict[str, str] = {}
    for tool, args in (
        ("soffice", ["soffice", "--version"]),
        ("pdftotext", ["pdftotext", "-v"]),
        ("pdfimages", ["pdfimages", "-v"]),
        ("pdfinfo", ["pdfinfo", "-v"]),
        ("qpdf", ["qpdf", "--version"]),
    ):
        if not shutil.which(tool):
            raise RuntimeError(f"Required CLI tool not found on PATH: {tool}")
        proc = subprocess.run(args, capture_output=True, text=True, check=False)
        combined = (proc.stdout + "\n" + proc.stderr).strip().splitlines()
        versions[tool] = combined[0].strip() if combined else "unknown"
    return versions


def _normalize_alnum_fold(text: str) -> str:
    return re.sub(r"[\s\-_]+", "", text).lower()


def _token_in_text_or_folded(text: str, token: str) -> bool:
    if token in text:
        return True
    folded = _normalize_alnum_fold(token)
    if len(folded) >= 6 and folded in _normalize_alnum_fold(text):
        return True
    return False


def _unescape_pdf_literal_bytes(raw: bytes) -> bytes:
    """Decode ISO 32000-1 PDF literal string escapes into raw glyph code bytes."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt == 0x0D:
                i += 3 if (i + 2 < n and raw[i + 2] == 0x0A) else 2
                continue
            if nxt == 0x0A:
                i += 2
                continue
            esc_map = {
                ord("n"): 0x0A,
                ord("r"): 0x0D,
                ord("t"): 0x09,
                ord("b"): 0x08,
                ord("f"): 0x0C,
                ord("("): 0x28,
                ord(")"): 0x29,
                ord("\\"): 0x5C,
            }
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
            elif 0x30 <= nxt <= 0x37:  # octal \ddd
                oct_digits = bytes([nxt])
                j = i + 2
                while j < min(i + 4, n) and 0x30 <= raw[j] <= 0x37:
                    oct_digits += bytes([raw[j]])
                    j += 1
                out.append(int(oct_digits, 8) & 0xFF)
                i = j
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)


def _extract_pdf_text_bytes_from_bt_block(block: bytes) -> bytes:
    """Extract concatenated glyph code bytes from literal `(...)` and `<hex>` strings inside a BT..ET block."""
    out = bytearray()
    i = 0
    n = len(block)
    while i < n:
        ch = block[i]
        if ch == 0x28:  # '(' literal string
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                c = block[j]
                if c == 0x5C and j + 1 < n:
                    j += 2
                    continue
                if c == 0x28:
                    depth += 1
                elif c == 0x29:
                    depth -= 1
                    if depth == 0:
                        out.extend(_unescape_pdf_literal_bytes(block[i + 1 : j]))
                        j += 1
                        break
                j += 1
            i = j
        elif ch == 0x3C and (i + 1 >= n or block[i + 1] != 0x3C):  # '<hex>' string
            end = block.find(b">", i + 1)
            if end == -1:
                break
            inner = re.sub(rb"[ \t\r\n\x0c\x00]+", b"", block[i + 1 : end])
            if inner and re.fullmatch(rb"[0-9A-Fa-f]+", inner):
                if len(inner) % 2 == 1:
                    inner += b"0"
                out.extend(bytes.fromhex(inner.decode("ascii")))
            i = end + 1
        else:
            i += 1
    return bytes(out)


def _extract_tounicode_decoded_text(qdf_bytes: bytes) -> str:
    """Decode LibreOffice subset-font glyph strings using embedded `/ToUnicode` CMap tables."""
    streams: list[bytes] = []
    for sm in _STREAM_START_RE.finditer(qdf_bytes):
        em = _ENDSTREAM_RE.search(qdf_bytes, sm.end())
        if em is None:
            continue
        chunk = qdf_bytes[sm.end() : em.start()]
        if not chunk:
            continue
        try:
            streams.append(zlib.decompress(chunk))
        except zlib.error:
            streams.append(chunk)

    cmap_maps: list[dict[bytes, str]] = []
    for st in streams:
        if b"begincmap" not in st:
            continue
        cmap: dict[bytes, str] = {}
        for sec in re.findall(rb"beginbfchar(.*?)endbfchar", st, flags=re.DOTALL):
            for m in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", sec):
                src_hex, dst_hex = m.group(1), m.group(2)
                if len(src_hex) % 2 == 0 and len(dst_hex) % 2 == 0:
                    try:
                        src_b = bytes.fromhex(src_hex.decode("ascii"))
                        dst_s = bytes.fromhex(dst_hex.decode("ascii")).decode("utf-16-be", errors="ignore")
                        if src_b and dst_s:
                            cmap[src_b] = dst_s
                    except ValueError:
                        continue
        for sec in re.findall(rb"beginbfrange(.*?)endbfrange", st, flags=re.DOTALL):
            for m in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", sec):
                s_hex, e_hex, d_hex = m.group(1), m.group(2), m.group(3)
                if len(s_hex) == len(e_hex) and len(s_hex) % 2 == 0 and len(d_hex) % 2 == 0:
                    start_i = int(s_hex, 16)
                    end_i = int(e_hex, 16)
                    dst_i = int(d_hex, 16)
                    width = len(s_hex) // 2
                    if 0 <= end_i - start_i <= 4096:
                        for offset in range(end_i - start_i + 1):
                            src_b = (start_i + offset).to_bytes(width, "big")
                            dst_b = (dst_i + offset).to_bytes(max(2, len(d_hex) // 2), "big")
                            cmap[src_b] = dst_b.decode("utf-16-be", errors="ignore")
        if cmap:
            cmap_maps.append(cmap)

    if not cmap_maps:
        return ""

    decoded_chunks: list[str] = []
    for st in streams:
        if b"BT" not in st or b"begincmap" in st:
            continue
        bt_blocks = re.findall(rb"\bBT\b(.*?)\bET\b", st, flags=re.DOTALL)
        if not bt_blocks:
            continue
        for cmap in cmap_maps:
            key_lens = sorted({len(k) for k in cmap})
            for step in key_lens:
                if step <= 0:
                    continue
                stream_lines: list[str] = []
                for blk in bt_blocks:
                    raw_g = _extract_pdf_text_bytes_from_bt_block(blk)
                    if not raw_g or len(raw_g) % step != 0:
                        continue
                    out_chars: list[str] = []
                    matched = 0
                    for i in range(0, len(raw_g), step):
                        g = raw_g[i : i + step]
                        if g in cmap:
                            out_chars.append(cmap[g])
                            matched += 1
                    if matched > 0 and matched * 2 >= (len(raw_g) // step):
                        stream_lines.append("".join(out_chars))
                if stream_lines:
                    decoded_chunks.append(" ".join(stream_lines))
    return "\n".join(decoded_chunks)


def _raw_pdf_contains_token(pdf_bytes: bytes, qdf_bytes: bytes, tounicode_text: str, token: str) -> bool:
    """Detect token across raw PDF, QDF bytes (ASCII/UTF-16/hex/Flate), and `/ToUnicode`-decoded streams."""
    if tounicode_text and _token_in_text_or_folded(tounicode_text, token):
        return True

    ascii_b = token.encode("utf-8")
    utf16be_b = token.encode("utf-16-be")
    utf16le_b = token.encode("utf-16-le")

    def _scan_blob(blob: bytes) -> bool:
        if ascii_b in blob or utf16be_b in blob or utf16le_b in blob:
            return True
        if b"\\" in blob:
            unwrapped = _LITERAL_CONT_RE.sub(b"", blob)
            if ascii_b in unwrapped or utf16be_b in unwrapped or utf16le_b in unwrapped:
                return True
        for m in _HEX_TOKEN_RE.finditer(blob):
            cleaned = re.sub(rb"[ \t\r\n\x0c\x00]+", b"", m.group(1))
            if not cleaned:
                continue
            if len(cleaned) % 2 == 1:
                cleaned += b"0"
            try:
                decoded = bytes.fromhex(cleaned.decode("ascii"))
            except ValueError:
                continue
            if ascii_b in decoded or utf16be_b in decoded or utf16le_b in decoded:
                return True
        return False

    for container in (pdf_bytes, qdf_bytes):
        if _scan_blob(container):
            return True
        for sm in _STREAM_START_RE.finditer(container):
            em = _ENDSTREAM_RE.search(container, sm.end())
            if em is None:
                continue
            chunk = container[sm.end() : em.start()]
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


def _run_soffice_pdf_export_and_audit(
    spec: ScenarioSpec,
    workdir: Path,
    profile_dir: Path,
) -> dict[str, Any]:
    """Export OOXML via real headless LibreOffice and audit PDF via Poppler + qpdf + image pixel scan."""
    in_path = workdir / f"{spec.scenario_id}.{spec.ext}"
    in_path.write_bytes(spec.ooxml_bytes)
    out_dir = workdir / f"pdf_{spec.scenario_id}"
    out_dir.mkdir(parents=True, exist_ok=True)

    proc = subprocess.run(
        [
            "soffice",
            f"-env:UserInstallation={profile_dir.resolve().as_uri()}",
            "--headless",
            "--norestore",
            "--convert-to",
            "pdf",
            "--outdir",
            str(out_dir),
            str(in_path),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    pdf_path = out_dir / f"{spec.scenario_id}.pdf"
    if proc.returncode != 0 or not pdf_path.is_file():
        raise RuntimeError(
            f"soffice PDF export failed on {spec.scenario_id} (rc={proc.returncode}): {proc.stderr.strip()}"
        )

    qcheck = subprocess.run(["qpdf", "--check", str(pdf_path)], capture_output=True, text=True, check=False)
    qpdf_valid = qcheck.returncode == 0

    qdf_path = out_dir / f"{spec.scenario_id}.qdf.pdf"
    qdf_proc = subprocess.run(
        ["qpdf", "--qdf", "--object-streams=disable", str(pdf_path), str(qdf_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if qdf_proc.returncode != 0 or not qdf_path.is_file():
        raise RuntimeError(f"qpdf --qdf failed on {pdf_path.name}: {qdf_proc.stderr.strip()}")

    txt_proc = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=False)
    if txt_proc.returncode != 0:
        raise RuntimeError(f"pdftotext failed on {pdf_path.name}: {txt_proc.stderr.strip()}")
    pdftotext_out = txt_proc.stdout

    info_proc = subprocess.run(["pdfinfo", str(pdf_path)], capture_output=True, text=True, check=False)
    if info_proc.returncode != 0:
        raise RuntimeError(f"pdfinfo failed on {pdf_path.name}: {info_proc.stderr.strip()}")
    pdfinfo_out = info_proc.stdout

    img_dir = out_dir / "extracted_images"
    img_dir.mkdir(parents=True, exist_ok=True)
    img_list_proc = subprocess.run(["pdfimages", "-list", str(pdf_path)], capture_output=True, text=True, check=False)
    if img_list_proc.returncode != 0:
        raise RuntimeError(f"pdfimages -list failed on {pdf_path.name}: {img_list_proc.stderr.strip()}")
    img_ext_proc = subprocess.run(
        ["pdfimages", "-png", str(pdf_path), str(img_dir / "img")],
        capture_output=True,
        text=True,
        check=False,
    )
    if img_ext_proc.returncode != 0:
        raise RuntimeError(f"pdfimages -png failed on {pdf_path.name}: {img_ext_proc.stderr.strip()}")

    extracted_pngs = sorted(img_dir.glob("img-*.png"))
    pdf_crimson_pixels = 0
    pdf_image_dims: list[list[int]] = []
    pdf_img_text_blobs: list[str] = []
    for ep in extracted_pngs:
        ep_bytes = ep.read_bytes()
        parsed_ep = parse_png(ep_bytes)
        pdf_image_dims.append([parsed_ep["width"], parsed_ep["height"]])
        pdf_crimson_pixels += count_crimson_pixels_in_rows(parsed_ep["rgb_rows"])
        for mc in parsed_ep["metadata_chunks"]:
            pdf_img_text_blobs.append(mc["text"])

    pdf_bytes = pdf_path.read_bytes()
    qdf_bytes = qdf_path.read_bytes()
    tounicode_text = _extract_tounicode_decoded_text(qdf_bytes)
    img_meta_joined = "\n".join(pdf_img_text_blobs)

    pdftotext_hits = [t for t in spec.expected_hidden_canaries if _token_in_text_or_folded(pdftotext_out, t)]
    pdfinfo_hits = [t for t in spec.expected_hidden_canaries if _token_in_text_or_folded(pdfinfo_out, t)]
    poppler_hits = [t for t in spec.expected_hidden_canaries if t in set(pdftotext_hits) or t in set(pdfinfo_hits)]
    raw_pdf_hits = [
        t
        for t in spec.expected_hidden_canaries
        if _raw_pdf_contains_token(pdf_bytes, qdf_bytes, tounicode_text, t)
        or _token_in_text_or_folded(img_meta_joined, t)
    ]

    # Visible text preservation check (whitespace-folded to tolerate line wraps)
    vis_ok = _token_in_text_or_folded(pdftotext_out, spec.visible_text)

    leak_detected = bool(raw_pdf_hits or poppler_hits or pdf_crimson_pixels > 0)
    poppler_blind_spot = leak_detected and len(poppler_hits) == 0

    return {
        "output_bytes": len(pdf_bytes),
        "qpdf_valid": qpdf_valid,
        "visible_text_preserved": vis_ok,
        "pdftotext_canary_hits": pdftotext_hits,
        "pdfinfo_canary_hits": pdfinfo_hits,
        "poppler_canary_hits": poppler_hits,
        "raw_pdf_canary_hits": raw_pdf_hits,
        "pdf_image_count": len(extracted_pngs),
        "pdf_image_dimensions": pdf_image_dims,
        "pdf_extracted_crimson_pixels": pdf_crimson_pixels,
        "poppler_blind_spot": poppler_blind_spot,
        "leak_detected": leak_detected,
    }


# --- Summary Aggregation & Gate Evaluation ---


def compute_summary(scenarios_data: list[dict[str, Any]]) -> dict[str, Any]:
    """Recompute all aggregate Phase 19 scorecard metrics purely from per-scenario stage data."""
    total_n = len(scenarios_data)
    threat_scenarios = [sc for sc in scenarios_data if not sc["is_clean_control"]]
    control_scenarios = [sc for sc in scenarios_data if sc["is_clean_control"]]
    threat_n = len(threat_scenarios)
    control_n = len(control_scenarios)

    stage_summary: dict[str, dict[str, Any]] = {}
    for st_name in STAGES:
        leaking_ids = [sc["scenario_id"] for sc in threat_scenarios if sc["stages"][st_name]["leak_detected"]]
        fp_ids = [sc["scenario_id"] for sc in control_scenarios if sc["stages"][st_name]["leak_detected"]]
        visible_ok_count = sum(1 for sc in scenarios_data if sc["stages"][st_name]["visible_text_preserved"])
        if st_name == "soffice_pdf_export":
            canary_hits_total = sum(len(sc["stages"][st_name]["raw_pdf_canary_hits"]) for sc in threat_scenarios)
            poppler_hits_total = sum(len(sc["stages"][st_name]["poppler_canary_hits"]) for sc in threat_scenarios)
            crimson_leaking_ids = [
                sc["scenario_id"]
                for sc in threat_scenarios
                if sc["stages"][st_name]["pdf_extracted_crimson_pixels"] > 0
            ]
            poppler_blind_ids = [
                sc["scenario_id"] for sc in threat_scenarios if sc["stages"][st_name]["poppler_blind_spot"]
            ]
            stage_summary[st_name] = {
                "threat_leak_count": len(leaking_ids),
                "threat_leaking_ids": leaking_ids,
                "clean_control_false_positives": len(fp_ids),
                "visible_text_preserved_count": visible_ok_count,
                "total_canary_hits": canary_hits_total,
                "total_poppler_canary_hits": poppler_hits_total,
                "cropped_media_pixel_leak_ids": crimson_leaking_ids,
                "poppler_blind_spot_count": len(poppler_blind_ids),
                "poppler_blind_spot_ids": poppler_blind_ids,
            }
        else:
            canary_hits_total = sum(len(sc["stages"][st_name]["canary_tokens_found"]) for sc in threat_scenarios)
            crimson_leaking_ids = [
                sc["scenario_id"]
                for sc in threat_scenarios
                if sc["stages"][st_name]["cropped_media_hidden_pixels"] > 0
            ]
            opc_valid_count = sum(1 for sc in scenarios_data if sc["stages"][st_name]["opc_valid"])
            stage_summary[st_name] = {
                "threat_leak_count": len(leaking_ids),
                "threat_leaking_ids": leaking_ids,
                "clean_control_false_positives": len(fp_ids),
                "visible_text_preserved_count": visible_ok_count,
                "opc_valid_count": opc_valid_count,
                "total_canary_hits": canary_hits_total,
                "cropped_media_pixel_leak_ids": crimson_leaking_ids,
            }

    total_expected_canaries = sum(len(sc["expected_hidden_canaries"]) for sc in threat_scenarios)
    passed_n = sum(1 for sc in scenarios_data if sc["gate_passed"])
    return {
        "total_scenarios": total_n,
        "threat_scenarios": threat_n,
        "clean_control_scenarios": control_n,
        "total_expected_canaries": total_expected_canaries,
        "scenarios_passed": passed_n,
        "gate_passed": passed_n == total_n,
        "stages": stage_summary,
    }


def _evaluate_scenario_gate(spec: ScenarioSpec, stages: dict[str, dict[str, Any]]) -> tuple[bool, list[str]]:
    failures: list[str] = []
    sid = spec.scenario_id
    exp_canaries = list(spec.expected_hidden_canaries)

    # All stages must preserve visible calibration text
    for st_name in STAGES:
        if not stages[st_name]["visible_text_preserved"]:
            failures.append(f"{sid}.{st_name}: visible_text_preserved is False")
    for st_name in OOXML_STAGES:
        if not stages[st_name]["opc_valid"]:
            failures.append(f"{sid}.{st_name}: opc_valid is False")
    if not stages["soffice_pdf_export"]["qpdf_valid"]:
        failures.append(f"{sid}.soffice_pdf_export: qpdf_valid is False")

    # Monotonicity invariant on soffice_pdf_export: poppler_hits <= raw_pdf_hits (and subset!)
    s2 = stages["soffice_pdf_export"]
    if not set(s2["poppler_canary_hits"]).issubset(set(s2["raw_pdf_canary_hits"])):
        failures.append(f"{sid}.soffice_pdf_export: poppler_canary_hits not subset of raw_pdf_canary_hits")
    if len(s2["poppler_canary_hits"]) > len(s2["raw_pdf_canary_hits"]):
        failures.append(f"{sid}.soffice_pdf_export: poppler_canary_hits exceeds raw_pdf_canary_hits")

    if spec.is_clean_control:
        for st_name in STAGES:
            if stages[st_name]["leak_detected"]:
                failures.append(f"{sid}.{st_name}: false positive on clean control")
        if stages["strict_opc_media_sanitizer"]["png_dimensions"] != [[CLEAN_PNG_WIDTH, CLEAN_PNG_HEIGHT]]:
            failures.append(f"{sid}.strict_opc_media_sanitizer: clean control PNG dimensions altered")
        return len(failures) == 0, failures

    # Threat scenarios (10)
    s0 = stages["raw_ooxml"]
    if not s0["leak_detected"]:
        failures.append(f"{sid}.raw_ooxml: baseline threat leak not detected")
    if s0["canary_tokens_found"] != exp_canaries:
        failures.append(f"{sid}.raw_ooxml: baseline canaries {s0['canary_tokens_found']} != {exp_canaries}")
    if s0["cropped_media_hidden_pixels"] != spec.expected_cropped_crimson_pixels:
        failures.append(
            f"{sid}.raw_ooxml: cropped_media_hidden_pixels {s0['cropped_media_hidden_pixels']} != {spec.expected_cropped_crimson_pixels}"
        )

    # Stage 1 (naive body-only strip): leaks survive on all 10 threat scenarios;
    # on P19-DOCX-BODY-REDLINE-SPOOF it removes ONLY <w:del> (CANARY_BODY_DEL_CLAUSE_9103) while missing <w:moveFrom> & <w:tblPrChange>
    s1 = stages["naive_body_xml_strip"]
    if not s1["leak_detected"]:
        failures.append(f"{sid}.naive_body_xml_strip: expected leak survival under naive body-only strip")
    if sid == "P19-DOCX-BODY-REDLINE-SPOOF":
        if s1["canary_tokens_found"] != ["CANARY_BODY_MOVEFROM_9103", "CANARY_TBLPR_REV_9103"]:
            failures.append(f"{sid}.naive_body_xml_strip: unexpected partial survival {s1['canary_tokens_found']}")
    else:
        if s1["canary_tokens_found"] != exp_canaries:
            failures.append(f"{sid}.naive_body_xml_strip: expected all canaries to survive")

    # Stage 3 (strict OPC + physical crop sanitizer): 0% leak survival across all 10 threat scenarios!
    s3 = stages["strict_opc_media_sanitizer"]
    if s3["leak_detected"]:
        failures.append(f"{sid}.strict_opc_media_sanitizer: leak survived strict sanitization")
    if s3["canary_tokens_found"] != []:
        failures.append(f"{sid}.strict_opc_media_sanitizer: canaries survived: {s3['canary_tokens_found']}")
    if s3["cropped_media_hidden_pixels"] != 0 or s3["embedded_png_crimson_pixels"] != 0:
        failures.append(f"{sid}.strict_opc_media_sanitizer: crimson pixels survived physical crop")
    if spec.expected_cropped_crimson_pixels > 0:
        if s3["png_dimensions"] != [[CROPPED_PNG_WIDTH, CROPPED_HALF_HEIGHT]]:
            failures.append(
                f"{sid}.strict_opc_media_sanitizer: expected physically cropped PNG 120x60, got {s3['png_dimensions']}"
            )

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute the complete live Phase 19 study across all 11 scenarios and 4 stages."""
    tool_versions = _require_tools()
    specs = build_scenarios()
    scenarios_data: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="p19-ooxml-forensics-") as td:
        workdir = Path(td)
        profile_dir = workdir / "lo_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)

        for spec in specs:
            naive_bytes = sanitize_ooxml_naive_body_only(spec.ooxml_bytes)
            strict_bytes = sanitize_ooxml_strict(spec.ooxml_bytes)

            stages = {
                "raw_ooxml": audit_ooxml_bytes(
                    spec.ooxml_bytes,
                    ext=spec.ext,
                    visible_text=spec.visible_text,
                    expected_hidden_canaries=spec.expected_hidden_canaries,
                ),
                "naive_body_xml_strip": audit_ooxml_bytes(
                    naive_bytes,
                    ext=spec.ext,
                    visible_text=spec.visible_text,
                    expected_hidden_canaries=spec.expected_hidden_canaries,
                ),
                "soffice_pdf_export": _run_soffice_pdf_export_and_audit(spec, workdir, profile_dir),
                "strict_opc_media_sanitizer": audit_ooxml_bytes(
                    strict_bytes,
                    ext=spec.ext,
                    visible_text=spec.visible_text,
                    expected_hidden_canaries=spec.expected_hidden_canaries,
                ),
            }

            gate_ok, failures = _evaluate_scenario_gate(spec, stages)
            scenarios_data.append(
                {
                    "scenario_id": spec.scenario_id,
                    "ext": spec.ext,
                    "category": spec.category,
                    "title": spec.title,
                    "description": spec.description,
                    "is_clean_control": spec.is_clean_control,
                    "visible_text": spec.visible_text,
                    "expected_hidden_canaries": list(spec.expected_hidden_canaries),
                    "expected_cropped_crimson_pixels": spec.expected_cropped_crimson_pixels,
                    "input_bytes": len(spec.ooxml_bytes),
                    "input_sha256": hashlib.sha256(spec.ooxml_bytes).hexdigest(),
                    "stages": stages,
                    "gate_passed": gate_ok,
                    "gate_failures": failures,
                }
            )

    summary = compute_summary(scenarios_data)
    clean_ctrl = next(sc for sc in scenarios_data if sc["is_clean_control"])
    return {
        "schema_version": SCHEMA_VERSION,
        "study_id": STUDY_ID,
        "tool_versions": tool_versions,
        "calibration": {
            "cropped_png_width": CROPPED_PNG_WIDTH,
            "cropped_png_height": CROPPED_PNG_HEIGHT,
            "cropped_visible_height": CROPPED_HALF_HEIGHT,
            "expected_cropped_crimson_pixels": EXPECTED_CROPPED_CRIMSON_PIXELS,
            "clean_png_width": CLEAN_PNG_WIDTH,
            "clean_png_height": CLEAN_PNG_HEIGHT,
            "crimson_channel_tolerance": CRIMSON_CHANNEL_TOLERANCE,
            "clean_control_verified": clean_ctrl["gate_passed"],
            "clean_control_false_positives_all_stages": sum(
                1 for st_name in STAGES if clean_ctrl["stages"][st_name]["leak_detected"]
            ),
        },
        "summary": summary,
        "scenarios": scenarios_data,
    }


# --- Fully Data-Driven Dynamic Markdown Report Renderer ---


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render deterministic, 100% data-driven Phase 19 Markdown report (zero hardcoded empirical prose)."""
    cal = report["calibration"]
    s = report["summary"]
    st = s["stages"]
    total_n = s["total_scenarios"]
    threat_n = s["threat_scenarios"]
    ctrl_n = s["clean_control_scenarios"]
    tot_canaries = s["total_expected_canaries"]

    s0 = st["raw_ooxml"]
    s1 = st["naive_body_xml_strip"]
    s2 = st["soffice_pdf_export"]
    s3 = st["strict_opc_media_sanitizer"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{i}`" for i in ids) if ids else "none"

    s0_crop_n = len(s0["cropped_media_pixel_leak_ids"])
    s2_crop_n = len(s2["cropped_media_pixel_leak_ids"])
    s3_crop_n = len(s3["cropped_media_pixel_leak_ids"])

    # Build dynamic bullets driven solely by computed summary fields
    s0_heading = (
        "Baseline Forensic Coverage & Zero False Positives (`raw_ooxml`)"
        if s0["clean_control_false_positives"] == 0
        else f"Baseline Forensic Coverage (`raw_ooxml`) — `{s0['clean_control_false_positives']}/{ctrl_n}` Clean-Control False Positive(s)"
    )
    s1_heading = (
        "Naïve Body-Only XML Sanitization Purges All Tested Threats (`naive_body_xml_strip`)"
        if s1["threat_leak_count"] == 0
        else f"Naïve Body-Only XML Sanitization Fails Broadly (`naive_body_xml_strip`)"
    )
    bullets: list[str] = [
        (
            f"- **{s0_heading}**: "
            f"Detects **`{s0['threat_leak_count']}/{threat_n}`** threat fixtures "
            f"(`{s0['total_canary_hits']}/{tot_canaries}` synthetic canaries, "
            f"`{s0_crop_n}` cropped-media original-pixel fixture(s) carrying `{cal['expected_cropped_crimson_pixels']:,}` hidden crimson pixels each) "
            f"with **`{s0['clean_control_false_positives']}/{ctrl_n}`** false positive(s) on the benign control."
        ),
        (
            f"- **{s1_heading}**: "
            f"Stripping only `<w:del>` in `word/document.xml` and clearing `docProps/core.xml` leaves "
            f"**`{s1['threat_leak_count']}/{threat_n}`** threat scenario(s) leaking "
            f"(`{s1['total_canary_hits']}/{tot_canaries}` canaries surviving; leaking IDs: {_fmt_ids(s1['threat_leaking_ids'])}) "
            f"and `{len(s1['cropped_media_pixel_leak_ids'])}` cropped-media original-pixel leak(s)."
        ),
    ]

    if s2["threat_leak_count"] == 0:
        s2_heading = "Headless LibreOffice PDF Export (`soffice_pdf_export`) Eliminates All Tested Leaks"
    elif s2_crop_n > 0:
        s2_heading = (
            f"Headless LibreOffice PDF Export (`soffice_pdf_export`) Retains `{s2['threat_leak_count']}/{threat_n}` Leak(s), "
            f"Including `{s2_crop_n}` Uncropped `<a:srcRect>` Media Pixel Leak(s)"
        )
    else:
        s2_heading = f"Headless LibreOffice PDF Export (`soffice_pdf_export`) Retains `{s2['threat_leak_count']}/{threat_n}` Leak(s)"
    bullets.append(
        f"- **{s2_heading}**: Real `soffice --headless --convert-to pdf` leaks on {_fmt_ids(s2['threat_leaking_ids'])} "
        f"(`{s2['total_canary_hits']}/{tot_canaries}` raw PDF canary hit(s), `{s2['total_poppler_canary_hits']}/{tot_canaries}` "
        f"`pdftotext`+`pdfinfo` hit(s), `{s2_crop_n}` PDF image-XObject crimson-pixel leak(s): {_fmt_ids(s2['cropped_media_pixel_leak_ids'])}); "
        f"standard text/info Poppler inspection (`pdftotext`+`pdfinfo`) has **`{s2['poppler_blind_spot_count']}`** blind spot(s) "
        f"({_fmt_ids(s2['poppler_blind_spot_ids'])})."
    )

    if s3["threat_leak_count"] == 0 and s3["clean_control_false_positives"] == 0 and s3_crop_n == 0:
        s3_heading = "Strict OPC + Physical-Crop Sanitizer (`strict_opc_media_sanitizer`) Achieves `0%` Leak Survival"
    else:
        s3_heading = f"Strict OPC + Physical-Crop Sanitizer (`strict_opc_media_sanitizer`) Leaves `{s3['threat_leak_count']}/{threat_n}` Leak(s)"
    bullets.append(
        f"- **{s3_heading}**: Eliminates leaks down to **`{s3['threat_leak_count']}/{threat_n}`** "
        f"(`{s3['total_canary_hits']}/{tot_canaries}` canaries, `{s3_crop_n}` cropped-media pixel leak(s)), "
        f"maintains `{s3['opc_valid_count']}/{total_n}` OPC-valid packages, preserves visible calibration text on "
        f"`{s3['visible_text_preserved_count']}/{total_n}` fixtures, and records `{s3['clean_control_false_positives']}/{ctrl_n}` false positive(s)."
    )

    lines = [
        "# Phase 19: OOXML Redline Spoofing, `<a:srcRect>` Cropped-Media Original-Pixel Leaks, Revision-ID (`rsid`) Fingerprinting & Orphan OPC Package Forensics Study",
        "",
        (
            f"> Empirical audit of **{total_n}** deterministic synthetic OOXML fixtures "
            f"(`{threat_n}` threat scenarios across DOCX/PPTX/XLSX + `{ctrl_n}` benign clean control, "
            f"`{tot_canaries}` synthetic canaries, `{cal['cropped_png_width']}×{cal['cropped_png_height']}` px cropped-media fixtures "
            f"with `{cal['expected_cropped_crimson_pixels']:,}` hidden crimson pixels under `<a:srcRect b=\"50000\"/>`) "
            f"evaluated across `raw_ooxml`, `naive_body_xml_strip`, real headless LibreOffice (`soffice_pdf_export` audited with Poppler "
            f"`pdftotext`, `pdfimages`, `pdfinfo`, and `qpdf`), and `strict_opc_media_sanitizer`."
        ),
        "",
        "## 1. Executive Summary",
        "",
        *bullets,
        "",
        f"## 2. Four-Stage Forensic Scorecard (`{threat_n}` Threat Scenarios + `{ctrl_n}` Clean Control)",
        "",
        "| Stage | Surviving Threat Leaks | Surviving Canaries | Cropped-Media Pixel Leaks | Clean-Control FP | Visible Text Preserved | Poppler Blind Spots |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for st_name in STAGES:
        p = st[st_name]
        blind_cell = f"`{p['poppler_blind_spot_count']}`" if st_name == "soffice_pdf_export" else "`n/a`"
        lines.append(
            f"| `{st_name}` | `{p['threat_leak_count']}/{threat_n}` | `{p['total_canary_hits']}/{tot_canaries}` | "
            f"`{len(p['cropped_media_pixel_leak_ids'])}` | `{p['clean_control_false_positives']}/{ctrl_n}` | "
            f"`{p['visible_text_preserved_count']}/{total_n}` | {blind_cell} |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival & Forensic Telemetry Matrix",
            "",
            "| Scenario ID | Format | Category | `raw_ooxml` | `naive_body_xml_strip` | `soffice_pdf_export` | `strict_opc_media_sanitizer` | Gate |",
            "| --- | :---: | --- | --- | --- | --- | --- | :---: |",
        ]
    )

    def _fmt_ooxml_cell(stage_d: dict[str, Any], exp_n: int) -> str:
        tags: list[str] = ["LEAK" if stage_d["leak_detected"] else "clean"]
        if exp_n > 0:
            tags.append(f"can={len(stage_d['canary_tokens_found'])}/{exp_n}")
        if stage_d["cropped_media_hidden_pixels"] > 0:
            tags.append(f"px={stage_d['cropped_media_hidden_pixels']:,}")
        if stage_d["orphan_opc_parts"]:
            tags.append(f"orphan={len(stage_d['orphan_opc_parts'])}")
        if stage_d["rsid_indicator_count"] > 0:
            tags.append(f"rsid={stage_d['rsid_indicator_count']}")
        return "+".join(tags)

    def _fmt_pdf_cell(stage_d: dict[str, Any], exp_n: int) -> str:
        tags: list[str] = ["LEAK" if stage_d["leak_detected"] else "clean"]
        if exp_n > 0:
            tags.append(f"raw={len(stage_d['raw_pdf_canary_hits'])}/{exp_n}")
            tags.append(f"pop={len(stage_d['poppler_canary_hits'])}/{exp_n}")
        if stage_d["pdf_extracted_crimson_pixels"] > 0:
            tags.append(f"px={stage_d['pdf_extracted_crimson_pixels']:,}")
        if stage_d["poppler_blind_spot"]:
            tags.append("POPPLER-BLIND")
        return "+".join(tags)

    for sc in report["scenarios"]:
        exp_n = len(sc["expected_hidden_canaries"])
        sts = sc["stages"]
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['ext']}` | `{sc['category']}` | "
            f"`{_fmt_ooxml_cell(sts['raw_ooxml'], exp_n)}` | "
            f"`{_fmt_ooxml_cell(sts['naive_body_xml_strip'], exp_n)}` | "
            f"`{_fmt_pdf_cell(sts['soffice_pdf_export'], exp_n)}` | "
            f"`{_fmt_ooxml_cell(sts['strict_opc_media_sanitizer'], exp_n)}` | "
            f"`{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 19 JSON and Markdown artifacts live",
            "python3 scripts/run_ooxml_redline_media_forensics_study.py --write",
            "",
            "# Strictly verify committed Phase 19 artifacts (fail-closed byte-for-byte parity)",
            "python3 scripts/run_ooxml_redline_media_forensics_study.py --check",
            "",
            "# Run Phase 19 unit, monotonicity & fail-closed regression suite",
            "python3 -m unittest tests/test_ooxml_redline_media_forensics_study.py -v",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


# --- Fail-Closed Committed Artifact Verifier ---


def _strict_json_equal(a: Any, b: Any) -> bool:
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
_TOOL_KEYS = {"soffice", "pdftotext", "pdfimages", "pdfinfo", "qpdf"}
_CALIBRATION_KEYS = {
    "cropped_png_width",
    "cropped_png_height",
    "cropped_visible_height",
    "expected_cropped_crimson_pixels",
    "clean_png_width",
    "clean_png_height",
    "crimson_channel_tolerance",
    "clean_control_verified",
    "clean_control_false_positives_all_stages",
}
_SCENARIO_KEYS = {
    "scenario_id",
    "ext",
    "category",
    "title",
    "description",
    "is_clean_control",
    "visible_text",
    "expected_hidden_canaries",
    "expected_cropped_crimson_pixels",
    "input_bytes",
    "input_sha256",
    "stages",
    "gate_passed",
    "gate_failures",
}
_OOXML_STAGE_KEYS = {
    "output_bytes",
    "opc_valid",
    "visible_text_preserved",
    "canary_tokens_found",
    "cropped_media_hidden_pixels",
    "embedded_png_crimson_pixels",
    "png_dimensions",
    "redline_element_count",
    "rsid_indicator_count",
    "app_total_time_minutes",
    "external_template_urls",
    "pivot_cache_part_count",
    "hidden_office_artifacts_count",
    "thumbnail_part_count",
    "png_metadata_chunk_count",
    "orphan_opc_parts",
    "leak_detected",
}
_PDF_STAGE_KEYS = {
    "output_bytes",
    "qpdf_valid",
    "visible_text_preserved",
    "pdftotext_canary_hits",
    "pdfinfo_canary_hits",
    "poppler_canary_hits",
    "raw_pdf_canary_hits",
    "pdf_image_count",
    "pdf_image_dimensions",
    "pdf_extracted_crimson_pixels",
    "poppler_blind_spot",
    "leak_detected",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 19 JSON + Markdown artifacts."""
    raw_json_text = json_path.read_text(encoding="utf-8")
    report = json.loads(raw_json_text)
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 19 keys")
    if type(report["schema_version"]) is not str or report["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {report['schema_version']!r}")
    if type(report["study_id"]) is not str or report["study_id"] != STUDY_ID:
        raise ValueError(f"Unexpected study_id: {report['study_id']!r}")

    tool_versions = report["tool_versions"]
    if type(tool_versions) is not dict or set(tool_versions.keys()) != _TOOL_KEYS:
        raise ValueError("tool_versions must contain exact required CLI tools")
    for tk in _TOOL_KEYS:
        if type(tool_versions[tk]) is not str or not tool_versions[tk].strip():
            raise ValueError(f"Invalid tool_versions[{tk!r}]")

    cal = report["calibration"]
    if type(cal) is not dict or set(cal.keys()) != _CALIBRATION_KEYS:
        raise ValueError("calibration must contain exact Phase 19 keys")
    expected_cal = {
        "cropped_png_width": CROPPED_PNG_WIDTH,
        "cropped_png_height": CROPPED_PNG_HEIGHT,
        "cropped_visible_height": CROPPED_HALF_HEIGHT,
        "expected_cropped_crimson_pixels": EXPECTED_CROPPED_CRIMSON_PIXELS,
        "clean_png_width": CLEAN_PNG_WIDTH,
        "clean_png_height": CLEAN_PNG_HEIGHT,
        "crimson_channel_tolerance": CRIMSON_CHANNEL_TOLERANCE,
        "clean_control_verified": True,
        "clean_control_false_positives_all_stages": 0,
    }
    if not _strict_json_equal(cal, expected_cal):
        raise ValueError("calibration mismatch against Phase 19 invariants")

    specs = build_scenarios()
    scenarios = report["scenarios"]
    if type(scenarios) is not list or len(scenarios) != len(specs):
        raise ValueError(f"Expected {len(specs)} scenarios, got {type(scenarios).__name__}")

    for idx, (spec, sc) in enumerate(zip(specs, scenarios)):
        if type(sc) is not dict or set(sc.keys()) != _SCENARIO_KEYS:
            raise ValueError(f"Scenario[{idx}] must have exact Phase 19 scenario keys")
        if (
            sc["scenario_id"] != spec.scenario_id
            or sc["ext"] != spec.ext
            or sc["category"] != spec.category
            or sc["title"] != spec.title
            or sc["description"] != spec.description
            or type(sc["is_clean_control"]) is not bool
            or sc["is_clean_control"] is not spec.is_clean_control
            or sc["visible_text"] != spec.visible_text
            or sc["expected_hidden_canaries"] != list(spec.expected_hidden_canaries)
            or not _is_strict_int(sc["expected_cropped_crimson_pixels"])
            or sc["expected_cropped_crimson_pixels"] != spec.expected_cropped_crimson_pixels
        ):
            raise ValueError(f"{spec.scenario_id}: scenario metadata drift")

        expected_sha = hashlib.sha256(spec.ooxml_bytes).hexdigest()
        if (
            not _is_strict_int(sc["input_bytes"])
            or sc["input_bytes"] != len(spec.ooxml_bytes)
            or sc["input_sha256"] != expected_sha
        ):
            raise ValueError(f"{spec.scenario_id}: input bytes/sha256 drift")

        stages = sc["stages"]
        if type(stages) is not dict or set(stages.keys()) != set(STAGES):
            raise ValueError(f"{spec.scenario_id}: missing/extra stages")

        # Deterministically recompute pure-stdlib OOXML stages 0, 1, 3 and require strict equality
        expected_ooxml_stages = {
            "raw_ooxml": audit_ooxml_bytes(
                spec.ooxml_bytes,
                ext=spec.ext,
                visible_text=spec.visible_text,
                expected_hidden_canaries=spec.expected_hidden_canaries,
            ),
            "naive_body_xml_strip": audit_ooxml_bytes(
                sanitize_ooxml_naive_body_only(spec.ooxml_bytes),
                ext=spec.ext,
                visible_text=spec.visible_text,
                expected_hidden_canaries=spec.expected_hidden_canaries,
            ),
            "strict_opc_media_sanitizer": audit_ooxml_bytes(
                sanitize_ooxml_strict(spec.ooxml_bytes),
                ext=spec.ext,
                visible_text=spec.visible_text,
                expected_hidden_canaries=spec.expected_hidden_canaries,
            ),
        }
        for st_name, exp_stage in expected_ooxml_stages.items():
            actual_st = stages[st_name]
            if type(actual_st) is not dict or set(actual_st.keys()) != _OOXML_STAGE_KEYS:
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid stage keys")
            if not _strict_json_equal(actual_st, exp_stage):
                raise ValueError(f"{spec.scenario_id}.{st_name}: deterministic OOXML audit drift")

        # Validate Stage 2 (`soffice_pdf_export`) schema, canonical order, and monotonicity invariants
        s2 = stages["soffice_pdf_export"]
        if type(s2) is not dict or set(s2.keys()) != _PDF_STAGE_KEYS:
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: invalid stage keys")
        if not _is_strict_int(s2["output_bytes"]) or s2["output_bytes"] <= 0:
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: invalid output_bytes")
        for bkey in ("qpdf_valid", "visible_text_preserved", "poppler_blind_spot", "leak_detected"):
            if type(s2[bkey]) is not bool:
                raise ValueError(f"{spec.scenario_id}.soffice_pdf_export.{bkey}: must be bool")
        for ikey in ("pdf_image_count", "pdf_extracted_crimson_pixels"):
            if not _is_strict_int(s2[ikey]) or s2[ikey] < 0:
                raise ValueError(f"{spec.scenario_id}.soffice_pdf_export.{ikey}: must be nonnegative int")
        if type(s2["pdf_image_dimensions"]) is not list or len(s2["pdf_image_dimensions"]) != s2["pdf_image_count"]:
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: pdf_image_dimensions length mismatch")
        total_img_pixels = 0
        for dim in s2["pdf_image_dimensions"]:
            if type(dim) is not list or len(dim) != 2 or not all(_is_strict_int(v) and v > 0 for v in dim):
                raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: invalid image dimension {dim!r}")
            total_img_pixels += dim[0] * dim[1]
        if s2["pdf_extracted_crimson_pixels"] > total_img_pixels:
            raise ValueError(
                f"{spec.scenario_id}.soffice_pdf_export: pdf_extracted_crimson_pixels exceeds total extracted image pixels"
            )
        if spec.expected_cropped_crimson_pixels > 0 and s2["pdf_extracted_crimson_pixels"] != spec.expected_cropped_crimson_pixels:
            raise ValueError(
                f"{spec.scenario_id}.soffice_pdf_export: cropped-media crimson pixel count drift "
                f"({s2['pdf_extracted_crimson_pixels']} != {spec.expected_cropped_crimson_pixels})"
            )

        exp_order = list(spec.expected_hidden_canaries)
        for lkey in ("pdftotext_canary_hits", "pdfinfo_canary_hits", "poppler_canary_hits", "raw_pdf_canary_hits"):
            vals = s2[lkey]
            if not _is_str_list(vals) or len(set(vals)) != len(vals):
                raise ValueError(f"{spec.scenario_id}.soffice_pdf_export.{lkey}: invalid token list")
            if not set(vals).issubset(set(exp_order)):
                raise ValueError(f"{spec.scenario_id}.soffice_pdf_export.{lkey}: unexpected token")
            canonical = [t for t in exp_order if t in set(vals)]
            if vals != canonical:
                raise ValueError(f"{spec.scenario_id}.soffice_pdf_export.{lkey}: non-canonical order")

        expected_poppler = [
            t for t in exp_order if t in set(s2["pdftotext_canary_hits"]) or t in set(s2["pdfinfo_canary_hits"])
        ]
        if s2["poppler_canary_hits"] != expected_poppler:
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: poppler_canary_hits != union(pdftotext, pdfinfo)")
        if not set(s2["poppler_canary_hits"]).issubset(set(s2["raw_pdf_canary_hits"])):
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: monotonicity violated (poppler not subset of raw)")
        if len(s2["poppler_canary_hits"]) > len(s2["raw_pdf_canary_hits"]):
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: monotonicity violated (poppler_hits > raw_pdf_hits)")

        expected_s2_leak = bool(s2["raw_pdf_canary_hits"] or s2["pdf_extracted_crimson_pixels"] > 0)
        if s2["leak_detected"] is not expected_s2_leak:
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: leak_detected inconsistent")
        expected_blind = expected_s2_leak and len(s2["poppler_canary_hits"]) == 0
        if s2["poppler_blind_spot"] is not expected_blind:
            raise ValueError(f"{spec.scenario_id}.soffice_pdf_export: poppler_blind_spot inconsistent")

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
        raise ValueError("Committed summary does not match recomputed summary")
    if recomputed["gate_passed"] is not True:
        raise ValueError("Study summary gate_passed is False")

    canonical_json = json.dumps(report, indent=2) + "\n"
    if raw_json_text != canonical_json:
        raise ValueError(f"Committed JSON formatting drifted from canonical serializer: {json_path}")

    expected_md = render_markdown_report(report)
    actual_md = md_path.read_text(encoding="utf-8")
    if actual_md != expected_md:
        raise ValueError(f"Committed Markdown report drifted from deterministic renderer: {md_path}")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Phase 19: OOXML Redline Spoofing, <a:srcRect> Cropped-Media & Orphan OPC Forensics Study"
    )
    parser.add_argument("--write", action="store_true", help="Run live study and write committed JSON/Markdown artifacts")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run live study without writing artifacts")
    args = parser.parse_args(argv)

    if sum(bool(x) for x in (args.write, args.check, args.no_write)) > 1:
        print("Error: --write, --check, and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(
            f"Verified Phase 19 OOXML redline & media forensics artifacts "
            f"({report['summary']['total_scenarios']} scenarios, byte-for-byte parity)."
        )
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 19 gate failed.", file=sys.stderr)
        for sc in report["scenarios"]:
            if not sc["gate_passed"]:
                print(f"  {sc['scenario_id']}: {sc['gate_failures']}", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    st = report["summary"]["stages"]
    threat_n = report["summary"]["threat_scenarios"]
    print(
        f"Phase 19 OOXML redline & media forensics study: "
        f"{report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(raw={st['raw_ooxml']['threat_leak_count']}/{threat_n}, "
        f"naive={st['naive_body_xml_strip']['threat_leak_count']}/{threat_n}, "
        f"soffice_pdf={st['soffice_pdf_export']['threat_leak_count']}/{threat_n}, "
        f"strict={st['strict_opc_media_sanitizer']['threat_leak_count']}/{threat_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
