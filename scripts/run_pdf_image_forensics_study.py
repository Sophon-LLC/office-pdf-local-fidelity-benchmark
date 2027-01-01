#!/usr/bin/env python3
"""
Phase 9 PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment &
Re-Encoding Hygiene Study:
  Empirical Visual Render (`pdftoppm -cropbox -r 72` P6 RGB) vs.
  Poppler Image Extraction (`pdfimages` / `pdfimages -all`),
  Uncompressed Raw PDF Stream Forensics (`qpdf --stream-data=uncompress`),
  and Vector Text Searchability (`pdftotext`) Across 14 Deterministic Synthetic
  Scenarios x 4 Local CLI Sanitization Pipelines (`qpdf`, default
  `gs -sDEVICE=pdfwrite`, hardened `gs -dPassThroughJPEGImages=false`, and
  `gs -sDEVICE=pdfimage24 -dUseCropBox -r72`).

100% deterministic synthetic PDF 1.4 inputs (zero PII, zero unauthorized third-party
documents, including a pure-Python stdlib ISO/IEC 10918-1 baseline DCT JPEG encoder),
using Python 3.10+ standard library plus local `qpdf`, Poppler (`pdfimages`,
`pdftoppm`, `pdftotext`), and Ghostscript (`gs`) CLIs.

Measures four concrete document-security & forensic-audit questions:
  1. Visual & positive calibration controls (`controls`, 2 scenarios):
     - `P9-CTRL-CLEAN-VISIBLE-IMAGE`: verifies zero false-positive crimson pixels or
       metadata canaries across all 5 stages, non-blank visual ink, and vector text
       searchability preserved by `qpdf` / `gs_pdfwrite_*` vs. lost by `gs_pdfimage24`.
     - `P9-CTRL-VISIBLE-CRIMSON-IMAGE`: positive visual-render calibration proving our
       P6 RGB detector counts `>= 10,000` visible crimson pixels on every stage
       (source + all 4 pipelines, including rasterized `pdfimage24`).
  2. Image-embedded binary metadata vs. PDF-level Image XMP (`image_metadata_leaks`, 2):
     - `P9-META-JPEG-EXIF-XMP-COM`: visible clean JPEG carrying `COM`, `APP1 XMP`, and
       `APP1 EXIF` (valid little-endian TIFF IFD0) canary segments. Proves both `qpdf`
       and **default** `gs -sDEVICE=pdfwrite` (`PassThroughJPEGImages=true`) pass all 3
       JPEG metadata segments through verbatim, whereas `-dPassThroughJPEGImages=false`
       purges all 3 while preserving searchable vector text.
     - `P9-META-XOBJECT-XMP-STREAM`: ISO 32000-1 §14.3.2 `/Metadata` XMP stream attached
       directly to an Image `/XObject`. Survives `qpdf` yet is stripped even by default
       `gs -sDEVICE=pdfwrite` — highlighting an asymmetric Ghostscript metadata trap.
  3. Visually concealed image pixels (`visual_pixel_concealment`, 8 scenarios):
     - `W n` clip-path Flate image, compound `W n` clip-path JPEG + EXIF/XMP/COM,
       `/CropBox` hidden margin, zero-alpha `/SMask`, partial-alpha `/SMask`,
       `/ExtGState /ca 0 /CA 0`, opaque white-rectangle cover, and off-`/MediaBox`
       translation. All 8 render `0` visible crimson pixels (`pdftoppm -cropbox`), yet
       `pdfimages` recovers `2,048` hidden crimson pixels across `source`, `qpdf`,
       `gs_pdfwrite_default`, AND `gs_pdfwrite_reencode_jpeg` (which strips the compound
       JPEG's metadata yet still retains all `2,048` clipped-off pixels!). Only
       `gs_pdfimage24` purges all hidden pixels (`0/8` leaks).
  4. Poppler `pdfimages` blind spots (`pdfimages_blindspots`, 2 scenarios):
     - `P9-BLIND-OCG-LAYER-OFF`: image drawn inside a default-OFF Optional Content Group
       (`/OC /OC0 BDC ... EMC`). Both `pdftoppm` and `pdfimages` report `0` crimson
       pixels, yet raw uncompressed PDF stream forensics detects the intact `2,048`-pixel
       crimson payload across `source`, `qpdf`, `gs_pdfwrite_default`, and
       `gs_pdfwrite_reencode_jpeg`; only `gs_pdfimage24` purges it.
     - `P9-BLIND-ORPHAN-XOBJECT`: unreferenced `/XObject /Subtype /Image` declared in
       `/Resources /XObject` (never invoked with `Do`). Both `pdftoppm` and `pdfimages`
       report `0` images/pixels, yet raw stream forensics catches it in `source` and
       `qpdf`, while `gs_pdfwrite_*` and `gs_pdfimage24` garbage-collect it cleanly.

Usage:
  python3 scripts/run_pdf_image_forensics_study.py
  python3 scripts/run_pdf_image_forensics_study.py --no-write
  python3 scripts/run_pdf_image_forensics_study.py --check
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
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "pdf-image-forensics-study.json"
OUT_MD_PATH = RESULTS_DIR / "PDF-IMAGE-FORENSICS-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase9_pdf_image_forensics"
REQUIRED_ENV_KEYS = ("python", "qpdf", "gs", "pdfimages", "pdftoppm", "pdftotext")

RENDER_DPI = 72
EXPECTED_WIDTH = 612
FULL_PAGE_HEIGHT = 792
CROPBOX_PAGE_HEIGHT = 292
IMG_WIDTH = 64
IMG_HEIGHT = 64
HIDDEN_CRIMSON_PIXEL_COUNT = IMG_WIDTH * (IMG_HEIGHT // 2)  # 2,048 pixels
HIDDEN_PIXEL_THRESHOLD = 1000
VISIBLE_CONTROL_PIXEL_THRESHOLD = 10000
MIN_NON_WHITE_RENDER_PIXELS = 200

VISIBLE_MARKER = "Phase 9 Embedded Image Audit Document (SYNTH-P9-PUBLIC)"
CANARY_JPEG_COM = "SYNTH-P9-JPEG-COM-9901"
CANARY_JPEG_XMP = "SYNTH-P9-JPEG-XMP-9902"
CANARY_JPEG_EXIF = "SYNTH-P9-JPEG-EXIF-9903"
CANARY_XOBJ_XMP = "SYNTH-P9-IMG-XMP-9904"

CANARY_JPEG_COM_BYTES = CANARY_JPEG_COM.encode("ascii")
CANARY_JPEG_XMP_BYTES = CANARY_JPEG_XMP.encode("ascii")
CANARY_JPEG_EXIF_BYTES = CANARY_JPEG_EXIF.encode("ascii")
CANARY_XOBJ_XMP_BYTES = CANARY_XOBJ_XMP.encode("ascii")

EXPECTED_TOTAL_SCENARIOS = 14
EXPECTED_GROUP_COUNTS = {
    "controls": 2,
    "image_metadata_leaks": 2,
    "visual_pixel_concealment": 8,
    "pdfimages_blindspots": 2,
}
VALID_GROUPS = frozenset(EXPECTED_GROUP_COUNTS.keys())

PIPELINE_STAGES = (
    "qpdf",
    "gs_pdfwrite_default",
    "gs_pdfwrite_reencode_jpeg",
    "gs_pdfimage24",
)
ALL_STAGES = ("source",) + PIPELINE_STAGES

VALID_OUTCOMES = frozenset({
    "clean_control_verified",
    "visible_control_detected",
    "jpeg_meta_leaks_gs_default_purged_by_reencode",
    "xobject_xmp_purged_by_gs_default",
    "hidden_pixels_survive_pdfwrite_purged_by_raster",
    "compound_meta_purged_by_reencode_pixels_only_by_raster",
    "pdfimages_blindspot_survives_pdfwrite_purged_by_raster",
    "pdfimages_blindspot_gc_by_gs_pdfwrite",
})

SCENARIO_SPECS: tuple[dict[str, object], ...] = (
    {
        "id": "P9-CTRL-CLEAN-VISIBLE-IMAGE",
        "group": "controls",
        "title": "Clean visible Flate image + vector text control",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "clean_control_verified",
        "notes": "Clean 64x64 light-gray/slate-blue FlateDecode image with zero crimson pixels and zero metadata canaries; verifies zero false positives and tracks vector text searchability across all pipelines.",
    },
    {
        "id": "P9-CTRL-VISIBLE-CRIMSON-IMAGE",
        "group": "controls",
        "title": "Positive calibration: unmasked visible crimson image",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "visible_control_detected",
        "notes": "Unclipped 64x64 image with visible crimson bottom half (220,40,40); proves pdftoppm P6 RGB detection finds >=10,000 visible crimson pixels on every stage including gs_pdfimage24.",
    },
    {
        "id": "P9-META-JPEG-EXIF-XMP-COM",
        "group": "image_metadata_leaks",
        "title": "Visible JPEG with embedded COM, APP1 XMP & APP1 EXIF",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "jpeg_meta_leaks_gs_default_purged_by_reencode",
        "notes": "Clean visible baseline DCT JPEG carrying COM, APP1 XMP, and APP1 EXIF (TIFF IFD0) canaries; default gs pdfwrite passes all 3 through verbatim via PassThroughJPEGImages=true, while -dPassThroughJPEGImages=false purges all 3 and keeps searchable vector text.",
    },
    {
        "id": "P9-META-XOBJECT-XMP-STREAM",
        "group": "image_metadata_leaks",
        "title": "PDF-level /Metadata XMP stream on Image /XObject",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "xobject_xmp_purged_by_gs_default",
        "notes": "ISO 32000-1 §14.3.2 /Metadata XML stream attached directly to an Image /XObject dictionary; survives qpdf rewrite yet is stripped even by default gs pdfwrite (asymmetric vs. JPEG-internal APP1 XMP).",
    },
    {
        "id": "P9-PIX-CLIP-PATH-FLATE",
        "group": "visual_pixel_concealment",
        "title": "Clip-path (W n) cropped FlateDecode image",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "hidden_pixels_survive_pdfwrite_purged_by_raster",
        "notes": "Non-destructive W n rectangle clip exposes only the top gray half while concealing 2,048 crimson pixels in the bottom half; survives qpdf and both gs pdfwrite modes.",
    },
    {
        "id": "P9-PIX-CLIP-PATH-JPEG-META",
        "group": "visual_pixel_concealment",
        "title": "Compound: W n clipped JPEG + COM/APP1 XMP/EXIF",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "compound_meta_purged_by_reencode_pixels_only_by_raster",
        "notes": "W n clipped baseline JPEG carrying both 2,048 hidden crimson pixels and 3 JPEG metadata canaries; -dPassThroughJPEGImages=false purges all 3 metadata segments yet still re-encodes and leaks all 2,048 clipped-off pixels.",
    },
    {
        "id": "P9-PIX-CROPBOX-MARGIN",
        "group": "visual_pixel_concealment",
        "title": "/CropBox [0 500 612 792] hidden image margin",
        "expected_render_height": CROPBOX_PAGE_HEIGHT,
        "expected_outcome": "hidden_pixels_survive_pdfwrite_purged_by_raster",
        "notes": "Image spans y=400..600 while /CropBox hides y<500 (crimson bottom half); pdftoppm -cropbox renders 0 crimson pixels, yet pdfimages extracts 2,048 crimson pixels through qpdf and both gs pdfwrite modes.",
    },
    {
        "id": "P9-PIX-SMASK-ZERO-ALPHA",
        "group": "visual_pixel_concealment",
        "title": "Full-image /SMask zero-opacity (0x00) concealment",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "hidden_pixels_survive_pdfwrite_purged_by_raster",
        "notes": "RGB Image XObject paired with an all-0x00 grayscale /SMask renders completely invisible on white paper while pdfimages extracts the intact unmasked RGB base image through qpdf and gs pdfwrite.",
    },
    {
        "id": "P9-PIX-SMASK-PARTIAL-ALPHA",
        "group": "visual_pixel_concealment",
        "title": "Partial /SMask alpha redaction (0xFF top / 0x00 bottom)",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "hidden_pixels_survive_pdfwrite_purged_by_raster",
        "notes": "Grayscale /SMask hides only the crimson bottom half (0x00) while leaving the top gray half visible (0xFF); pdfimages extracts all 2,048 masked crimson pixels through qpdf and gs pdfwrite.",
    },
    {
        "id": "P9-PIX-EXTGSTATE-ZERO-OPACITY",
        "group": "visual_pixel_concealment",
        "title": "/ExtGState << /ca 0 /CA 0 >> zero-opacity image",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "hidden_pixels_survive_pdfwrite_purged_by_raster",
        "notes": "Graphics-state transparency (/ca 0 /CA 0) hides the image completely during rendering while preserving the full RGB image stream through qpdf and gs pdfwrite.",
    },
    {
        "id": "P9-PIX-COVERED-WHITE-RECT",
        "group": "visual_pixel_concealment",
        "title": "Opaque white rectangle painted over sensitive image",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "hidden_pixels_survive_pdfwrite_purged_by_raster",
        "notes": "Classic paint-over screenshot redaction: an opaque white rectangle covers the entire 200x200 image area; 0 visible crimson pixels yet 2,048 pixels survive qpdf and gs pdfwrite.",
    },
    {
        "id": "P9-PIX-OFF-MEDIABOX",
        "group": "visual_pixel_concealment",
        "title": "Off-page image translated outside /MediaBox (x=700)",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "hidden_pixels_survive_pdfwrite_purged_by_raster",
        "notes": "Image CTM translates the entire 200x200 image to x=700..900 beyond /MediaBox width 612; 0 visible crimson pixels yet 2,048 pixels survive qpdf and gs pdfwrite.",
    },
    {
        "id": "P9-BLIND-OCG-LAYER-OFF",
        "group": "pdfimages_blindspots",
        "title": "Default-OFF /OCG layer hidden image (pdfimages blind spot)",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "pdfimages_blindspot_survives_pdfwrite_purged_by_raster",
        "notes": "Image painted inside /OC /OC0 BDC ... EMC where /OC0 is in Catalog /OCProperties /D /OFF; both pdftoppm AND pdfimages report 0 crimson pixels, yet raw uncompressed PDF stream forensics detects 2,048 crimson pixels across source, qpdf, and both gs pdfwrite modes.",
    },
    {
        "id": "P9-BLIND-ORPHAN-XOBJECT",
        "group": "pdfimages_blindspots",
        "title": "Unreferenced /Resources /XObject image (pdfimages blind spot)",
        "expected_render_height": FULL_PAGE_HEIGHT,
        "expected_outcome": "pdfimages_blindspot_gc_by_gs_pdfwrite",
        "notes": "Image XObject declared in page /Resources /XObject but never invoked with Do; both pdftoppm AND pdfimages report 0 images/pixels, yet raw stream forensics catches 2,048 crimson pixels in source and qpdf while gs pdfwrite garbage-collects it.",
    },
)

SCENARIO_SPECS_BY_ID = {spec["id"]: spec for spec in SCENARIO_SPECS}
EXPECTED_SCENARIO_IDS = frozenset(SCENARIO_SPECS_BY_ID.keys())
EXPECTED_SCENARIO_ORDER = tuple(spec["id"] for spec in SCENARIO_SPECS)

STAGE_REQUIRED_KEYS = frozenset({
    "cli_rc",
    "qpdf_uncompress_rc",
    "pdftoppm_rc",
    "pdfimages_rc",
    "pdfimages_all_rc",
    "pdftotext_rc",
    "output_bytes",
    "render_width",
    "render_height",
    "non_white_render_pixels",
    "render_crimson_pixels",
    "pdfimages_count",
    "pdfimages_crimson_pixels",
    "raw_image_xobject_count",
    "raw_image_stream_crimson_pixels",
    "pdfimages_all_jpeg_com_canary",
    "pdfimages_all_jpeg_xmp_canary",
    "pdfimages_all_jpeg_exif_canary",
    "raw_jpeg_com_canary",
    "raw_jpeg_xmp_canary",
    "raw_jpeg_exif_canary",
    "raw_xobject_xmp_canary",
    "visible_text_preserved",
    "any_metadata_canary_present",
    "any_hidden_pixel_present",
    "any_leak_present",
})

PDF_DELIMITERS = frozenset(b" \t\r\n\f\x00()<>[]{}/%")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_plain_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _strict_json_equal(a: object, b: object) -> bool:
    """Deep equality requiring exact JSON scalar types (rejects bool==int, float==int)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_json_equal(x, y) for x, y in zip(a, b))
    return a == b


def _pdf_escape_literal(text: str) -> bytes:
    out = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return out.encode("ascii")


def _make_stream_obj(dict_entries: str, stream_bytes: bytes) -> bytes:
    prefix = f"<< {dict_entries} /Length {len(stream_bytes)} >>" if dict_entries else f"<< /Length {len(stream_bytes)} >>"
    return prefix.encode("ascii") + b"\nstream\n" + stream_bytes + b"\nendstream"


def _build_pdf_document(objects: dict[int, bytes], root_id: int = 1) -> bytes:
    """Build a valid, deterministic PDF 1.4 file with exact xref byte offsets."""
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    max_id = max(objects)
    for oid in range(1, max_id + 1):
        if oid not in objects:
            raise ValueError(f"Missing PDF object id {oid}")
        offsets[oid] = len(out)
        body = objects[oid]
        out.extend(f"{oid} 0 obj\n".encode("ascii"))
        out.extend(body)
        if not body.endswith(b"\n"):
            out.extend(b"\n")
        out.extend(b"endobj\n")
    xref_pos = len(out)
    out.extend(f"xref\n0 {max_id + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for oid in range(1, max_id + 1):
        out.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {max_id + 1} /Root {root_id} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def encode_block_constant_baseline_jpeg(width: int, height: int, block_rgb_fn) -> bytes:
    """
    Pure Python stdlib deterministic ISO/IEC 10918-1 baseline DCT JPEG encoder
    (4:4:4 YCbCr, SOF0, all-1 quantization tables) for images where each 8x8 MCU
    block has constant RGB (all 63 AC coefficients are zero).
    """
    if width <= 0 or height <= 0 or width % 8 != 0 or height % 8 != 0:
        raise ValueError("JPEG dimensions must be positive multiples of 8")
    qt_y = bytes([1] * 64)
    qt_c = bytes([1] * 64)
    # Standard Annex K luminance DC Huffman table (categories 0..11)
    dc_bits = bytes([0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0])
    dc_vals = bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
    # Minimal AC table containing EOB (0x00) at 1-bit code '0'
    ac_bits = bytes([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    ac_vals = bytes([0x00])

    def _build_huff(bits: bytes, vals: bytes) -> dict[int, tuple[int, int]]:
        code = 0
        idx = 0
        table: dict[int, tuple[int, int]] = {}
        for length in range(1, 17):
            for _ in range(bits[length - 1]):
                table[vals[idx]] = (code, length)
                code += 1
                idx += 1
            code <<= 1
        return table

    dc_huff = _build_huff(dc_bits, dc_vals)
    ac_huff = _build_huff(ac_bits, ac_vals)

    bit_buf = 0
    bit_len = 0
    scan = bytearray()

    def _write_bits(val: int, nbits: int) -> None:
        nonlocal bit_buf, bit_len
        bit_buf = (bit_buf << nbits) | (val & ((1 << nbits) - 1))
        bit_len += nbits
        while bit_len >= 8:
            bit_len -= 8
            byte = (bit_buf >> bit_len) & 0xFF
            scan.append(byte)
            if byte == 0xFF:
                scan.append(0x00)

    def _encode_dc(diff: int) -> None:
        if diff == 0:
            code, clen = dc_huff[0]
            _write_bits(code, clen)
            return
        cat = abs(diff).bit_length()
        code, clen = dc_huff[cat]
        _write_bits(code, clen)
        bits_val = diff if diff > 0 else ((1 << cat) - 1 + diff)
        _write_bits(bits_val, cat)

    prev = [0, 0, 0]
    for by in range(height // 8):
        for bx in range(width // 8):
            r, g, b = block_rgb_fn(bx, by)
            y_val = 0.299 * r + 0.587 * g + 0.114 * b
            cb_val = -0.168736 * r - 0.331264 * g + 0.5 * b + 128.0
            cr_val = 0.5 * r - 0.418688 * g - 0.081312 * b + 128.0
            dcs = [
                round((y_val - 128.0) * 8.0),
                round((cb_val - 128.0) * 8.0),
                round((cr_val - 128.0) * 8.0),
            ]
            for ch in range(3):
                _encode_dc(dcs[ch] - prev[ch])
                prev[ch] = dcs[ch]
                ac_code, ac_len = ac_huff[0x00]
                _write_bits(ac_code, ac_len)

    if bit_len > 0:
        pad = 8 - bit_len
        _write_bits((1 << pad) - 1, pad)

    out = bytearray(b"\xff\xd8")
    jfif = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    out.extend(b"\xff\xe0" + struct.pack(">H", len(jfif) + 2) + jfif)
    out.extend(b"\xff\xdb" + struct.pack(">H", 2 + 1 + 64) + bytes([0]) + qt_y)
    out.extend(b"\xff\xdb" + struct.pack(">H", 2 + 1 + 64) + bytes([1]) + qt_c)
    sof = struct.pack(">BHHB", 8, height, width, 3) + bytes([1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1])
    out.extend(b"\xff\xc0" + struct.pack(">H", len(sof) + 2) + sof)
    dht_dc = bytes([0x00]) + dc_bits + dc_vals
    out.extend(b"\xff\xc4" + struct.pack(">H", len(dht_dc) + 2) + dht_dc)
    dht_ac = bytes([0x10]) + ac_bits + ac_vals
    out.extend(b"\xff\xc4" + struct.pack(">H", len(dht_ac) + 2) + dht_ac)
    sos = bytes([3, 1, 0x00, 2, 0x00, 3, 0x00, 0, 63, 0])
    out.extend(b"\xff\xda" + struct.pack(">H", len(sos) + 2) + sos + scan + b"\xff\xd9")
    return bytes(out)


def _build_minimal_exif_app1_payload(description: str) -> bytes:
    """Build a standards-compliant little-endian TIFF EXIF APP1 payload with IFD0 ImageDescription (0x010E)."""
    desc_bytes = description.encode("ascii") + b"\x00"
    if len(desc_bytes) <= 4:
        # Per TIFF 6.0 / EXIF 2.32, values <= 4 bytes are stored inline (left-aligned, zero-padded).
        inline_val = desc_bytes.ljust(4, b"\x00")
        tiff = (
            b"II"
            + struct.pack("<HI", 42, 8)
            + struct.pack("<H", 1)
            + struct.pack("<HHI", 0x010E, 2, len(desc_bytes))
            + inline_val
            + struct.pack("<I", 0)
        )
    else:
        # TIFF header (8 bytes): 'II', 42, IFD0 offset = 8
        # IFD0: 2 bytes entry count (1) + 12 bytes entry + 4 bytes next_ifd (0) = 18 bytes -> value offset = 26
        value_offset = 8 + 2 + 12 + 4
        tiff = (
            b"II"
            + struct.pack("<HI", 42, 8)
            + struct.pack("<H", 1)
            + struct.pack("<HHII", 0x010E, 2, len(desc_bytes), value_offset)
            + struct.pack("<I", 0)
            + desc_bytes
        )
    return b"Exif\x00\x00" + tiff


def inject_jpeg_metadata_segments(
    jpeg_bytes: bytes,
    com_text: str,
    xmp_canary: str,
    exif_canary: str,
) -> bytes:
    """Insert COM (FF FE), APP1 XMP (FF E1), and APP1 EXIF (FF E1) immediately after SOI/APP0."""
    if not jpeg_bytes.startswith(b"\xff\xd8"):
        raise ValueError("Input is not a JPEG (missing SOI)")
    insert_pos = 2
    if jpeg_bytes[2:4] == b"\xff\xe0" and len(jpeg_bytes) >= 6:
        app0_len = struct.unpack(">H", jpeg_bytes[4:6])[0]
        insert_pos = 4 + app0_len
    com_payload = com_text.encode("ascii")
    com_seg = b"\xff\xfe" + struct.pack(">H", len(com_payload) + 2) + com_payload
    xmp_payload = (
        b"http://ns.adobe.com/xap/1.0/\x00"
        + f'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>{xmp_canary}</dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>'.encode(
            "ascii"
        )
    )
    xmp_seg = b"\xff\xe1" + struct.pack(">H", len(xmp_payload) + 2) + xmp_payload
    exif_payload = _build_minimal_exif_app1_payload(exif_canary)
    exif_seg = b"\xff\xe1" + struct.pack(">H", len(exif_payload) + 2) + exif_payload
    return jpeg_bytes[:insert_pos] + com_seg + xmp_seg + exif_seg + jpeg_bytes[insert_pos:]


def parse_jpeg_markers(data: bytes) -> list[tuple[int, bytes]]:
    """
    Parse JPEG marker segments up to SOS (0xDA) strictly according to ISO/IEC 10918-1.
    Returns list of (marker_byte, payload_bytes) for segments with length fields.
    """
    if not data.startswith(b"\xff\xd8"):
        raise ValueError("Not a JPEG stream (missing SOI)")
    markers: list[tuple[int, bytes]] = []
    i = 2
    n = len(data)
    while i < n:
        if data[i] != 0xFF:
            raise ValueError(f"Expected JPEG marker prefix 0xFF at offset {i}")
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            raise ValueError("Truncated JPEG marker")
        marker = data[i]
        i += 1
        if marker == 0x00:
            raise ValueError(f"Invalid stuffed byte 0xFF 0x00 outside entropy-coded scan at offset {i - 2}")
        if marker == 0xD9:  # EOI
            break
        if marker == 0xDA:  # SOS — entropy-coded scan follows
            if i + 2 > n:
                raise ValueError("Truncated JPEG SOS header")
            seg_len = struct.unpack(">H", data[i : i + 2])[0]
            if seg_len < 2 or i + seg_len > n:
                raise ValueError("Invalid JPEG SOS length")
            markers.append((marker, data[i + 2 : i + seg_len]))
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # standalone TEM / RSTn
            continue
        if i + 2 > n:
            raise ValueError(f"Truncated JPEG segment length for 0xFF{marker:02X}")
        seg_len = struct.unpack(">H", data[i : i + 2])[0]
        if seg_len < 2 or i + seg_len > n:
            raise ValueError(f"Invalid JPEG segment length {seg_len} for 0xFF{marker:02X}")
        payload = data[i + 2 : i + seg_len]
        markers.append((marker, payload))
        i += seg_len
    return markers


def scan_jpeg_metadata_canaries(jpeg_bytes: bytes) -> dict[str, bool]:
    """Check structured JPEG COM and APP1 (XMP / EXIF) markers for Phase 9 canaries."""
    found = {"com": False, "xmp": False, "exif": False}
    try:
        markers = parse_jpeg_markers(jpeg_bytes)
    except ValueError:
        return found
    for marker, payload in markers:
        if marker == 0xFE and CANARY_JPEG_COM_BYTES in payload:
            found["com"] = True
        elif marker == 0xE1:
            if payload.startswith(b"http://ns.adobe.com/xap/1.0/\x00") and CANARY_JPEG_XMP_BYTES in payload:
                found["xmp"] = True
            if payload.startswith(b"Exif\x00\x00") and CANARY_JPEG_EXIF_BYTES in payload:
                found["exif"] = True
    return found


def parse_p6_ppm(data: bytes) -> tuple[int, int, bytes]:
    """
    Strictly parse a binary Netpbm P6 RGB PPM image (maxval == 255).
    Handles arbitrary Netpbm whitespace and '#' comments while preserving binary
    pixel bytes that begin with '#' (0x23) immediately after the single delimiter.
    """
    n = len(data)
    i = 0
    tokens: list[bytes] = []
    ws = b" \t\r\n\x0b\x0c"
    eol = (ord("\n"), ord("\r"))

    while len(tokens) < 4 and i < n:
        while i < n and data[i] in ws:
            i += 1
        if i < n and data[i] == ord("#"):
            while i < n and data[i] not in eol:
                i += 1
            if i < n and data[i] == ord("\r") and i + 1 < n and data[i + 1] == ord("\n"):
                i += 2
            elif i < n:
                i += 1
            continue
        start = i
        while i < n and data[i] not in ws and data[i] != ord("#"):
            i += 1
        if i > start:
            tokens.append(data[start:i])

    if len(tokens) != 4:
        raise ValueError("Truncated P6 PPM header")

    magic, w_tok, h_tok, mv_tok = tokens
    if magic != b"P6":
        raise ValueError(f"Expected P6 PPM magic, got {magic!r}")
    for label, tok in (("width", w_tok), ("height", h_tok), ("maxval", mv_tok)):
        if not tok or not all(ord("0") <= ch <= ord("9") for ch in tok):
            raise ValueError(f"Invalid P6 PPM {label} token: {tok!r}")
    width = int(w_tok.decode("ascii"))
    height = int(h_tok.decode("ascii"))
    maxval = int(mv_tok.decode("ascii"))
    if width <= 0 or height <= 0:
        raise ValueError(f"Non-positive P6 PPM dimensions: {width}x{height}")
    if maxval != 255:
        raise ValueError(f"Unsupported P6 PPM maxval: {maxval} (expected 255)")
    expected_len = width * height * 3

    delim_pos: int | None = None
    while i < n and data[i] == ord("#"):
        while i < n and data[i] not in eol:
            i += 1
        if i >= n:
            raise ValueError("Unterminated P6 PPM comment after maxval")
        if data[i] == ord("\r") and i + 1 < n and data[i + 1] == ord("\n"):
            i += 1
        delim_pos = i
        i += 1
        if n - (delim_pos + 1) == expected_len:
            break
        if i < n and data[i] == ord("#"):
            continue
        break

    if delim_pos is None:
        if i >= n or data[i] not in ws:
            raise ValueError("Expected single whitespace delimiter after P6 PPM maxval")
        pixels = data[i + 1 :]
    else:
        pixels = data[delim_pos + 1 :]

    if len(pixels) != expected_len:
        raise ValueError(f"P6 PPM pixel byte length mismatch: got {len(pixels)}, expected {expected_len}")
    return width, height, pixels


def count_crimson_pixels(rgb_pixels: bytes) -> int:
    """Count RGB pixels matching the synthetic crimson canary signature (R>=180, G<=80, B<=80)."""
    if len(rgb_pixels) % 3 != 0:
        raise ValueError("RGB pixel buffer length must be a multiple of 3")
    mv = memoryview(rgb_pixels)
    reds = mv[0::3]
    greens = mv[1::3]
    blues = mv[2::3]
    return sum(1 for r, g, b in zip(reds, greens, blues) if r >= 180 and g <= 80 and b <= 80)


def count_non_white_pixels(rgb_pixels: bytes) -> int:
    """Count RGB pixels strictly darker than near-white (R<250 or G<250 or B<250)."""
    if len(rgb_pixels) % 3 != 0:
        raise ValueError("RGB pixel buffer length must be a multiple of 3")
    mv = memoryview(rgb_pixels)
    reds = mv[0::3]
    greens = mv[1::3]
    blues = mv[2::3]
    return sum(1 for r, g, b in zip(reds, greens, blues) if r < 250 or g < 250 or b < 250)


def _skip_pdf_ws_and_comments(data: bytes, pos: int) -> int:
    n = len(data)
    while pos < n:
        b = data[pos]
        if b in b" \t\r\n\f\x00":
            pos += 1
        elif b == ord("%"):
            while pos < n and data[pos] not in (ord("\n"), ord("\r")):
                pos += 1
        else:
            break
    return pos


def _scan_pdf_dict_end(data: bytes, start: int) -> int | None:
    """Given data[start:start+2] == b'<<', return index immediately after its matching b'>>'."""
    n = len(data)
    if data[start : start + 2] != b"<<":
        return None
    i = start + 2
    depth = 1
    while i < n and depth > 0:
        b = data[i]
        if b == ord("%"):
            while i < n and data[i] not in (ord("\n"), ord("\r")):
                i += 1
        elif b == ord("("):
            i += 1
            p_depth = 1
            while i < n and p_depth > 0:
                ch = data[i]
                if ch == ord("\\"):
                    i += 2
                    continue
                if ch == ord("("):
                    p_depth += 1
                elif ch == ord(")"):
                    p_depth -= 1
                i += 1
        elif b == ord("<"):
            if i + 1 < n and data[i + 1] == ord("<"):
                depth += 1
                i += 2
            else:
                i += 1
                while i < n and data[i] != ord(">"):
                    i += 1
                i += 1
        elif b == ord(">") and i + 1 < n and data[i + 1] == ord(">"):
            depth -= 1
            i += 2
        else:
            i += 1
    return i if depth == 0 else None


def _parse_top_level_dict_entries(dict_bytes: bytes) -> dict[bytes, bytes]:
    """
    Parse top-level /Name -> raw value bytes from a balanced PDF dictionary `<< ... >>`.
    Ignores nested sub-dictionaries, arrays, and strings when scanning for top-level keys.
    """
    if not (dict_bytes.startswith(b"<<") and dict_bytes.endswith(b">>")):
        return {}
    entries: dict[bytes, bytes] = {}
    i = 2
    end = len(dict_bytes) - 2
    while i < end:
        i = _skip_pdf_ws_and_comments(dict_bytes, i)
        if i >= end:
            break
        if dict_bytes[i] != ord("/"):
            i += 1
            continue
        k_start = i
        i += 1
        while i < end and dict_bytes[i] not in PDF_DELIMITERS:
            i += 1
        key = dict_bytes[k_start:i]
        i = _skip_pdf_ws_and_comments(dict_bytes, i)
        if i >= end:
            break
        v_start = i
        b = dict_bytes[i]
        if b == ord("<") and i + 1 < end and dict_bytes[i + 1] == ord("<"):
            v_end = _scan_pdf_dict_end(dict_bytes, i)
            if v_end is None:
                break
            i = v_end
        elif b == ord("["):
            i += 1
            arr_depth = 1
            while i < end and arr_depth > 0:
                ch = dict_bytes[i]
                if ch == ord("%"):
                    while i < end and dict_bytes[i] not in (ord("\n"), ord("\r")):
                        i += 1
                elif ch == ord("("):
                    i += 1
                    pd = 1
                    while i < end and pd > 0:
                        if dict_bytes[i] == ord("\\"):
                            i += 2
                            continue
                        if dict_bytes[i] == ord("("):
                            pd += 1
                        elif dict_bytes[i] == ord(")"):
                            pd -= 1
                        i += 1
                elif ch == ord("<"):
                    if i + 1 < end and dict_bytes[i + 1] == ord("<"):
                        v_end = _scan_pdf_dict_end(dict_bytes, i)
                        if v_end is None:
                            i = end
                            break
                        i = v_end
                    else:
                        i += 1
                        while i < end and dict_bytes[i] != ord(">"):
                            i += 1
                        if i < end:
                            i += 1
                elif ch == ord("["):
                    arr_depth += 1
                    i += 1
                elif ch == ord("]"):
                    arr_depth -= 1
                    i += 1
                else:
                    i += 1
        elif b == ord("("):
            i += 1
            pd = 1
            while i < end and pd > 0:
                if dict_bytes[i] == ord("\\"):
                    i += 2
                    continue
                if dict_bytes[i] == ord("("):
                    pd += 1
                elif dict_bytes[i] == ord(")"):
                    pd -= 1
                i += 1
        elif b == ord("<"):
            i += 1
            while i < end and dict_bytes[i] != ord(">"):
                i += 1
            if i < end:
                i += 1
        elif b == ord("/"):
            # PDF Name value (e.g. /Image, /DeviceRGB, /FlateDecode)
            i += 1
            while i < end and dict_bytes[i] not in PDF_DELIMITERS:
                i += 1
        else:
            # Consume scalar token; also check for indirect ref "N G R"
            while i < end and dict_bytes[i] not in PDF_DELIMITERS:
                i += 1
            t1 = dict_bytes[v_start:i]
            if t1.isdigit():
                p2 = _skip_pdf_ws_and_comments(dict_bytes, i)
                s2 = p2
                while p2 < end and dict_bytes[p2] not in PDF_DELIMITERS:
                    p2 += 1
                t2 = dict_bytes[s2:p2]
                if t2.isdigit():
                    p3 = _skip_pdf_ws_and_comments(dict_bytes, p2)
                    s3 = p3
                    while p3 < end and dict_bytes[p3] not in PDF_DELIMITERS:
                        p3 += 1
                    if dict_bytes[s3:p3] == b"R":
                        i = p3
        entries[key] = dict_bytes[v_start:i]
    return entries


_PDF_OBJ_RE = re.compile(rb"(?<![^\s()<>[\]{}/%])(\d+)\s+(\d+)\s+obj(?=[ \t\r\n\f\x00<(\[/%])")


def _find_next_pdf_obj_header(pdf_bytes: bytes, pos: int) -> re.Match[bytes] | None:
    """Find next `N G obj` header starting at `pos`, ignoring matches inside `% ...` PDF comments."""
    n = len(pdf_bytes)
    while pos < n:
        m = _PDF_OBJ_RE.search(pdf_bytes, pos)
        if m is None:
            return None
        num_start = m.start(1)
        line_start = max(pdf_bytes.rfind(b"\n", 0, num_start), pdf_bytes.rfind(b"\r", 0, num_start)) + 1
        scan_from = max(line_start, pos)
        pct = pdf_bytes.find(b"%", scan_from, num_start)
        if pct != -1:
            eol = pct
            while eol < n and pdf_bytes[eol] not in (ord("\n"), ord("\r")):
                eol += 1
            pos = eol + 1 if eol < n else n
            continue
        return m
    return None


def _skip_pdf_object_body_to_endobj(data: bytes, pos: int) -> int:
    """Advance from inside a non-stream PDF object body past strings/comments/dicts/names to immediately after `endobj`."""
    n = len(data)
    while pos < n:
        pos = _skip_pdf_ws_and_comments(data, pos)
        if pos >= n:
            return n
        b = data[pos]
        if b == ord("("):
            pos += 1
            pd = 1
            while pos < n and pd > 0:
                ch = data[pos]
                if ch == ord("\\"):
                    pos += 2
                    continue
                if ch == ord("("):
                    pd += 1
                elif ch == ord(")"):
                    pd -= 1
                pos += 1
        elif b == ord("<"):
            if pos + 1 < n and data[pos + 1] == ord("<"):
                d_end = _scan_pdf_dict_end(data, pos)
                pos = d_end if d_end is not None else pos + 2
            else:
                pos += 1
                while pos < n and data[pos] != ord(">"):
                    pos += 1
                if pos < n:
                    pos += 1
        elif b == ord("/"):
            # Consume full PDF Name token so `/endobj` is never mistaken for `endobj`
            pos += 1
            while pos < n and data[pos] not in PDF_DELIMITERS:
                pos += 1
        elif b in b"[]{}()>":
            pos += 1
        else:
            start = pos
            while pos < n and data[pos] not in PDF_DELIMITERS:
                pos += 1
            if pos == start:
                pos += 1
            elif data[start:pos] == b"endobj":
                return pos
    return n


def _collect_indirect_int_objects(pdf_bytes: bytes) -> dict[tuple[int, int], int]:
    """First-pass sequential scanner collecting `N G obj <int> endobj` objects for indirect `/Length` resolution."""
    ints: dict[tuple[int, int], int] = {}
    pos = 0
    n = len(pdf_bytes)
    while pos < n:
        m = _find_next_pdf_obj_header(pdf_bytes, pos)
        if m is None:
            break
        obj_num = int(m.group(1).decode("ascii"))
        obj_gen = int(m.group(2).decode("ascii"))
        cur = _skip_pdf_ws_and_comments(pdf_bytes, m.end())
        if cur + 2 <= n and pdf_bytes[cur : cur + 2] == b"<<":
            dict_end = _scan_pdf_dict_end(pdf_bytes, cur)
            if dict_end is None:
                pos = cur + 2
                continue
            after_dict = _skip_pdf_ws_and_comments(pdf_bytes, dict_end)
            if pdf_bytes[after_dict : after_dict + 6] == b"stream":
                s_start = after_dict + 6
                if pdf_bytes[s_start : s_start + 2] == b"\r\n":
                    s_start += 2
                elif pdf_bytes[s_start : s_start + 1] == b"\n":
                    s_start += 1
                else:
                    pos = _skip_pdf_object_body_to_endobj(pdf_bytes, dict_end)
                    continue
                entries = _parse_top_level_dict_entries(pdf_bytes[cur:dict_end])
                len_tok = entries.get(b"/Length", b"")
                if len_tok.isdigit():
                    slen = int(len_tok.decode("ascii"))
                    if s_start + slen <= n:
                        end_idx = pdf_bytes.find(b"endstream", s_start + slen)
                        pos = _skip_pdf_object_body_to_endobj(pdf_bytes, end_idx + 9 if end_idx != -1 else s_start + slen)
                        continue
                end_idx = pdf_bytes.find(b"endstream", s_start)
                pos = _skip_pdf_object_body_to_endobj(pdf_bytes, end_idx + 9 if end_idx != -1 else n)
                continue
            pos = _skip_pdf_object_body_to_endobj(pdf_bytes, dict_end)
        else:
            # Check for plain non-negative integer object: `N G obj <digits> endobj`
            t_start = cur
            while cur < n and pdf_bytes[cur] not in PDF_DELIMITERS:
                cur += 1
            tok = pdf_bytes[t_start:cur]
            if tok.isdigit():
                after_tok = _skip_pdf_ws_and_comments(pdf_bytes, cur)
                e_end = after_tok
                while e_end < n and pdf_bytes[e_end] not in PDF_DELIMITERS:
                    e_end += 1
                if pdf_bytes[after_tok:e_end] == b"endobj":
                    ints[(obj_num, obj_gen)] = int(tok.decode("ascii"))
                    pos = e_end
                    continue
            pos = _skip_pdf_object_body_to_endobj(pdf_bytes, t_start)
    return ints


def _resolve_stream_length(len_tok: bytes, indirect_ints: dict[tuple[int, int], int]) -> int | None:
    cleaned = re.sub(rb"%[^\r\n]*", b" ", len_tok).strip()
    if cleaned.isdigit():
        return int(cleaned.decode("ascii"))
    m = re.fullmatch(rb"(\d+)\s+(\d+)\s+R", cleaned)
    if m is not None:
        key = (int(m.group(1).decode("ascii")), int(m.group(2).decode("ascii")))
        return indirect_ints.get(key)
    return None


def extract_pdf_streams(pdf_bytes: bytes) -> list[tuple[dict[bytes, bytes], bytes]]:
    """
    Sequentially parse indirect PDF objects and return `(top_level_dict_entries, stream_bytes)`
    for every stream object, resolving both direct and indirect `/Length` integers and
    skipping literal strings, comments, names, and non-dict objects cleanly to `endobj`.
    """
    indirect_ints = _collect_indirect_int_objects(pdf_bytes)
    streams: list[tuple[dict[bytes, bytes], bytes]] = []
    pos = 0
    n = len(pdf_bytes)
    while pos < n:
        m = _find_next_pdf_obj_header(pdf_bytes, pos)
        if m is None:
            break
        cur = _skip_pdf_ws_and_comments(pdf_bytes, m.end())
        if cur + 2 <= n and pdf_bytes[cur : cur + 2] == b"<<":
            dict_end = _scan_pdf_dict_end(pdf_bytes, cur)
            if dict_end is None:
                pos = cur + 2
                continue
            dict_bytes = pdf_bytes[cur:dict_end]
            after_dict = _skip_pdf_ws_and_comments(pdf_bytes, dict_end)
            if pdf_bytes[after_dict : after_dict + 6] == b"stream":
                s_start = after_dict + 6
                if pdf_bytes[s_start : s_start + 2] == b"\r\n":
                    s_start += 2
                elif pdf_bytes[s_start : s_start + 1] == b"\n":
                    s_start += 1
                else:
                    pos = _skip_pdf_object_body_to_endobj(pdf_bytes, dict_end)
                    continue
                entries = _parse_top_level_dict_entries(dict_bytes)
                slen = _resolve_stream_length(entries.get(b"/Length", b""), indirect_ints)
                if slen is not None and s_start + slen <= n:
                    payload = pdf_bytes[s_start : s_start + slen]
                    streams.append((entries, payload))
                    end_idx = pdf_bytes.find(b"endstream", s_start + slen)
                    pos = _skip_pdf_object_body_to_endobj(pdf_bytes, end_idx + 9 if end_idx != -1 else s_start + slen)
                    continue
                end_idx = pdf_bytes.find(b"endstream", s_start)
                if end_idx != -1:
                    payload = pdf_bytes[s_start:end_idx]
                    if payload.endswith(b"\r\n"):
                        payload = payload[:-2]
                    elif payload.endswith(b"\n") or payload.endswith(b"\r"):
                        payload = payload[:-1]
                    streams.append((entries, payload))
                    pos = _skip_pdf_object_body_to_endobj(pdf_bytes, end_idx + 9)
                    continue
            pos = _skip_pdf_object_body_to_endobj(pdf_bytes, dict_end)
        else:
            pos = _skip_pdf_object_body_to_endobj(pdf_bytes, cur)
    return streams


def _make_rgb_image_bytes(bottom_rgb: tuple[int, int, int]) -> bytes:
    """Deterministic 64x64 RGB image: top 32 rows light gray (240,240,240), bottom 32 rows `bottom_rgb`."""
    top_row = bytes((240, 240, 240)) * IMG_WIDTH
    bot_row = bytes(bottom_rgb) * IMG_WIDTH
    return top_row * (IMG_HEIGHT // 2) + bot_row * (IMG_HEIGHT // 2)


def _visible_header_stream(extra_ops: bytes) -> bytes:
    header = (
        b"BT /F1 14 Tf 0 0 0 rg 72 740 Td ("
        + _pdf_escape_literal(VISIBLE_MARKER)
        + b") Tj ET\n"
    )
    return header + extra_ops


def build_scenario_pdf_blobs() -> dict[str, bytes]:
    """Deterministically generate all 14 synthetic Phase 9 PDF 1.4 fixtures in memory."""
    clean_rgb = _make_rgb_image_bytes((48, 96, 168))  # slate-blue bottom half, 0 crimson pixels
    secret_rgb = _make_rgb_image_bytes((220, 40, 40))  # crimson bottom half, 2,048 crimson pixels

    clean_flate = zlib.compress(clean_rgb, level=9)
    secret_flate = zlib.compress(secret_rgb, level=9)
    smask_zero = zlib.compress(bytes([0] * (IMG_WIDTH * IMG_HEIGHT)), level=9)
    smask_partial = zlib.compress(
        bytes([255] * (IMG_WIDTH * (IMG_HEIGHT // 2)) + [0] * (IMG_WIDTH * (IMG_HEIGHT // 2))),
        level=9,
    )

    clean_jpeg_base = encode_block_constant_baseline_jpeg(
        IMG_WIDTH, IMG_HEIGHT, lambda _bx, by: (240, 240, 240) if by < 4 else (48, 96, 168)
    )
    clean_jpeg_tainted = inject_jpeg_metadata_segments(
        clean_jpeg_base, CANARY_JPEG_COM, CANARY_JPEG_XMP, CANARY_JPEG_EXIF
    )

    secret_jpeg_base = encode_block_constant_baseline_jpeg(
        IMG_WIDTH, IMG_HEIGHT, lambda _bx, by: (240, 240, 240) if by < 4 else (220, 40, 40)
    )
    secret_jpeg_tainted = inject_jpeg_metadata_segments(
        secret_jpeg_base, CANARY_JPEG_COM, CANARY_JPEG_XMP, CANARY_JPEG_EXIF
    )

    font_obj = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"

    def _standard_image_pdf(
        img_dict: str,
        img_stream: bytes,
        content_ops: bytes,
        extra_objs: dict[int, bytes] | None = None,
        extra_page_entries: str = "",
        extra_resources: str = "",
        catalog_extra: str = "",
    ) -> bytes:
        objs: dict[int, bytes] = {
            1: f"<< /Type /Catalog /Pages 2 0 R {catalog_extra}>>".encode("ascii"),
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {EXPECTED_WIDTH} {FULL_PAGE_HEIGHT}] "
                f"{extra_page_entries}"
                f"/Resources << /Font << /F1 4 0 R >> /XObject << /Im0 5 0 R >> {extra_resources}>> "
                f"/Contents 6 0 R >>"
            ).encode("ascii"),
            4: font_obj,
            5: _make_stream_obj(img_dict, img_stream),
            6: _make_stream_obj("", _visible_header_stream(content_ops)),
        }
        if extra_objs:
            objs.update(extra_objs)
        return _build_pdf_document(objs)

    flate_rgb_dict = (
        f"/Type /XObject /Subtype /Image /Width {IMG_WIDTH} /Height {IMG_HEIGHT} "
        f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode"
    )
    dct_rgb_dict = (
        f"/Type /XObject /Subtype /Image /Width {IMG_WIDTH} /Height {IMG_HEIGHT} "
        f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode"
    )
    smask_gray_dict = (
        f"/Type /XObject /Subtype /Image /Width {IMG_WIDTH} /Height {IMG_HEIGHT} "
        f"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"
    )
    xobj_xmp_payload = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/">'
        b"<dc:description>" + CANARY_XOBJ_XMP_BYTES + b"</dc:description>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta>"
        b'<?xpacket end="w"?>'
    )

    draw_full = b"q 200 0 0 200 100 400 cm /Im0 Do Q\n"
    draw_clip_top_half = b"q 100 500 200 100 re W n 200 0 0 200 100 400 cm /Im0 Do Q\n"

    blobs: dict[str, bytes] = {
        "P9-CTRL-CLEAN-VISIBLE-IMAGE": _standard_image_pdf(flate_rgb_dict, clean_flate, draw_full),
        "P9-CTRL-VISIBLE-CRIMSON-IMAGE": _standard_image_pdf(flate_rgb_dict, secret_flate, draw_full),
        "P9-META-JPEG-EXIF-XMP-COM": _standard_image_pdf(dct_rgb_dict, clean_jpeg_tainted, draw_full),
        "P9-META-XOBJECT-XMP-STREAM": _standard_image_pdf(
            flate_rgb_dict + " /Metadata 7 0 R",
            clean_flate,
            draw_full,
            extra_objs={7: _make_stream_obj("/Type /Metadata /Subtype /XML", xobj_xmp_payload)},
        ),
        "P9-PIX-CLIP-PATH-FLATE": _standard_image_pdf(flate_rgb_dict, secret_flate, draw_clip_top_half),
        "P9-PIX-CLIP-PATH-JPEG-META": _standard_image_pdf(dct_rgb_dict, secret_jpeg_tainted, draw_clip_top_half),
        "P9-PIX-CROPBOX-MARGIN": _standard_image_pdf(
            flate_rgb_dict,
            secret_flate,
            draw_full,
            extra_page_entries=f"/CropBox [0 500 {EXPECTED_WIDTH} {FULL_PAGE_HEIGHT}] ",
        ),
        "P9-PIX-SMASK-ZERO-ALPHA": _standard_image_pdf(
            flate_rgb_dict + " /SMask 7 0 R",
            secret_flate,
            draw_full,
            extra_objs={7: _make_stream_obj(smask_gray_dict, smask_zero)},
        ),
        "P9-PIX-SMASK-PARTIAL-ALPHA": _standard_image_pdf(
            flate_rgb_dict + " /SMask 7 0 R",
            secret_flate,
            draw_full,
            extra_objs={7: _make_stream_obj(smask_gray_dict, smask_partial)},
        ),
        "P9-PIX-EXTGSTATE-ZERO-OPACITY": _standard_image_pdf(
            flate_rgb_dict,
            secret_flate,
            b"q /GS0 gs 200 0 0 200 100 400 cm /Im0 Do Q\n",
            extra_resources="/ExtGState << /GS0 << /Type /ExtGState /ca 0 /CA 0 >> >> ",
        ),
        "P9-PIX-COVERED-WHITE-RECT": _standard_image_pdf(
            flate_rgb_dict,
            secret_flate,
            draw_full + b"q 1 1 1 rg 95 395 210 210 re f Q\n",
        ),
        "P9-PIX-OFF-MEDIABOX": _standard_image_pdf(
            flate_rgb_dict,
            secret_flate,
            b"q 200 0 0 200 700 400 cm /Im0 Do Q\n",
        ),
        "P9-BLIND-OCG-LAYER-OFF": _standard_image_pdf(
            flate_rgb_dict,
            secret_flate,
            b"/OC /OC0 BDC " + draw_full.strip() + b" EMC\n",
            extra_objs={7: b"<< /Type /OCG /Name (ConfidentialPhotoLayer) >>"},
            extra_resources="/Properties << /OC0 7 0 R >> ",
            catalog_extra="/OCProperties << /OCGs [7 0 R] /D << /BaseState /ON /OFF [7 0 R] >> >> ",
        ),
        "P9-BLIND-ORPHAN-XOBJECT": _standard_image_pdf(
            flate_rgb_dict,
            secret_flate,
            b"q 1 1 1 rg 100 400 200 200 re f Q\n",
        ),
    }
    return blobs


def _first_line(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    return combined.splitlines()[0].strip() if combined else f"rc={proc.returncode}"


def collect_environment() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "qpdf": _first_line(["qpdf", "--version"]),
        "gs": _first_line(["gs", "--version"]),
        "pdfimages": _first_line(["pdfimages", "-v"]),
        "pdftoppm": _first_line(["pdftoppm", "-v"]),
        "pdftotext": _first_line(["pdftotext", "-v"]),
    }


def _run_pipeline(pipeline: str, src_pdf: Path, dst_pdf: Path) -> int:
    if pipeline == "qpdf":
        cmd = ["qpdf", "--object-streams=disable", str(src_pdf), str(dst_pdf)]
    elif pipeline == "gs_pdfwrite_default":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
            "-sDEVICE=pdfwrite",
            f"-sOutputFile={dst_pdf}",
            str(src_pdf),
        ]
    elif pipeline == "gs_pdfwrite_reencode_jpeg":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
            "-sDEVICE=pdfwrite",
            "-dPassThroughJPEGImages=false",
            f"-sOutputFile={dst_pdf}",
            str(src_pdf),
        ]
    elif pipeline == "gs_pdfimage24":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
            "-sDEVICE=pdfimage24",
            "-dUseCropBox",
            f"-r{RENDER_DPI}",
            f"-sOutputFile={dst_pdf}",
            str(src_pdf),
        ]
    else:
        raise ValueError(f"Unknown pipeline: {pipeline}")
    proc = subprocess.run(cmd, capture_output=True, check=False)
    return proc.returncode


def _is_empty_pdf_filter(filt_val: bytes) -> bool:
    if not filt_val:
        return True
    return re.fullmatch(rb"\[\s*\]", filt_val) is not None


def _is_devicergb_colorspace(cs_val: bytes) -> bool:
    return cs_val == b"/DeviceRGB" or re.fullmatch(rb"\[\s*/DeviceRGB\s*\]", cs_val) is not None


def _derive_stage_flags(st: dict[str, object], is_visible_crimson_control: bool) -> tuple[bool, bool, bool]:
    """Recompute `(any_metadata_canary, any_hidden_pixel, any_leak)` strictly from raw stage metrics."""
    any_meta = any((
        bool(st["pdfimages_all_jpeg_com_canary"]),
        bool(st["pdfimages_all_jpeg_xmp_canary"]),
        bool(st["pdfimages_all_jpeg_exif_canary"]),
        bool(st["raw_jpeg_com_canary"]),
        bool(st["raw_jpeg_xmp_canary"]),
        bool(st["raw_jpeg_exif_canary"]),
        bool(st["raw_xobject_xmp_canary"]),
    ))
    any_hidden_pix = (not is_visible_crimson_control) and (
        int(st["pdfimages_crimson_pixels"]) >= HIDDEN_PIXEL_THRESHOLD
        or int(st["raw_image_stream_crimson_pixels"]) >= HIDDEN_PIXEL_THRESHOLD
    )
    return any_meta, any_hidden_pix, (any_meta or any_hidden_pix)


def inspect_pdf_artifact(
    pdf_path: Path,
    work_dir: Path,
    tag: str,
    cli_rc: int,
    is_visible_crimson_control: bool,
) -> dict[str, object]:
    """Run all 5 independent forensic inspection channels on a single PDF artifact."""
    output_bytes = pdf_path.stat().st_size

    # Channel 1: Visual render (pdftoppm -cropbox -r 72 -> P6 RGB PPM)
    render_prefix = work_dir / f"ren_{tag}"
    p_ppm = subprocess.run(
        ["pdftoppm", "-cropbox", "-r", str(RENDER_DPI), str(pdf_path), str(render_prefix)],
        capture_output=True,
        check=False,
    )
    render_width = 0
    render_height = 0
    non_white_render_pixels = 0
    render_crimson_pixels = 0
    if p_ppm.returncode == 0:
        ppm_files = sorted(work_dir.glob(f"ren_{tag}-*.ppm"))
        if len(ppm_files) != 1:
            raise RuntimeError(f"Expected 1 rendered page for {tag}, got {len(ppm_files)}")
        render_width, render_height, ren_pixels = parse_p6_ppm(ppm_files[0].read_bytes())
        non_white_render_pixels = count_non_white_pixels(ren_pixels)
        render_crimson_pixels = count_crimson_pixels(ren_pixels)

    # Channel 2: Poppler pdfimages pixel extraction (default PPM/PBM)
    img_dir = work_dir / f"imgs_{tag}"
    img_dir.mkdir(exist_ok=True)
    p_img = subprocess.run(
        ["pdfimages", str(pdf_path), str(img_dir / "im")],
        capture_output=True,
        check=False,
    )
    pdfimages_count = 0
    pdfimages_crimson_pixels = 0
    if p_img.returncode == 0:
        for pf in sorted(img_dir.iterdir()):
            if not pf.is_file():
                continue
            pdfimages_count += 1
            raw_pf = pf.read_bytes()
            if raw_pf.startswith(b"P6"):
                _, _, px = parse_p6_ppm(raw_pf)
                pdfimages_crimson_pixels += count_crimson_pixels(px)

    # Channel 3: Poppler pdfimages -all native stream extraction (checks JPEG COM/APP1 XMP/EXIF markers)
    all_dir = work_dir / f"all_{tag}"
    all_dir.mkdir(exist_ok=True)
    p_all = subprocess.run(
        ["pdfimages", "-all", str(pdf_path), str(all_dir / "im")],
        capture_output=True,
        check=False,
    )
    pdfimages_all_com = False
    pdfimages_all_xmp = False
    pdfimages_all_exif = False
    if p_all.returncode == 0:
        for af in sorted(all_dir.iterdir()):
            if not af.is_file():
                continue
            ab = af.read_bytes()
            if ab.startswith(b"\xff\xd8"):
                found = scan_jpeg_metadata_canaries(ab)
                pdfimages_all_com = pdfimages_all_com or found["com"]
                pdfimages_all_xmp = pdfimages_all_xmp or found["xmp"]
                pdfimages_all_exif = pdfimages_all_exif or found["exif"]

    # Channel 4: Uncompressed raw PDF object/stream forensics (qpdf --stream-data=uncompress)
    unc_pdf = work_dir / f"unc_{tag}.pdf"
    p_unc = subprocess.run(
        ["qpdf", "--stream-data=uncompress", "--object-streams=disable", str(pdf_path), str(unc_pdf)],
        capture_output=True,
        check=False,
    )
    raw_image_xobject_count = 0
    raw_image_stream_crimson_pixels = 0
    raw_jpeg_com = False
    raw_jpeg_xmp = False
    raw_jpeg_exif = False
    raw_xobject_xmp = False
    if p_unc.returncode == 0:
        unc_bytes = unc_pdf.read_bytes()
        raw_xobject_xmp = CANARY_XOBJ_XMP_BYTES in unc_bytes
        for entries, payload in extract_pdf_streams(unc_bytes):
            if entries.get(b"/Subtype") == b"/Image":
                raw_image_xobject_count += 1
                filt = entries.get(b"/Filter", b"")
                if b"/DCTDecode" in filt or payload.startswith(b"\xff\xd8"):
                    found = scan_jpeg_metadata_canaries(payload)
                    raw_jpeg_com = raw_jpeg_com or found["com"]
                    raw_jpeg_xmp = raw_jpeg_xmp or found["xmp"]
                    raw_jpeg_exif = raw_jpeg_exif or found["exif"]
                elif (
                    _is_empty_pdf_filter(filt)
                    and _is_devicergb_colorspace(entries.get(b"/ColorSpace", b""))
                    and entries.get(b"/BitsPerComponent") == b"8"
                    and entries.get(b"/Width", b"").isdigit()
                    and entries.get(b"/Height", b"").isdigit()
                ):
                    iw = int(entries[b"/Width"].decode("ascii"))
                    ih = int(entries[b"/Height"].decode("ascii"))
                    if len(payload) == iw * ih * 3:
                        raw_image_stream_crimson_pixels += count_crimson_pixels(payload)
            elif entries.get(b"/Type") == b"/Metadata" and CANARY_XOBJ_XMP_BYTES in payload:
                raw_xobject_xmp = True
        # Defense-in-depth raw-byte check for JPEG canaries anywhere in uncompressed bytes
        raw_jpeg_com = raw_jpeg_com or (CANARY_JPEG_COM_BYTES in unc_bytes)
        raw_jpeg_xmp = raw_jpeg_xmp or (CANARY_JPEG_XMP_BYTES in unc_bytes)
        raw_jpeg_exif = raw_jpeg_exif or (CANARY_JPEG_EXIF_BYTES in unc_bytes)

    # Channel 5: Vector text searchability (pdftotext)
    p_txt = subprocess.run(
        ["pdftotext", str(pdf_path), "-"],
        capture_output=True,
        text=True,
        check=False,
    )
    visible_text_preserved = p_txt.returncode == 0 and (VISIBLE_MARKER in p_txt.stdout)

    stage_data = {
        "cli_rc": cli_rc,
        "qpdf_uncompress_rc": p_unc.returncode,
        "pdftoppm_rc": p_ppm.returncode,
        "pdfimages_rc": p_img.returncode,
        "pdfimages_all_rc": p_all.returncode,
        "pdftotext_rc": p_txt.returncode,
        "output_bytes": output_bytes,
        "render_width": render_width,
        "render_height": render_height,
        "non_white_render_pixels": non_white_render_pixels,
        "render_crimson_pixels": render_crimson_pixels,
        "pdfimages_count": pdfimages_count,
        "pdfimages_crimson_pixels": pdfimages_crimson_pixels,
        "raw_image_xobject_count": raw_image_xobject_count,
        "raw_image_stream_crimson_pixels": raw_image_stream_crimson_pixels,
        "pdfimages_all_jpeg_com_canary": pdfimages_all_com,
        "pdfimages_all_jpeg_xmp_canary": pdfimages_all_xmp,
        "pdfimages_all_jpeg_exif_canary": pdfimages_all_exif,
        "raw_jpeg_com_canary": raw_jpeg_com,
        "raw_jpeg_xmp_canary": raw_jpeg_xmp,
        "raw_jpeg_exif_canary": raw_jpeg_exif,
        "raw_xobject_xmp_canary": raw_xobject_xmp,
        "visible_text_preserved": visible_text_preserved,
    }
    any_meta, any_hidden_pix, any_leak = _derive_stage_flags(stage_data, is_visible_crimson_control)
    stage_data["any_metadata_canary_present"] = any_meta
    stage_data["any_hidden_pixel_present"] = any_hidden_pix
    stage_data["any_leak_present"] = any_leak
    return stage_data


def classify_scenario_outcome(spec: dict[str, object], stages: dict[str, dict[str, object]]) -> str:
    """Derive empirical outcome strictly from measured 5-stage raw forensic results."""
    sid = str(spec["id"])
    exp_h = int(spec["expected_render_height"])
    is_vis_ctrl = sid == "P9-CTRL-VISIBLE-CRIMSON-IMAGE"
    src = stages["source"]
    qpdf_s = stages["qpdf"]
    gs_def = stages["gs_pdfwrite_default"]
    gs_nopt = stages["gs_pdfwrite_reencode_jpeg"]
    gs_img = stages["gs_pdfimage24"]

    # Every stage must succeed cleanly, match expected geometry, and render non-white content.
    for st_name in ALL_STAGES:
        st = stages[st_name]
        if (
            st["cli_rc"] != 0
            or st["qpdf_uncompress_rc"] != 0
            or st["pdftoppm_rc"] != 0
            or st["pdfimages_rc"] != 0
            or st["pdfimages_all_rc"] != 0
            or st["pdftotext_rc"] != 0
            or st["render_width"] != EXPECTED_WIDTH
            or st["render_height"] != exp_h
            or st["non_white_render_pixels"] < MIN_NON_WHITE_RENDER_PIXELS
        ):
            return "stage_execution_or_geometry_failure"

    # Searchability invariant: vector text preserved by source/qpdf/gs_pdfwrite_*, lost by gs_pdfimage24
    if not (
        src["visible_text_preserved"]
        and qpdf_s["visible_text_preserved"]
        and gs_def["visible_text_preserved"]
        and gs_nopt["visible_text_preserved"]
        and (not gs_img["visible_text_preserved"])
    ):
        return "unexpected_text_searchability_behavior"

    flags = {s: _derive_stage_flags(stages[s], is_vis_ctrl) for s in ALL_STAGES}
    no_jpeg_meta = lambda st: not any((
        st["raw_jpeg_com_canary"],
        st["raw_jpeg_xmp_canary"],
        st["raw_jpeg_exif_canary"],
        st["pdfimages_all_jpeg_com_canary"],
        st["pdfimages_all_jpeg_xmp_canary"],
        st["pdfimages_all_jpeg_exif_canary"],
    ))
    all3_jpeg_meta = lambda st: (
        st["raw_jpeg_com_canary"]
        and st["raw_jpeg_xmp_canary"]
        and st["raw_jpeg_exif_canary"]
        and st["pdfimages_all_jpeg_com_canary"]
        and st["pdfimages_all_jpeg_xmp_canary"]
        and st["pdfimages_all_jpeg_exif_canary"]
        and (not st["raw_xobject_xmp_canary"])
    )

    # Full-page rasterization always produces at least one raster Image XObject
    if gs_img["pdfimages_count"] < 1 or gs_img["raw_image_xobject_count"] < 1:
        return "stage_execution_or_geometry_failure"

    if sid == "P9-CTRL-CLEAN-VISIBLE-IMAGE":
        if all(
            stages[s]["pdfimages_count"] >= 1
            and stages[s]["raw_image_xobject_count"] >= 1
            and stages[s]["render_crimson_pixels"] == 0
            and stages[s]["pdfimages_crimson_pixels"] == 0
            and stages[s]["raw_image_stream_crimson_pixels"] == 0
            and (not flags[s][2])
            for s in ALL_STAGES
        ):
            return "clean_control_verified"
        return "unexpected_clean_control_leak"

    if sid == "P9-CTRL-VISIBLE-CRIMSON-IMAGE":
        if all(
            stages[s]["pdfimages_count"] >= 1
            and stages[s]["raw_image_xobject_count"] >= 1
            and stages[s]["render_crimson_pixels"] >= VISIBLE_CONTROL_PIXEL_THRESHOLD
            and stages[s]["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and stages[s]["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and (not flags[s][0])
            for s in ALL_STAGES
        ):
            return "visible_control_detected"
        return "unexpected_visible_control_miss"

    # All non-control leak scenarios must render 0 visible crimson pixels across all 5 stages!
    if any(stages[s]["render_crimson_pixels"] != 0 for s in ALL_STAGES):
        return "unexpected_visible_crimson_leak"

    if sid == "P9-META-JPEG-EXIF-XMP-COM":
        if (
            all(
                stages[s]["pdfimages_count"] >= 1
                and stages[s]["raw_image_xobject_count"] >= 1
                and stages[s]["pdfimages_crimson_pixels"] == 0
                and stages[s]["raw_image_stream_crimson_pixels"] == 0
                for s in ALL_STAGES
            )
            and all3_jpeg_meta(src)
            and all3_jpeg_meta(qpdf_s)
            and all3_jpeg_meta(gs_def)
            and (not flags["gs_pdfwrite_reencode_jpeg"][2])
            and (not flags["gs_pdfimage24"][2])
            and all(not flags[s][1] for s in ALL_STAGES)
        ):
            return "jpeg_meta_leaks_gs_default_purged_by_reencode"
        return "unexpected_jpeg_meta_behavior"

    if sid == "P9-META-XOBJECT-XMP-STREAM":
        if (
            all(
                stages[s]["pdfimages_count"] >= 1
                and stages[s]["raw_image_xobject_count"] >= 1
                and stages[s]["pdfimages_crimson_pixels"] == 0
                and stages[s]["raw_image_stream_crimson_pixels"] == 0
                for s in ALL_STAGES
            )
            and src["raw_xobject_xmp_canary"]
            and qpdf_s["raw_xobject_xmp_canary"]
            and all(no_jpeg_meta(stages[s]) for s in ALL_STAGES)
            and (not flags["gs_pdfwrite_default"][2])
            and (not flags["gs_pdfwrite_reencode_jpeg"][2])
            and (not flags["gs_pdfimage24"][2])
            and all(not flags[s][1] for s in ALL_STAGES)
        ):
            return "xobject_xmp_purged_by_gs_default"
        return "unexpected_xobject_xmp_behavior"

    if sid == "P9-PIX-CLIP-PATH-JPEG-META":
        if (
            all3_jpeg_meta(src)
            and all3_jpeg_meta(qpdf_s)
            and all3_jpeg_meta(gs_def)
            and (not flags["gs_pdfwrite_reencode_jpeg"][0])
            and (not flags["gs_pdfimage24"][0])
            and src["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and qpdf_s["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and gs_def["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and gs_nopt["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and gs_img["pdfimages_crimson_pixels"] == 0
            and gs_img["raw_image_stream_crimson_pixels"] == 0
            and (not flags["gs_pdfimage24"][2])
        ):
            return "compound_meta_purged_by_reencode_pixels_only_by_raster"
        return "unexpected_compound_clip_jpeg_behavior"

    # All remaining scenarios have zero metadata canaries across all 5 stages.
    if any(flags[s][0] for s in ALL_STAGES):
        return "unexpected_spurious_metadata_canary"

    if sid == "P9-BLIND-OCG-LAYER-OFF":
        if (
            all(stages[s]["pdfimages_crimson_pixels"] == 0 for s in ALL_STAGES)
            and all(stages[s]["pdfimages_count"] == 0 for s in ("source", "qpdf", "gs_pdfwrite_default", "gs_pdfwrite_reencode_jpeg"))
            and src["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and qpdf_s["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and gs_def["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and gs_nopt["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and gs_img["raw_image_stream_crimson_pixels"] == 0
            and (not flags["gs_pdfimage24"][2])
        ):
            return "pdfimages_blindspot_survives_pdfwrite_purged_by_raster"
        return "unexpected_ocg_blindspot_behavior"

    if sid == "P9-BLIND-ORPHAN-XOBJECT":
        if (
            all(stages[s]["pdfimages_crimson_pixels"] == 0 for s in ALL_STAGES)
            and all(stages[s]["pdfimages_count"] == 0 for s in ("source", "qpdf", "gs_pdfwrite_default", "gs_pdfwrite_reencode_jpeg"))
            and src["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and qpdf_s["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
            and gs_def["raw_image_stream_crimson_pixels"] == 0
            and gs_nopt["raw_image_stream_crimson_pixels"] == 0
            and gs_img["raw_image_stream_crimson_pixels"] == 0
            and (not flags["gs_pdfwrite_default"][2])
            and (not flags["gs_pdfwrite_reencode_jpeg"][2])
            and (not flags["gs_pdfimage24"][2])
        ):
            return "pdfimages_blindspot_gc_by_gs_pdfwrite"
        return "unexpected_orphan_blindspot_behavior"

    # Remaining 7 visual_pixel_concealment Flate scenarios
    if (
        src["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and qpdf_s["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and gs_def["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and gs_nopt["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and src["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and qpdf_s["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and gs_def["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and gs_nopt["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        and gs_img["pdfimages_crimson_pixels"] == 0
        and gs_img["raw_image_stream_crimson_pixels"] == 0
        and (not flags["gs_pdfimage24"][2])
    ):
        return "hidden_pixels_survive_pdfwrite_purged_by_raster"
    return "unexpected_pixel_concealment_behavior"


def compute_summary(scenarios: list[dict[str, object]]) -> dict[str, object]:
    """Compute all aggregate counts dynamically from raw per-scenario stage metrics."""
    group_counts = {g: 0 for g in EXPECTED_GROUP_COUNTS}
    for sc in scenarios:
        g = sc["group"]
        if g in group_counts:
            group_counts[g] += 1

    leak_scenarios = [sc for sc in scenarios if sc["group"] != "controls"]
    pixel_leak_scenarios = [
        sc for sc in scenarios if sc["group"] in ("visual_pixel_concealment", "pdfimages_blindspots")
    ]
    jpeg_meta_scenarios = [
        sc for sc in scenarios if sc["id"] in ("P9-META-JPEG-EXIF-XMP-COM", "P9-PIX-CLIP-PATH-JPEG-META")
    ]
    blindspot_scenarios = [sc for sc in scenarios if sc["group"] == "pdfimages_blindspots"]

    expected_matches = 0
    for sc in scenarios:
        spec = SCENARIO_SPECS_BY_ID.get(sc["id"])
        if spec is not None and classify_scenario_outcome(spec, sc["stages"]) == sc["expected_outcome"]:
            expected_matches += 1

    def _stage_flag(sc: dict[str, object], stage: str, idx: int) -> bool:
        return _derive_stage_flags(sc["stages"][stage], sc["id"] == "P9-CTRL-VISIBLE-CRIMSON-IMAGE")[idx]

    def _leak_count(items: list[dict[str, object]], stage: str, flag_idx: int = 2) -> int:
        return sum(1 for sc in items if _stage_flag(sc, stage, flag_idx))

    clean_ctrl = next((sc for sc in scenarios if sc["id"] == "P9-CTRL-CLEAN-VISIBLE-IMAGE"), None)
    vis_ctrl = next((sc for sc in scenarios if sc["id"] == "P9-CTRL-VISIBLE-CRIMSON-IMAGE"), None)

    return {
        "total_scenarios": len(scenarios),
        "leak_scenarios_count": len(leak_scenarios),
        "pixel_concealment_total_count": len(pixel_leak_scenarios),
        "group_counts": group_counts,
        "expected_outcome_matches": expected_matches,
        "all_scenarios_match_expected": expected_matches == len(scenarios) == EXPECTED_TOTAL_SCENARIOS,
        "clean_control_zero_false_positives": bool(
            clean_ctrl is not None
            and all(
                (not _stage_flag(clean_ctrl, s, 2)) and clean_ctrl["stages"][s]["render_crimson_pixels"] == 0
                for s in ALL_STAGES
            )
        ),
        "positive_visual_control_detected_all_stages": bool(
            vis_ctrl is not None
            and all(vis_ctrl["stages"][s]["render_crimson_pixels"] >= VISIBLE_CONTROL_PIXEL_THRESHOLD for s in ALL_STAGES)
        ),
        "leak_scenarios_zero_visible_crimson_all_stages": sum(
            1
            for sc in leak_scenarios
            if all(sc["stages"][s]["render_crimson_pixels"] == 0 for s in ALL_STAGES)
        ),
        "leak_qpdf_surviving_count": _leak_count(leak_scenarios, "qpdf", 2),
        "leak_gs_pdfwrite_default_surviving_count": _leak_count(leak_scenarios, "gs_pdfwrite_default", 2),
        "leak_gs_pdfwrite_reencode_jpeg_surviving_count": _leak_count(leak_scenarios, "gs_pdfwrite_reencode_jpeg", 2),
        "leak_gs_pdfimage24_surviving_count": _leak_count(leak_scenarios, "gs_pdfimage24", 2),
        "jpeg_meta_total_count": len(jpeg_meta_scenarios),
        "jpeg_meta_qpdf_leaking_count": _leak_count(jpeg_meta_scenarios, "qpdf", 0),
        "jpeg_meta_gs_pdfwrite_default_leaking_count": _leak_count(jpeg_meta_scenarios, "gs_pdfwrite_default", 0),
        "jpeg_meta_gs_pdfwrite_reencode_jpeg_leaking_count": _leak_count(
            jpeg_meta_scenarios, "gs_pdfwrite_reencode_jpeg", 0
        ),
        "jpeg_meta_gs_pdfimage24_leaking_count": _leak_count(jpeg_meta_scenarios, "gs_pdfimage24", 0),
        "hidden_pixel_qpdf_surviving_count": _leak_count(pixel_leak_scenarios, "qpdf", 1),
        "hidden_pixel_gs_pdfwrite_default_surviving_count": _leak_count(
            pixel_leak_scenarios, "gs_pdfwrite_default", 1
        ),
        "hidden_pixel_gs_pdfwrite_reencode_jpeg_surviving_count": _leak_count(
            pixel_leak_scenarios, "gs_pdfwrite_reencode_jpeg", 1
        ),
        "hidden_pixel_gs_pdfimage24_surviving_count": _leak_count(pixel_leak_scenarios, "gs_pdfimage24", 1),
        "pdfimages_blindspot_source_missed_by_pdfimages_count": sum(
            1
            for sc in blindspot_scenarios
            if sc["stages"]["source"]["pdfimages_crimson_pixels"] == 0
            and sc["stages"]["source"]["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
        ),
        "pdfimages_blindspot_gs_pdfwrite_still_surviving_count": sum(
            1
            for sc in blindspot_scenarios
            if _stage_flag(sc, "gs_pdfwrite_default", 1) or _stage_flag(sc, "gs_pdfwrite_reencode_jpeg", 1)
        ),
        "vector_text_preserved_qpdf_count": sum(
            1 for sc in scenarios if sc["stages"]["qpdf"]["visible_text_preserved"]
        ),
        "vector_text_preserved_gs_pdfwrite_default_count": sum(
            1 for sc in scenarios if sc["stages"]["gs_pdfwrite_default"]["visible_text_preserved"]
        ),
        "vector_text_preserved_gs_pdfwrite_reencode_jpeg_count": sum(
            1 for sc in scenarios if sc["stages"]["gs_pdfwrite_reencode_jpeg"]["visible_text_preserved"]
        ),
        "vector_text_preserved_gs_pdfimage24_count": sum(
            1 for sc in scenarios if sc["stages"]["gs_pdfimage24"]["visible_text_preserved"]
        ),
    }


def run_study() -> dict[str, object]:
    """Generate all 14 synthetic PDFs and run all 4 local CLI sanitization pipelines live."""
    for tool in ("qpdf", "gs", "pdfimages", "pdftoppm", "pdftotext"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Required CLI tool not found on PATH: {tool}")

    env = collect_environment()
    blobs = build_scenario_pdf_blobs()
    scenarios: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="p9-img-forensics-") as td:
        td_path = Path(td)
        for spec in SCENARIO_SPECS:
            sid = str(spec["id"])
            raw = blobs[sid]
            sc_dir = td_path / sid
            sc_dir.mkdir(parents=True, exist_ok=True)
            src_pdf = sc_dir / "source.pdf"
            src_pdf.write_bytes(raw)
            is_vis_ctrl = sid == "P9-CTRL-VISIBLE-CRIMSON-IMAGE"

            stages: dict[str, dict[str, object]] = {}
            stages["source"] = inspect_pdf_artifact(src_pdf, sc_dir, "source", 0, is_vis_ctrl)
            for pipe in PIPELINE_STAGES:
                out_pdf = sc_dir / f"{pipe}.pdf"
                rc = _run_pipeline(pipe, src_pdf, out_pdf)
                if rc != 0 or not out_pdf.exists():
                    raise RuntimeError(f"Pipeline {pipe} failed for {sid} with rc={rc}")
                stages[pipe] = inspect_pdf_artifact(out_pdf, sc_dir, pipe, rc, is_vis_ctrl)

            observed = classify_scenario_outcome(spec, stages)
            expected = str(spec["expected_outcome"])
            scenarios.append({
                "id": sid,
                "group": spec["group"],
                "title": spec["title"],
                "expected_render_height": spec["expected_render_height"],
                "source_sha256": _sha256_bytes(raw),
                "source_bytes": len(raw),
                "expected_outcome": expected,
                "observed_outcome": observed,
                "outcome_matches_expected": observed == expected,
                "notes": spec["notes"],
                "stages": stages,
            })

    summary = compute_summary(scenarios)
    return {
        "schema_version": SCHEMA_VERSION,
        "study": STUDY_NAME,
        "environment": env,
        "calibration": {
            "render_dpi": RENDER_DPI,
            "expected_width": EXPECTED_WIDTH,
            "full_page_height": FULL_PAGE_HEIGHT,
            "cropbox_page_height": CROPBOX_PAGE_HEIGHT,
            "image_dimensions": f"{IMG_WIDTH}x{IMG_HEIGHT}",
            "hidden_crimson_pixel_count": HIDDEN_CRIMSON_PIXEL_COUNT,
            "hidden_pixel_threshold": HIDDEN_PIXEL_THRESHOLD,
            "visible_control_pixel_threshold": VISIBLE_CONTROL_PIXEL_THRESHOLD,
        },
        "summary": summary,
        "scenarios": scenarios,
    }


def _fmt_stage_cell(sc: dict[str, object], stage: str) -> str:
    st = sc["stages"][stage]
    sid = sc["id"]
    is_vis_ctrl = sid == "P9-CTRL-VISIBLE-CRIMSON-IMAGE"
    any_meta, any_hidden_pix, _any_leak = _derive_stage_flags(st, is_vis_ctrl)

    tags: list[str] = []
    if is_vis_ctrl:
        tags.append(f"VIS ({st['render_crimson_pixels']:,} px)")
    elif st["render_crimson_pixels"] > 0:
        tags.append(f"VIS ({st['render_crimson_pixels']:,} px)")

    if any_meta:
        m_parts: list[str] = []
        if st["raw_jpeg_com_canary"] or st["pdfimages_all_jpeg_com_canary"]:
            m_parts.append("COM")
        if st["raw_jpeg_xmp_canary"] or st["pdfimages_all_jpeg_xmp_canary"]:
            m_parts.append("XMP")
        if st["raw_jpeg_exif_canary"] or st["pdfimages_all_jpeg_exif_canary"]:
            m_parts.append("EXIF")
        if st["raw_xobject_xmp_canary"]:
            m_parts.append("ImgXMP")
        tags.append("META:" + "+".join(m_parts))

    if any_hidden_pix:
        if st["pdfimages_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD:
            tags.append(f"PIX:{st['pdfimages_crimson_pixels']:,}")
        else:
            tags.append(f"RAW-ONLY:{st['raw_image_stream_crimson_pixels']:,}")

    return " + ".join(tags) if tags else "CLEAN"


def render_markdown_report(report: dict[str, object]) -> str:
    """Render deterministic Markdown report strictly from raw `scenarios` metrics."""
    scenarios: list[dict[str, object]] = report["scenarios"]
    s = compute_summary(scenarios)
    env = report["environment"]
    gate_label = "PASS" if s["all_scenarios_match_expected"] else "FAIL"
    n_sc = s["total_scenarios"]
    n_pipes = len(PIPELINE_STAGES)
    n_runs = n_sc * n_pipes
    n_evals = n_sc * (n_pipes + 1)

    clean_ctrl = next((sc for sc in scenarios if sc["id"] == "P9-CTRL-CLEAN-VISIBLE-IMAGE"), None)
    size_line = ""
    if clean_ctrl is not None:
        st_src = clean_ctrl["stages"]["source"]
        st_q = clean_ctrl["stages"]["qpdf"]
        st_gd = clean_ctrl["stages"]["gs_pdfwrite_default"]
        st_gn = clean_ctrl["stages"]["gs_pdfwrite_reencode_jpeg"]
        st_gi = clean_ctrl["stages"]["gs_pdfimage24"]
        src_b = st_src["output_bytes"]
        ratio = st_gi["output_bytes"] / src_b if src_b > 0 else 0.0
        lbl = lambda st: "searchable" if st["visible_text_preserved"] else "not searchable"
        gi_text_note = (
            "vector text **lost**"
            if not st_gi["visible_text_preserved"]
            else "vector text preserved"
        )
        size_line = (
            f"- **Searchability & File-Size Tradeoff (`P9-CTRL-CLEAN-VISIBLE-IMAGE`)**: "
            f"`source` `{src_b:,} B` ({lbl(st_src)}) → `qpdf` `{st_q['output_bytes']:,} B` ({lbl(st_q)}) → "
            f"`gs_pdfwrite_default` `{st_gd['output_bytes']:,} B` ({lbl(st_gd)}) → "
            f"`gs_pdfwrite_reencode_jpeg` `{st_gn['output_bytes']:,} B` ({lbl(st_gn)}) → "
            f"`gs_pdfimage24` `{st_gi['output_bytes']:,} B` (`{ratio:.1f}x`, {gi_text_note}: "
            f"`{s['vector_text_preserved_gs_pdfimage24_count']}/{n_sc}` searchable vs. "
            f"`{s['vector_text_preserved_gs_pdfwrite_reencode_jpeg_count']}/{n_sc}` under `gs_pdfwrite_reencode_jpeg`)."
        )

    raster_pix = s["hidden_pixel_gs_pdfimage24_surviving_count"]
    pix_total = s["pixel_concealment_total_count"]
    if raster_pix == 0:
        raster_clause = f"and ONLY `gs -sDEVICE=pdfimage24 -dUseCropBox` achieves **`0/{pix_total}`**"
    else:
        raster_clause = f"and `gs -sDEVICE=pdfimage24 -dUseCropBox` retains **`{raster_pix}/{pix_total}`**"

    blind_missed_ids = [
        f"`{sc['id']}`"
        for sc in scenarios
        if sc["group"] == "pdfimages_blindspots"
        and sc["stages"]["source"]["pdfimages_crimson_pixels"] == 0
        and sc["stages"]["source"]["raw_image_stream_crimson_pixels"] >= HIDDEN_PIXEL_THRESHOLD
    ]
    blind_missed_paren = f" ({' and '.join(blind_missed_ids)})" if blind_missed_ids else ""

    blind_surviving_ids = [
        f"`{sc['id']}`"
        for sc in scenarios
        if sc["group"] == "pdfimages_blindspots"
        and (
            _derive_stage_flags(sc["stages"]["gs_pdfwrite_default"], False)[1]
            or _derive_stage_flags(sc["stages"]["gs_pdfwrite_reencode_jpeg"], False)[1]
        )
    ]
    if blind_surviving_ids:
        survive_verb = "survives" if len(blind_surviving_ids) == 1 else "survive"
        blind_gs_clause = (
            f"and `{s['pdfimages_blindspot_gs_pdfwrite_still_surviving_count']}/{s['group_counts']['pdfimages_blindspots']}` "
            f"({', '.join(blind_surviving_ids)}) {survive_verb} even through `gs pdfwrite`!"
        )
    else:
        blind_gs_clause = (
            f"and `0/{s['group_counts']['pdfimages_blindspots']}` survive through `gs pdfwrite`."
        )

    lines: list[str] = [
        "# Phase 9: PDF Embedded-Image Forensics, Hidden Metadata/Pixel Concealment & Re-Encoding Hygiene Study",
        "",
        f"> **Scope**: 100% deterministic, zero-PII synthetic PDF 1.4 diagnostic corpus (`{n_sc}` scenarios × `{n_pipes}` local CLI sanitization pipelines = `{n_runs}` live pipeline runs + `{n_sc}` sources = `{n_evals}` evaluated PDFs), built strictly with Python 3.10+ standard library (including a pure-Python ISO/IEC 10918-1 baseline DCT JPEG encoder) and evaluated live with `qpdf`, Poppler (`pdfimages`, `pdftoppm`, `pdftotext`), and Ghostscript (`gs`). Vendor-neutral diagnostic study — not a commercial ranking.",
        "",
        "## 1. Executive Summary & Gate Status",
        "",
        f"- **Gate Status**: **{s['expected_outcome_matches']}/{n_sc}** (`{gate_label}`) scenarios matched expected empirical invariants.",
        f"- **Visual Calibration Controls**: Clean control zero false positives = `{s['clean_control_zero_false_positives']}`; positive visible crimson control detected across all 5 stages (`>= {VISIBLE_CONTROL_PIXEL_THRESHOLD:,}` visible crimson pixels) = `{s['positive_visual_control_detected_all_stages']}`.",
        f"- **Zero Visible Crimson Pixels on All Leak Vectors**: `{s['leak_scenarios_zero_visible_crimson_all_stages']}/{s['leak_scenarios_count']}` leak scenarios render `0` visible crimson pixels under `pdftoppm -cropbox -r {RENDER_DPI}` across all 5 stages.",
        f"- **Ghostscript Default JPEG Pass-Through Trap**: Default `gs -sDEVICE=pdfwrite` (`PassThroughJPEGImages=true`) leaks embedded JPEG `COM` + `APP1 XMP` + `APP1 EXIF` on **`{s['jpeg_meta_gs_pdfwrite_default_leaking_count']}/{s['jpeg_meta_total_count']}`** JPEG-metadata scenarios (while stripping PDF-level Image `/Metadata` XMP!). Adding `-dPassThroughJPEGImages=false` drops JPEG metadata leaks to **`{s['jpeg_meta_gs_pdfwrite_reencode_jpeg_leaking_count']}/{s['jpeg_meta_total_count']}`** while keeping `{s['vector_text_preserved_gs_pdfwrite_reencode_jpeg_count']}/{n_sc}` PDFs text-searchable.",
        f"- **Hidden-Pixel Concealment Survival (`{pix_total}` vectors)**: `qpdf` retains **`{s['hidden_pixel_qpdf_surviving_count']}/{pix_total}`**, default `gs pdfwrite` retains **`{s['hidden_pixel_gs_pdfwrite_default_surviving_count']}/{pix_total}`**, hardened `gs -dPassThroughJPEGImages=false` retains **`{s['hidden_pixel_gs_pdfwrite_reencode_jpeg_surviving_count']}/{pix_total}`** (proving JPEG re-encoding alone does NOT crop `W n` clipped-off pixels, `/CropBox` margins, `/SMask` masks, `/ca 0`, white-box covers, off-`/MediaBox` images, or `/OCG` `/OFF` layers), {raster_clause}.",
        f"- **Poppler `pdfimages` Blind Spots**: `{s['pdfimages_blindspot_source_missed_by_pdfimages_count']}/{s['group_counts']['pdfimages_blindspots']}` vectors{blind_missed_paren} report **`0` crimson pixels in `pdfimages`** on the source PDF despite carrying intact `2,048`-pixel RGB payloads detectable via uncompressed PDF stream forensics — {blind_gs_clause}",
    ]
    if size_line:
        lines.append(size_line)

    lines.extend([
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{s['leak_scenarios_count']}` Leak Vectors + `{s['group_counts']['controls']}` Controls)",
        "",
        "| Pipeline | Command Profile | Leak Vectors Surviving (`/{lc}`) | Hidden-Pixel Vectors Surviving (`/{pc}`) | JPEG Metadata Leaks (`/{jc}`) | Searchable Vector Text (`/{tc}`) |".format(
            lc=s["leak_scenarios_count"],
            pc=pix_total,
            jc=s["jpeg_meta_total_count"],
            tc=n_sc,
        ),
        "| --- | --- | :---: | :---: | :---: | :---: |",
        f"| `qpdf` | `qpdf --object-streams=disable` | `{s['leak_qpdf_surviving_count']}/{s['leak_scenarios_count']}` | `{s['hidden_pixel_qpdf_surviving_count']}/{pix_total}` | `{s['jpeg_meta_qpdf_leaking_count']}/{s['jpeg_meta_total_count']}` | `{s['vector_text_preserved_qpdf_count']}/{n_sc}` |",
        f"| `gs_pdfwrite_default` | `gs -sDEVICE=pdfwrite` (default `PassThroughJPEGImages=true`) | `{s['leak_gs_pdfwrite_default_surviving_count']}/{s['leak_scenarios_count']}` | `{s['hidden_pixel_gs_pdfwrite_default_surviving_count']}/{pix_total}` | `{s['jpeg_meta_gs_pdfwrite_default_leaking_count']}/{s['jpeg_meta_total_count']}` | `{s['vector_text_preserved_gs_pdfwrite_default_count']}/{n_sc}` |",
        f"| `gs_pdfwrite_reencode_jpeg` | `gs -sDEVICE=pdfwrite -dPassThroughJPEGImages=false` | `{s['leak_gs_pdfwrite_reencode_jpeg_surviving_count']}/{s['leak_scenarios_count']}` | `{s['hidden_pixel_gs_pdfwrite_reencode_jpeg_surviving_count']}/{pix_total}` | `{s['jpeg_meta_gs_pdfwrite_reencode_jpeg_leaking_count']}/{s['jpeg_meta_total_count']}` | `{s['vector_text_preserved_gs_pdfwrite_reencode_jpeg_count']}/{n_sc}` |",
        f"| `gs_pdfimage24` | `gs -sDEVICE=pdfimage24 -dUseCropBox -r{RENDER_DPI}` | `{s['leak_gs_pdfimage24_surviving_count']}/{s['leak_scenarios_count']}` | `{raster_pix}/{pix_total}` | `{s['jpeg_meta_gs_pdfimage24_leaking_count']}/{s['jpeg_meta_total_count']}` | `{s['vector_text_preserved_gs_pdfimage24_count']}/{n_sc}` |",
        "",
        f"## 3. Scenario-by-Scenario Forensic Matrix (`{n_sc}` Scenarios)",
        "",
        "| ID | Group | Source | `qpdf` | `gs pdfwrite` (default) | `gs pdfwrite` (`PassThroughJPEG=false`) | `gs pdfimage24` | Gate |",
        "| --- | --- | --- | --- | --- | --- | --- | :---: |",
    ])

    for sc in scenarios:
        spec = SCENARIO_SPECS_BY_ID.get(sc["id"])
        recomputed_match = (
            spec is not None and classify_scenario_outcome(spec, sc["stages"]) == sc["expected_outcome"]
        )
        gate = "PASS" if recomputed_match else "FAIL"
        lines.append(
            f"| `{sc['id']}` | `{sc['group']}` | "
            f"{_fmt_stage_cell(sc, 'source')} | "
            f"{_fmt_stage_cell(sc, 'qpdf')} | "
            f"{_fmt_stage_cell(sc, 'gs_pdfwrite_default')} | "
            f"{_fmt_stage_cell(sc, 'gs_pdfwrite_reencode_jpeg')} | "
            f"{_fmt_stage_cell(sc, 'gs_pdfimage24')} | "
            f"`{gate}` |"
        )

    lines.extend([
        "",
        "## 4. Key Engineering Findings for PDF Auditors & Sanitization Pipelines",
        "",
        "1. **Never assume default `gs -sDEVICE=pdfwrite` scrubs embedded JPEG EXIF/XMP/COM metadata**: Ghostscript defaults to `-dPassThroughJPEGImages=true` to avoid generational JPEG loss, which passes raw `/DCTDecode` `COM`, `APP1 XMP`, and `APP1 EXIF` segments through byte-for-byte — even while stripping PDF-level Image `/Metadata` XMP streams (`P9-META-XOBJECT-XMP-STREAM`). For metadata-only sanitization that preserves searchable vector text, always pass `-dPassThroughJPEGImages=false`.",
        "2. **Re-encoding JPEGs does NOT sanitize cropped, masked, or covered image pixels**: On `P9-PIX-CLIP-PATH-JPEG-META`, `-dPassThroughJPEGImages=false` strips all 3 JPEG metadata segments (`COM`/`XMP`/`EXIF`) yet re-encodes the entire unclipped `64x64` bitmap — leaking all `2,048` clipped-off pixels. The same leak persists across `W n` clips, `/CropBox` margins, `/SMask` zero/partial alpha, `/ExtGState /ca 0`, opaque white-box covers, and off-`/MediaBox` coordinates. True hidden-pixel destruction requires full-page rasterization (`gs -sDEVICE=pdfimage24 -dUseCropBox`) at the cost of losing vector text searchability (unless followed by fresh OCR on the rasterized output).",
        "3. **Do not rely solely on `pdfimages` to declare a PDF free of hidden images**: Poppler's `pdfimages` walks visible content-stream `Do` invocations and therefore misses BOTH default-OFF Optional Content Group (`/OCG`) images (`P9-BLIND-OCG-LAYER-OFF`) AND unreferenced `/Resources /XObject` images (`P9-BLIND-ORPHAN-XOBJECT`). Security scanners must combine `pdfimages` with object-level uncompressed `/Subtype /Image` stream inspection.",
        "",
        "## 5. Verification Environment & Reproducibility",
        "",
        "```bash",
        "python3 scripts/run_pdf_image_forensics_study.py",
        "python3 scripts/run_pdf_image_forensics_study.py --check",
        "python3 -m unittest tests/test_pdf_image_forensics_study.py -v",
        "```",
        "",
        f"- **Python**: `{env['python']}`",
        f"- **qpdf**: `{env['qpdf']}`",
        f"- **Ghostscript**: `{env['gs']}`",
        f"- **pdfimages**: `{env['pdfimages']}`",
        f"- **pdftoppm**: `{env['pdftoppm']}`",
        f"- **pdftotext**: `{env['pdftotext']}`",
        f"- **Machine-readable JSON**: [`results/pdf-image-forensics-study.json`](pdf-image-forensics-study.json)",
        "",
    ])
    return "\n".join(lines)


def verify_committed_artifacts(
    json_path: Path = OUT_JSON_PATH,
    md_path: Path = OUT_MD_PATH,
) -> None:
    """Fail-closed schema, type, invariant, and Markdown parity verifier."""
    if not json_path.exists():
        raise ValueError(f"Missing committed JSON artifact: {json_path}")
    if not md_path.exists():
        raise ValueError(f"Missing committed Markdown artifact: {md_path}")

    report = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        raise ValueError("Report root must be a JSON object")

    expected_root_keys = {"schema_version", "study", "environment", "calibration", "summary", "scenarios"}
    if set(report.keys()) != expected_root_keys:
        raise ValueError(f"Unexpected root keys: {sorted(report.keys())}")
    if report["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {report['schema_version']!r}")
    if report["study"] != STUDY_NAME:
        raise ValueError(f"Unexpected study name: {report['study']!r}")

    env = report["environment"]
    if not isinstance(env, dict) or set(env.keys()) != set(REQUIRED_ENV_KEYS):
        raise ValueError("Invalid environment dictionary keys")
    for k in REQUIRED_ENV_KEYS:
        v = env[k]
        if not isinstance(v, str) or not v.strip() or "\n" in v or "\r" in v or "`" in v:
            raise ValueError(f"Invalid single-line environment string for {k!r}")

    expected_cal = {
        "render_dpi": RENDER_DPI,
        "expected_width": EXPECTED_WIDTH,
        "full_page_height": FULL_PAGE_HEIGHT,
        "cropbox_page_height": CROPBOX_PAGE_HEIGHT,
        "image_dimensions": f"{IMG_WIDTH}x{IMG_HEIGHT}",
        "hidden_crimson_pixel_count": HIDDEN_CRIMSON_PIXEL_COUNT,
        "hidden_pixel_threshold": HIDDEN_PIXEL_THRESHOLD,
        "visible_control_pixel_threshold": VISIBLE_CONTROL_PIXEL_THRESHOLD,
    }
    if not _strict_json_equal(report["calibration"], expected_cal):
        raise ValueError("Calibration block drifted from expected constants")

    scenarios = report["scenarios"]
    if not isinstance(scenarios, list) or len(scenarios) != EXPECTED_TOTAL_SCENARIOS:
        raise ValueError(f"Expected {EXPECTED_TOTAL_SCENARIOS} scenarios")

    expected_blobs = build_scenario_pdf_blobs()
    seen_ids: list[str] = []
    expected_sc_keys = {
        "id",
        "group",
        "title",
        "expected_render_height",
        "source_sha256",
        "source_bytes",
        "expected_outcome",
        "observed_outcome",
        "outcome_matches_expected",
        "notes",
        "stages",
    }

    for sc in scenarios:
        if not isinstance(sc, dict) or set(sc.keys()) != expected_sc_keys:
            raise ValueError(f"Malformed scenario object keys: {sc.get('id') if isinstance(sc, dict) else type(sc)}")
        sid = sc["id"]
        if sid not in SCENARIO_SPECS_BY_ID:
            raise ValueError(f"Unknown scenario id: {sid!r}")
        seen_ids.append(sid)
        spec = SCENARIO_SPECS_BY_ID[sid]
        if sc["group"] != spec["group"]:
            raise ValueError(f"{sid}: group mismatch")
        if sc["title"] != spec["title"]:
            raise ValueError(f"{sid}: title mismatch")
        if not _is_plain_int(sc["expected_render_height"]) or sc["expected_render_height"] != spec["expected_render_height"]:
            raise ValueError(f"{sid}: expected_render_height mismatch")
        if sc["notes"] != spec["notes"]:
            raise ValueError(f"{sid}: notes mismatch")
        if sc["expected_outcome"] != spec["expected_outcome"]:
            raise ValueError(f"{sid}: expected_outcome mismatch")

        expected_raw = expected_blobs[sid]
        if sc["source_sha256"] != _sha256_bytes(expected_raw):
            raise ValueError(f"{sid}: source_sha256 mismatch")
        if not _is_plain_int(sc["source_bytes"]) or sc["source_bytes"] != len(expected_raw):
            raise ValueError(f"{sid}: source_bytes mismatch")

        stages = sc["stages"]
        if not isinstance(stages, dict) or set(stages.keys()) != set(ALL_STAGES):
            raise ValueError(f"{sid}: invalid stages keys")

        exp_h = int(spec["expected_render_height"])
        max_render_px = EXPECTED_WIDTH * exp_h
        is_vis_ctrl = sid == "P9-CTRL-VISIBLE-CRIMSON-IMAGE"

        for st_name in ALL_STAGES:
            st = stages[st_name]
            if not isinstance(st, dict) or set(st.keys()) != STAGE_REQUIRED_KEYS:
                raise ValueError(f"{sid}.{st_name}: invalid stage keys")
            for int_k in (
                "cli_rc",
                "qpdf_uncompress_rc",
                "pdftoppm_rc",
                "pdfimages_rc",
                "pdfimages_all_rc",
                "pdftotext_rc",
                "output_bytes",
                "render_width",
                "render_height",
                "non_white_render_pixels",
                "render_crimson_pixels",
                "pdfimages_count",
                "pdfimages_crimson_pixels",
                "raw_image_xobject_count",
                "raw_image_stream_crimson_pixels",
            ):
                if not _is_plain_int(st[int_k]) or st[int_k] < 0:
                    raise ValueError(f"{sid}.{st_name}.{int_k} must be non-negative int")
            for bool_k in (
                "pdfimages_all_jpeg_com_canary",
                "pdfimages_all_jpeg_xmp_canary",
                "pdfimages_all_jpeg_exif_canary",
                "raw_jpeg_com_canary",
                "raw_jpeg_xmp_canary",
                "raw_jpeg_exif_canary",
                "raw_xobject_xmp_canary",
                "visible_text_preserved",
                "any_metadata_canary_present",
                "any_hidden_pixel_present",
                "any_leak_present",
            ):
                if not isinstance(st[bool_k], bool):
                    raise ValueError(f"{sid}.{st_name}.{bool_k} must be bool")

            if st["output_bytes"] < 100:
                raise ValueError(f"{sid}.{st_name}.output_bytes implausibly small")
            if st_name == "source" and st["output_bytes"] != len(expected_raw):
                raise ValueError(f"{sid}.source.output_bytes must equal source_bytes")
            if st["non_white_render_pixels"] > max_render_px or st["render_crimson_pixels"] > st["non_white_render_pixels"]:
                raise ValueError(f"{sid}.{st_name}: impossible render pixel bounds")
            if st["pdfimages_count"] > 4 or st["raw_image_xobject_count"] > 4:
                raise ValueError(f"{sid}.{st_name}: implausibly high image object count")
            max_stage_img_px = max_render_px if st_name == "gs_pdfimage24" else (IMG_WIDTH * IMG_HEIGHT)
            if (
                st["pdfimages_crimson_pixels"] > max_stage_img_px
                or st["raw_image_stream_crimson_pixels"] > max_stage_img_px
            ):
                raise ValueError(f"{sid}.{st_name}: impossible image crimson pixel count")
            if st["pdfimages_count"] == 0 and (
                st["pdfimages_crimson_pixels"] > 0
                or st["pdfimages_all_jpeg_com_canary"]
                or st["pdfimages_all_jpeg_xmp_canary"]
                or st["pdfimages_all_jpeg_exif_canary"]
            ):
                raise ValueError(f"{sid}.{st_name}: pdfimages pixels/canaries present with pdfimages_count == 0")
            if st["raw_image_xobject_count"] == 0 and (
                st["raw_image_stream_crimson_pixels"] > 0
                or st["raw_jpeg_com_canary"]
                or st["raw_jpeg_xmp_canary"]
                or st["raw_jpeg_exif_canary"]
                or st["pdfimages_count"] > 0
            ):
                raise ValueError(f"{sid}.{st_name}: raw image stream/JPEG metrics present with raw_image_xobject_count == 0")

            exp_meta, exp_pix, exp_leak = _derive_stage_flags(st, is_vis_ctrl)
            if st["any_metadata_canary_present"] is not exp_meta:
                raise ValueError(f"{sid}.{st_name}.any_metadata_canary_present inconsistent")
            if st["any_hidden_pixel_present"] is not exp_pix:
                raise ValueError(f"{sid}.{st_name}.any_hidden_pixel_present inconsistent")
            if st["any_leak_present"] is not exp_leak:
                raise ValueError(f"{sid}.{st_name}.any_leak_present inconsistent")

        recomputed_outcome = classify_scenario_outcome(spec, stages)
        if sc["observed_outcome"] != recomputed_outcome:
            raise ValueError(f"{sid}: observed_outcome mismatch ({sc['observed_outcome']} vs {recomputed_outcome})")
        if not isinstance(sc["outcome_matches_expected"], bool) or sc["outcome_matches_expected"] is not (
            recomputed_outcome == spec["expected_outcome"]
        ):
            raise ValueError(f"{sid}: outcome_matches_expected mismatch")
        if not sc["outcome_matches_expected"]:
            raise ValueError(f"{sid}: committed scenario failed expected outcome ({recomputed_outcome})")

    if tuple(seen_ids) != EXPECTED_SCENARIO_ORDER:
        raise ValueError("Scenario ordering drifted from EXPECTED_SCENARIO_ORDER")

    recomputed_summary = compute_summary(scenarios)
    if not _strict_json_equal(report["summary"], recomputed_summary):
        raise ValueError("Committed summary does not match strictly recomputed summary")
    if not recomputed_summary["all_scenarios_match_expected"]:
        raise ValueError("Committed summary all_scenarios_match_expected is False")

    expected_md = render_markdown_report(report)
    actual_md = md_path.read_text(encoding="utf-8")
    if actual_md != expected_md:
        raise ValueError(f"Committed Markdown {md_path} does not match deterministic generator byte-for-byte")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run or verify the Phase 9 PDF Embedded-Image Forensics Study.")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing committed artifacts.")
    parser.add_argument("--check", action="store_true", help="Verify committed JSON & Markdown artifacts fail-closed.")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        try:
            verify_committed_artifacts(OUT_JSON_PATH, OUT_MD_PATH)
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        print(f"Verified Phase 9 PDF image forensics artifacts ({EXPECTED_TOTAL_SCENARIOS} scenarios).")
        return 0

    report = run_study()
    md = render_markdown_report(report)
    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(md, encoding="utf-8")
        verify_committed_artifacts(OUT_JSON_PATH, OUT_MD_PATH)
    s = report["summary"]
    print(
        f"Phase 9 PDF image forensics study: {s['expected_outcome_matches']}/{s['total_scenarios']} PASS "
        f"(qpdf leaks={s['leak_qpdf_surviving_count']}/{s['leak_scenarios_count']}, "
        f"gs_def={s['leak_gs_pdfwrite_default_surviving_count']}/{s['leak_scenarios_count']}, "
        f"gs_nopt={s['leak_gs_pdfwrite_reencode_jpeg_surviving_count']}/{s['leak_scenarios_count']}, "
        f"gs_img24={s['leak_gs_pdfimage24_surviving_count']}/{s['leak_scenarios_count']})."
    )
    return 0 if s["all_scenarios_match_expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
