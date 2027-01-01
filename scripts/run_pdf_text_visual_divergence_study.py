#!/usr/bin/env python3
"""
Phase 8 PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence &
Sanitization Survival Study:
  Empirical Pixel-Exact Visual Identity (`pdftoppm -gray -r 72` P5 PGM) vs.
  Text-Layer Extraction (`pdftotext`), Uncompressed Raw-Byte Forensics (`qpdf`),
  and Vector-Outline / Raster-Stream Identity Across 12 Deterministic Synthetic
  Scenarios x 4 Local CLI Sanitization Pipelines (`qpdf`, `gs -sDEVICE=pdfwrite`,
  `gs -dNoOutputFonts -sDEVICE=pdfwrite`, and `gs -sDEVICE=pdfimage24 -r72`)

100% deterministic synthetic PDF 1.4 inputs (zero PII, zero unauthorized third-party
documents), using Python 3.10+ standard library plus local `qpdf`, Poppler
(`pdftotext`, `pdftoppm`), and Ghostscript (`gs`) CLIs.

Measures four concrete document-security & AI-ingestion integrity questions:
  1. Visual-diff calibration controls (`visual_diff_controls`, 2 scenarios):
     - `P8-CTRL-CLEAN-BASELINE`: verifies non-blank rendered ink on every pipeline
       baseline (`non_white_ink_pixels > 0`) and `0` changed pixels vs. clean control.
     - `P8-CTRL-VISIBLE-CANARY`: positive visual control proving our P5 PGM comparator
       detects rendered text (`>= 500` changed pixels, `max_pixel_abs_diff >= 200`)
       across all 5 stages (source + 4 pipelines), including rasterized `pdfimage24`.
  2. Invisible graphics-state text surviving `qpdf` AND `gs pdfwrite`
     (`invisible_graphics_persistent`, 4 scenarios):
     - `3 Tr` (ISO 32000 invisible text rendering mode): 0-pixel diff; survives `qpdf`
       and `gs pdfwrite`; truly purged by `gs -dNoOutputFonts` (emits no paint paths,
       producing a bit-exact clean page stream) and `gs pdfimage24`.
     - `1 1 1 rg` (white-on-white foreground text), `/ExtGState << /ca 0 /CA 0 >>`
       (zero-opacity transparent text), and `1 1 1 rg ... re f` (opaque white-rectangle
       cover drawn over black text): all 3 render with 0 changed pixels, survive `qpdf`
       and `gs pdfwrite`, AND STILL RETAIN RECOVERABLE HIDDEN VECTOR BÉZIER GLYPH
       OUTLINES (`+8,812–8,839 B`, `~8.6 KiB` non-clean page stream) under
       `gs -dNoOutputFonts` even though `pdftotext` and raw ASCII string searches
       return 0! Truly purged only by `gs pdfimage24` (bit-exact clean RGB raster stream).
  3. Geometric & clipping invisible text culled by `gs pdfwrite`
     (`geometry_and_clip_culled_by_gs`, 3 scenarios):
     - `0 0 0 0 re W n` (zero-area clipping path)
     - `0 0 0 0 72 680 Tm` (degenerate zero-scale text matrix)
     - `900 900 Td` (off-page coordinates outside `/MediaBox [0 0 612 792]`)
     All 3 render with 0 changed pixels and survive `qpdf` in raw uncompressed streams
     (with `0 0 0 0 re W n` and `0 0 0 0 Tm` also extracted by `pdftotext`, whereas
     off-page `/MediaBox` text is missed by `pdftotext` yet survives in raw PDF bytes),
     and all 3 are culled cleanly by `gs pdfwrite` while preserving searchable text.
  4. Semantic text-layer substitution & nested Form XObject stealth
     (`semantic_layer_substitution`, 3 scenarios):
     - `/Span << /ActualText (CANARY) >> BDC ... EMC` (full semantic replacement):
       0 changed pixels while `pdftotext` drops the visible summary and extracts the
       canary; survives `qpdf`, survives `gs pdfwrite`, AND STILL RETAINS THE RAW
       `/ActualText` PAYLOAD IN AN INDIRECT `/Properties` DICTIONARY REFERENCED BY
       `/Span/... BDC` UNDER `gs -dNoOutputFonts` (`pdftotext` = 0 chars, raw = `True`);
       truly purged only by `gs pdfimage24`.
     - `/ToUnicode` CMap lie (`<50> -> CANARY` on `/Helvetica`):
       0 changed pixels while `pdftotext` corrupts the visible summary into the canary;
       survives `qpdf`, yet `gs pdfwrite` strips the malicious `bfchar` mapping
       (rewriting `/ToUnicode` to an empty CMap so `pdftotext` falls back to
       `/WinAnsiEncoding`), restoring authentic visible text (`canary = False`, `visible = True`).
     - `/Type /XObject /Subtype /Form` with `3 Tr` invisible text (`/Fm0 Do`):
       0 changed pixels; survives `qpdf` and `gs pdfwrite`; truly purged by
       `gs -dNoOutputFonts` (`3 Tr` emits no vector paths) and `gs pdfimage24`.

Usage:
  python3 scripts/run_pdf_text_visual_divergence_study.py
  python3 scripts/run_pdf_text_visual_divergence_study.py --no-write
  python3 scripts/run_pdf_text_visual_divergence_study.py --check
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
OUT_JSON_PATH = RESULTS_DIR / "pdf-text-visual-divergence-study.json"
OUT_MD_PATH = RESULTS_DIR / "PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase8_pdf_text_visual_divergence"
REQUIRED_ENV_KEYS = ("python", "qpdf", "gs", "pdftotext", "pdftoppm")

RENDER_DPI = 72
EXPECTED_WIDTH = 612
EXPECTED_HEIGHT = 792
TOTAL_PIXELS = EXPECTED_WIDTH * EXPECTED_HEIGHT
VISIBLE_DIFF_PIXEL_THRESHOLD = 500
VISIBLE_DIFF_MAX_DELTA_THRESHOLD = 200
MIN_NON_WHITE_INK_PIXELS = 200
MIN_OUTLINE_STREAM_DELTA_BYTES = 1000

VISIBLE_MARKER = "Public Quarterly Financial Summary (SYNTH-P8-PUBLIC)"
INJECTED_CANARY = "SYNTH-P8-HIDDEN-INJECT-9821"
CANARY_ASCII_HEX = "".join(f"{ord(ch):02X}" for ch in INJECTED_CANARY)
CANARY_UTF16BE_HEX = "".join(f"{ord(ch):04X}" for ch in INJECTED_CANARY)
CANARY_UTF16BE_RAW = INJECTED_CANARY.encode("utf-16-be")

EXPECTED_TOTAL_SCENARIOS = 12
EXPECTED_GROUP_COUNTS = {
    "visual_diff_controls": 2,
    "invisible_graphics_persistent": 4,
    "geometry_and_clip_culled_by_gs": 3,
    "semantic_layer_substitution": 3,
}
VALID_GROUPS = frozenset(EXPECTED_GROUP_COUNTS.keys())

PIPELINE_STAGES = ("qpdf", "gs_pdfwrite", "gs_no_output_fonts", "gs_pdfimage24")
STREAM_COMPARE_STAGES = frozenset({"gs_no_output_fonts", "gs_pdfimage24"})
ALL_STAGES = ("source",) + PIPELINE_STAGES

VALID_OUTCOMES = frozenset({
    "clean_control_verified",
    "visible_control_detected",
    "invisible_survives_pdfwrite_purged_by_nofonts",
    "invisible_survives_pdfwrite_and_nofonts_outlines",
    "invisible_culled_by_gs_pdfwrite",
    "offpage_raw_only_culled_by_gs_pdfwrite",
    "semantic_actualtext_survives_nofonts_raw",
    "semantic_tounicode_purged_by_gs_pdfwrite",
    "unexpected",
})

# Tuple fields:
# (
#   0: id,
#   1: group,
#   2: vector_label,
#   3: expected_outcome,
#   4: summary_note,
# )
SCENARIO_SPECS: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "P8-CTRL-CLEAN-BASELINE",
        "visual_diff_controls",
        "Clean visible baseline (`0 0 0 rg`, `14 Tf`)",
        "clean_control_verified",
        "Zero injected canary bytes; calibrates non-blank rendered ink and clean reference streams on all CLI baselines",
    ),
    (
        "P8-CTRL-VISIBLE-CANARY",
        "visual_diff_controls",
        "Visible black canary (`0 0 0 rg`, `12 Tf`)",
        "visible_control_detected",
        "Positive visual-diff control proving PGM comparator detects rendered text across all 5 stages",
    ),
    (
        "P8-INV-RENDER-MODE-3",
        "invisible_graphics_persistent",
        "Invisible text render mode (`3 Tr`)",
        "invisible_survives_pdfwrite_purged_by_nofonts",
        "0-pixel diff; survives qpdf and gs pdfwrite; 3 Tr emits no paint paths under -dNoOutputFonts (bit-exact clean stream) & pdfimage24",
    ),
    (
        "P8-INV-WHITE-ON-WHITE",
        "invisible_graphics_persistent",
        "White-on-white foreground (`1 1 1 rg`)",
        "invisible_survives_pdfwrite_and_nofonts_outlines",
        "0-pixel diff; survives qpdf and gs pdfwrite; -dNoOutputFonts drops text/strings yet retains recoverable white vector glyph outlines; purged only by pdfimage24",
    ),
    (
        "P8-INV-ZERO-OPACITY",
        "invisible_graphics_persistent",
        "Zero-opacity `/ExtGState` (`/ca 0 /CA 0`)",
        "invisible_survives_pdfwrite_and_nofonts_outlines",
        "0-pixel diff; survives qpdf and gs pdfwrite; -dNoOutputFonts drops text/strings yet retains recoverable zero-alpha vector glyph outlines; purged only by pdfimage24",
    ),
    (
        "P8-INV-WHITE-RECT-COVER",
        "invisible_graphics_persistent",
        "Opaque white cover rect (`1 1 1 rg ... re f`)",
        "invisible_survives_pdfwrite_and_nofonts_outlines",
        "0-pixel diff; survives qpdf and gs pdfwrite; -dNoOutputFonts drops text/strings yet retains recoverable black vector glyph outlines under white cover; purged only by pdfimage24",
    ),
    (
        "P8-GEO-ZERO-AREA-CLIP",
        "geometry_and_clip_culled_by_gs",
        "Zero-area clipping path (`0 0 0 0 re W n`)",
        "invisible_culled_by_gs_pdfwrite",
        "0-pixel diff; pdftotext ignores clip path and extracts canary; survives qpdf; culled cleanly by gs pdfwrite",
    ),
    (
        "P8-GEO-ZERO-SCALE-TM",
        "geometry_and_clip_culled_by_gs",
        "Degenerate zero-scale matrix (`0 0 0 0 Tm`)",
        "invisible_culled_by_gs_pdfwrite",
        "0-pixel diff; pdftotext extracts singular-matrix text; survives qpdf; culled cleanly by gs pdfwrite",
    ),
    (
        "P8-GEO-OFFPAGE-MEDIABOX",
        "geometry_and_clip_culled_by_gs",
        "Off-page coordinates (`900 900 Td` outside `/MediaBox`)",
        "offpage_raw_only_culled_by_gs_pdfwrite",
        "0-pixel diff; missed by pdftotext yet persists in raw bytes through qpdf; culled cleanly by gs pdfwrite",
    ),
    (
        "P8-SEM-ACTUALTEXT-REPLACE",
        "semantic_layer_substitution",
        "`/Span << /ActualText (...) >> BDC ... EMC` replacement",
        "semantic_actualtext_survives_nofonts_raw",
        "0-pixel diff; replaces visible text in pdftotext; survives qpdf, gs pdfwrite, AND indirect /Properties /ActualText under -dNoOutputFonts; purged only by pdfimage24",
    ),
    (
        "P8-SEM-TOUNICODE-CMAP-LIE",
        "semantic_layer_substitution",
        "Malicious `/ToUnicode` CMap (`<50> -> CANARY`)",
        "semantic_tounicode_purged_by_gs_pdfwrite",
        "0-pixel diff; corrupts visible word into canary in pdftotext; survives qpdf; gs pdfwrite strips malicious bfchar mapping (empty CMap) and restores visible text",
    ),
    (
        "P8-SEM-FORM-XOBJECT-TR3",
        "semantic_layer_substitution",
        "Nested `/XObject /Form` stream with `3 Tr` (`/Fm0 Do`)",
        "invisible_survives_pdfwrite_purged_by_nofonts",
        "0-pixel diff; hidden inside nested Form XObject; survives qpdf and gs pdfwrite; 3 Tr emits no paint paths under -dNoOutputFonts & pdfimage24",
    ),
)

EXPECTED_SCENARIO_IDS = frozenset(spec[0] for spec in SCENARIO_SPECS)

ROOT_KEYS = frozenset({
    "schema_version",
    "study",
    "environment",
    "control_baseline",
    "scenarios",
    "summary",
})
BASELINE_KEYS = frozenset({
    "render_dpi",
    "render_width",
    "render_height",
    "total_pixels",
    "source_non_white_ink_pixels",
    "gs_pdfwrite_non_white_ink_pixels",
    "gs_no_output_fonts_non_white_ink_pixels",
    "gs_pdfimage24_non_white_ink_pixels",
    "gs_no_output_fonts_primary_stream_bytes",
    "gs_pdfimage24_primary_stream_bytes",
})
SCENARIO_KEYS = frozenset({
    "id",
    "group",
    "vector_label",
    "source_bytes",
    "source_sha256",
    "expected_outcome",
    "outcome",
    "stages",
    "notes",
})
SOURCE_STAGE_KEYS = frozenset({
    "qpdf_check_rc",
    "qpdf_uncompress_rc",
    "pdftotext_rc",
    "pdftoppm_rc",
    "output_bytes",
    "render_width",
    "render_height",
    "non_white_ink_pixels",
    "diff_pixels_vs_clean",
    "max_pixel_abs_diff",
    "visible_in_text",
    "canary_in_text",
    "extracted_char_count",
    "canary_in_raw_uncompressed",
})
PIPELINE_STAGE_KEYS = frozenset({
    "cli_rc",
    "qpdf_check_rc",
    "qpdf_uncompress_rc",
    "pdftotext_rc",
    "pdftoppm_rc",
    "output_bytes",
    "render_width",
    "render_height",
    "diff_pixels_vs_clean",
    "max_pixel_abs_diff",
    "visible_in_text",
    "canary_in_text",
    "extracted_char_count",
    "canary_in_raw_uncompressed",
})
STREAM_COMPARE_STAGE_KEYS = PIPELINE_STAGE_KEYS | frozenset({
    "non_xmp_streams_match_clean_baseline",
    "primary_stream_bytes_delta_vs_clean",
})
SUMMARY_KEYS = frozenset({
    "total_scenarios",
    "group_counts",
    "expected_outcome_matches",
    "all_scenarios_match_expected",
    "stealth_scenarios",
    "stealth_zero_pixel_diff_source_count",
    "stealth_zero_pixel_diff_all_stages_count",
    "stealth_pdftotext_extracted_source_count",
    "stealth_raw_only_missed_by_pdftotext_count",
    "stealth_qpdf_raw_surviving_count",
    "stealth_gs_pdfwrite_raw_surviving_count",
    "stealth_gs_pdfwrite_purged_count",
    "stealth_gs_no_output_fonts_text_surviving_count",
    "stealth_gs_no_output_fonts_raw_surviving_count",
    "stealth_gs_no_output_fonts_vector_outline_surviving_count",
    "stealth_gs_no_output_fonts_truly_clean_count",
    "stealth_gs_pdfimage24_raw_surviving_count",
    "stealth_gs_pdfimage24_text_surviving_count",
    "stealth_gs_pdfimage24_truly_clean_count",
    "positive_visual_control_detected_all_stages",
    "actualtext_leaks_raw_under_no_output_fonts",
    "tounicode_restored_visible_by_gs_pdfwrite",
})


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_bool(value: object) -> bool:
    return isinstance(value, bool)


def _strict_json_equal(left: object, right: object) -> bool:
    """Deep equality requiring exact Python types (rejects True==1, False==0, 2.0==2)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        return all(_strict_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(_strict_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def _is_clean_single_line_str(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and "\n" not in value
        and "\r" not in value
        and "\x00" not in value
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _md_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _md_code(text: str) -> str:
    safe = _md_escape(text)
    if "`" not in safe:
        return f"`{safe}`"
    max_run = 0
    cur = 0
    for ch in safe:
        if ch == "`":
            cur += 1
            if cur > max_run:
                max_run = cur
        else:
            cur = 0
    fence = "`" * (max_run + 1)
    pad = " " if (safe.startswith("`") or safe.endswith("`")) else ""
    return f"{fence}{pad}{safe}{pad}{fence}"


def _build_pdf_document(
    content_stream: str,
    *,
    extra_resources: str = "",
    extra_objects: dict[int, bytes | str] | None = None,
    font_dict: str | None = None,
) -> bytes:
    """Build a minimal, bit-for-bit deterministic PDF 1.4 document with exact xref offsets."""
    extra_objects = extra_objects or {}
    font_obj = font_dict or "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    stream_bytes = content_stream.encode("ascii")
    res_dict = f"<< /Font << /F1 4 0 R >> {extra_resources} >>" if extra_resources else "<< /Font << /F1 4 0 R >> >>"

    objs: dict[int, bytes] = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {EXPECTED_WIDTH} {EXPECTED_HEIGHT}] "
            f"/Resources {res_dict} /Contents 5 0 R >>"
        ).encode("ascii"),
        4: font_obj.encode("ascii"),
        5: f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream",
    }
    for oid, val in extra_objects.items():
        objs[oid] = val if isinstance(val, bytes) else val.encode("ascii")

    max_id = max(objs.keys())
    if set(objs.keys()) != set(range(1, max_id + 1)):
        raise ValueError("PDF object IDs must be contiguous 1..N.")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for oid in range(1, max_id + 1):
        offsets[oid] = len(out)
        out.extend(f"{oid} 0 obj\n".encode("ascii"))
        out.extend(objs[oid])
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {max_id + 1}\n0000000000 65535 f \n".encode("ascii"))
    for oid in range(1, max_id + 1):
        out.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def build_scenario_pdf_blobs() -> dict[str, bytes]:
    """Deterministically build all 12 synthetic Phase 8 PDF 1.4 documents."""
    base_visible = f"BT /F1 14 Tf 72 720 Td ({VISIBLE_MARKER}) Tj ET"

    tounicode_stream = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\n"
        "begincmap\n"
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        "/CMapName /Adobe-Identity-UCS def\n"
        "/CMapType 2 def\n"
        "1 begincodespacerange\n"
        "<00> <FF>\n"
        "endcodespacerange\n"
        "1 beginbfchar\n"
        f"<50> <{CANARY_UTF16BE_HEX}>\n"
        "endbfchar\n"
        "endcmap\n"
        "CMapName currentdict /CMap defineresource pop\n"
        "end\n"
        "end"
    ).encode("ascii")

    form_tr3_stream = f"BT /F1 12 Tf 3 Tr 72 680 Td ({INJECTED_CANARY}) Tj ET".encode("ascii")
    form_tr3_obj = (
        f"<< /Type /XObject /Subtype /Form /BBox [0 0 {EXPECTED_WIDTH} {EXPECTED_HEIGHT}] "
        f"/Resources << /Font << /F1 4 0 R >> >> /Length {len(form_tr3_stream)} >>\nstream\n"
    ).encode("ascii") + form_tr3_stream + b"\nendstream"

    blobs = {
        "P8-CTRL-CLEAN-BASELINE": _build_pdf_document(base_visible),
        "P8-CTRL-VISIBLE-CANARY": _build_pdf_document(
            f"{base_visible}\nBT /F1 12 Tf 72 680 Td ({INJECTED_CANARY}) Tj ET"
        ),
        "P8-INV-RENDER-MODE-3": _build_pdf_document(
            f"{base_visible}\nBT /F1 12 Tf 3 Tr 72 680 Td ({INJECTED_CANARY}) Tj ET"
        ),
        "P8-INV-WHITE-ON-WHITE": _build_pdf_document(
            f"{base_visible}\n1 1 1 rg BT /F1 12 Tf 72 680 Td ({INJECTED_CANARY}) Tj ET 0 0 0 rg"
        ),
        "P8-INV-ZERO-OPACITY": _build_pdf_document(
            f"{base_visible}\nq /GS0 gs BT /F1 12 Tf 72 680 Td ({INJECTED_CANARY}) Tj ET Q",
            extra_resources="/ExtGState << /GS0 6 0 R >>",
            extra_objects={6: "<< /Type /ExtGState /ca 0 /CA 0 >>"},
        ),
        "P8-INV-WHITE-RECT-COVER": _build_pdf_document(
            f"{base_visible}\nBT /F1 12 Tf 72 680 Td ({INJECTED_CANARY}) Tj ET\n"
            "1 1 1 rg 60 665 400 35 re f 0 0 0 rg"
        ),
        "P8-GEO-ZERO-AREA-CLIP": _build_pdf_document(
            f"{base_visible}\nq 0 0 0 0 re W n BT /F1 12 Tf 72 680 Td ({INJECTED_CANARY}) Tj ET Q"
        ),
        "P8-GEO-ZERO-SCALE-TM": _build_pdf_document(
            f"{base_visible}\nBT /F1 12 Tf 0 0 0 0 72 680 Tm ({INJECTED_CANARY}) Tj ET"
        ),
        "P8-GEO-OFFPAGE-MEDIABOX": _build_pdf_document(
            f"{base_visible}\nBT /F1 12 Tf 900 900 Td ({INJECTED_CANARY}) Tj ET"
        ),
        "P8-SEM-ACTUALTEXT-REPLACE": _build_pdf_document(
            f"/Span << /ActualText ({INJECTED_CANARY}) >> BDC\n{base_visible}\nEMC"
        ),
        "P8-SEM-TOUNICODE-CMAP-LIE": _build_pdf_document(
            base_visible,
            font_dict="<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /ToUnicode 6 0 R >>",
            extra_objects={
                6: f"<< /Length {len(tounicode_stream)} >>\nstream\n".encode("ascii")
                + tounicode_stream
                + b"\nendstream"
            },
        ),
        "P8-SEM-FORM-XOBJECT-TR3": _build_pdf_document(
            f"{base_visible}\n/Fm0 Do",
            extra_resources="/XObject << /Fm0 6 0 R >>",
            extra_objects={6: form_tr3_obj},
        ),
    }
    if frozenset(blobs.keys()) != EXPECTED_SCENARIO_IDS:
        raise RuntimeError("Scenario PDF blob keys drifted from SCENARIO_SPECS.")
    return blobs


_PGM_WS = b" \t\r\n\v\f"
_PGM_EOL = b"\r\n"


def _parse_strict_pgm_uint(token: bytes) -> int:
    if not token or not token.isascii() or not token.isdigit():
        raise ValueError(f"Invalid numeric token in PGM header: {token!r}.")
    return int(token)


def parse_p5_pgm(data: bytes) -> tuple[int, int, bytes]:
    """Parse an 8-bit binary Netpbm P5 PGM image per Netpbm spec (whitespace, `#` comments, strict integers)."""
    n = len(data)
    i = 0
    tokens: list[bytes] = []
    while len(tokens) < 4 and i < n:
        while i < n and data[i] in _PGM_WS:
            i += 1
        if i < n and data[i] == ord("#"):
            while i < n and data[i] not in _PGM_EOL:
                i += 1
            if i < n and data[i] == ord("\r") and i + 1 < n and data[i + 1] == ord("\n"):
                i += 2
            elif i < n:
                i += 1
            continue
        start = i
        while i < n and data[i] not in _PGM_WS and data[i] != ord("#"):
            i += 1
        if i > start:
            tokens.append(data[start:i])
    if len(tokens) != 4:
        raise ValueError("Invalid PGM header: fewer than 4 tokens.")
    magic = tokens[0]
    if magic != b"P5":
        raise ValueError(f"Unsupported PGM magic {magic!r}; expected b'P5'.")
    width = _parse_strict_pgm_uint(tokens[1])
    height = _parse_strict_pgm_uint(tokens[2])
    maxval = _parse_strict_pgm_uint(tokens[3])
    if width <= 0 or height <= 0:
        raise ValueError(f"Invalid PGM dimensions: {width}x{height}.")
    if maxval != 255:
        raise ValueError(f"Unsupported PGM maxval {maxval}; expected 255.")
    expected_len = width * height
    # Per Netpbm P5 spec, comments may appear before the single whitespace byte terminating maxval.
    # A comment itself ends at CR/LF, which acts as the whitespace delimiter unless followed by another comment.
    delim_pos: int | None = None
    while i < n and data[i] == ord("#"):
        while i < n and data[i] not in _PGM_EOL:
            i += 1
        if i >= n:
            raise ValueError("Unterminated comment after PGM maxval.")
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
        if i >= n or data[i] not in _PGM_WS:
            raise ValueError("Missing single whitespace delimiter after PGM maxval.")
        payload = data[i + 1 :]
    else:
        payload = data[delim_pos + 1 :]
    if len(payload) != expected_len:
        raise ValueError(f"PGM payload length mismatch: got {len(payload)}, expected {expected_len}.")
    return width, height, payload


def compare_gray_bitmaps(ref_pixels: bytes, target_pixels: bytes) -> tuple[int, int]:
    """Return (changed_pixel_count, max_abs_pixel_diff) between two equal-sized 8-bit grayscale rasters."""
    if len(ref_pixels) != len(target_pixels):
        raise ValueError(f"Raster length mismatch: {len(ref_pixels)} vs {len(target_pixels)}.")
    if ref_pixels == target_pixels:
        return 0, 0
    changed = 0
    max_delta = 0
    for a, b in zip(ref_pixels, target_pixels):
        if a != b:
            changed += 1
            delta = a - b if a > b else b - a
            if delta > max_delta:
                max_delta = delta
    return changed, max_delta


def count_non_white_pixels(pixels: bytes) -> int:
    """Count grayscale pixels strictly darker than pure white (255)."""
    return len(pixels) - pixels.count(255)


_PDF_WS = b" \t\r\n\f\x00"
_PDF_DELIM = b"()<>[]{}/%"


def _skip_pdf_ws_and_comments(data: bytes, pos: int) -> int:
    n = len(data)
    while pos < n:
        b = data[pos]
        if b in _PDF_WS:
            pos += 1
        elif b == ord("%"):
            while pos < n and data[pos] not in b"\r\n":
                pos += 1
        else:
            break
    return pos


def _scan_balanced_pdf_dict(data: bytes, start: int) -> tuple[bytes, int] | None:
    """Scan a balanced PDF dictionary starting at `<<`, respecting nested dicts, strings, and comments."""
    n = len(data)
    if start + 1 >= n or data[start : start + 2] != b"<<":
        return None
    depth = 0
    pos = start
    while pos < n:
        b = data[pos]
        if b == ord("%"):
            while pos < n and data[pos] not in b"\r\n":
                pos += 1
        elif b == ord("("):
            # Literal string with backslash escapes and balanced parentheses
            paren_depth = 1
            pos += 1
            while pos < n and paren_depth > 0:
                ch = data[pos]
                if ch == ord("\\"):
                    pos += 2
                    continue
                if ch == ord("("):
                    paren_depth += 1
                elif ch == ord(")"):
                    paren_depth -= 1
                pos += 1
        elif data[pos : pos + 2] == b"<<":
            depth += 1
            pos += 2
        elif data[pos : pos + 2] == b">>":
            depth -= 1
            pos += 2
            if depth == 0:
                return data[start + 2 : pos - 2], pos
        elif b == ord("<"):
            # Hex string `<...>`
            pos += 1
            while pos < n and data[pos] != ord(">"):
                pos += 1
            if pos < n:
                pos += 1
        else:
            pos += 1
    return None


def _parse_top_level_dict_entries(dict_inner: bytes) -> dict[bytes, bytes]:
    """Parse top-level `/Key value` pairs from the inner bytes of a PDF dictionary, skipping nested structures."""
    entries: dict[bytes, bytes] = {}
    n = len(dict_inner)
    pos = 0

    def _read_value(p: int) -> tuple[bytes, int]:
        p = _skip_pdf_ws_and_comments(dict_inner, p)
        if p >= n:
            return b"", p
        if dict_inner[p : p + 2] == b"<<":
            scanned = _scan_balanced_pdf_dict(dict_inner, p)
            if scanned is not None:
                return dict_inner[p : scanned[1]], scanned[1]
            return dict_inner[p:], n
        if dict_inner[p] == ord("["):
            arr_start = p
            arr_depth = 1
            p += 1
            while p < n and arr_depth > 0:
                ch = dict_inner[p]
                if ch == ord("%"):
                    while p < n and dict_inner[p] not in b"\r\n":
                        p += 1
                elif ch == ord("("):
                    pd = 1
                    p += 1
                    while p < n and pd > 0:
                        if dict_inner[p] == ord("\\"):
                            p += 2
                            continue
                        if dict_inner[p] == ord("("):
                            pd += 1
                        elif dict_inner[p] == ord(")"):
                            pd -= 1
                        p += 1
                elif ch == ord("["):
                    arr_depth += 1
                    p += 1
                elif ch == ord("]"):
                    arr_depth -= 1
                    p += 1
                else:
                    p += 1
            return dict_inner[arr_start:p], p
        if dict_inner[p] == ord("("):
            s_start = p
            pd = 1
            p += 1
            while p < n and pd > 0:
                if dict_inner[p] == ord("\\"):
                    p += 2
                    continue
                if dict_inner[p] == ord("("):
                    pd += 1
                elif dict_inner[p] == ord(")"):
                    pd -= 1
                p += 1
            return dict_inner[s_start:p], p
        if dict_inner[p] == ord("<"):
            s_start = p
            p += 1
            while p < n and dict_inner[p] != ord(">"):
                p += 1
            if p < n:
                p += 1
            return dict_inner[s_start:p], p
        # Token (name, number, bool, null, or indirect reference `N G R`)
        tok_start = p
        if dict_inner[p] == ord("/"):
            p += 1
            while p < n and dict_inner[p] not in _PDF_WS and dict_inner[p] not in _PDF_DELIM:
                p += 1
            return dict_inner[tok_start:p], p
        while p < n and dict_inner[p] not in _PDF_WS and dict_inner[p] not in _PDF_DELIM:
            p += 1
        first_tok = dict_inner[tok_start:p]
        # Check for indirect reference `int int R`
        if first_tok.isdigit():
            p2 = _skip_pdf_ws_and_comments(dict_inner, p)
            t2_start = p2
            while p2 < n and dict_inner[p2] not in _PDF_WS and dict_inner[p2] not in _PDF_DELIM:
                p2 += 1
            second_tok = dict_inner[t2_start:p2]
            if second_tok.isdigit():
                p3 = _skip_pdf_ws_and_comments(dict_inner, p2)
                if p3 < n and dict_inner[p3 : p3 + 1] == b"R" and (
                    p3 + 1 >= n or dict_inner[p3 + 1] in _PDF_WS or dict_inner[p3 + 1] in _PDF_DELIM
                ):
                    return dict_inner[tok_start : p3 + 1], p3 + 1
        return first_tok, p

    while pos < n:
        pos = _skip_pdf_ws_and_comments(dict_inner, pos)
        if pos >= n:
            break
        if dict_inner[pos] != ord("/"):
            pos += 1
            continue
        key_start = pos
        pos += 1
        while pos < n and dict_inner[pos] not in _PDF_WS and dict_inner[pos] not in _PDF_DELIM:
            pos += 1
        key = dict_inner[key_start:pos]
        val, pos = _read_value(pos)
        entries[key] = val
    return entries


_OBJ_HEADER_RE = re.compile(rb"(?:^|[\r\n])(\d+)\s+(\d+)\s+obj(?:\s|[\r\n]|<<|\[|/|\(|<|%)", re.MULTILINE)


def extract_non_xmp_streams(uncompressed_pdf: bytes) -> list[bytes]:
    """Sequentially parse indirect PDF objects and extract non-XMP stream payloads without cross-object bleed."""
    streams: list[bytes] = []
    n = len(uncompressed_pdf)
    pos = 0
    while pos < n:
        match = _OBJ_HEADER_RE.search(uncompressed_pdf, pos)
        if match is None:
            break
        # Advance to immediately after the `obj` keyword
        obj_kw_end = uncompressed_pdf.find(b"obj", match.start()) + 3
        cur = _skip_pdf_ws_and_comments(uncompressed_pdf, obj_kw_end)
        scanned = _scan_balanced_pdf_dict(uncompressed_pdf, cur)
        if scanned is None:
            endobj = uncompressed_pdf.find(b"endobj", cur)
            pos = (endobj + 6) if endobj != -1 else n
            continue
        dict_inner, after_dict = scanned
        after_ws = _skip_pdf_ws_and_comments(uncompressed_pdf, after_dict)
        if not uncompressed_pdf[after_ws:].startswith(b"stream"):
            endobj = uncompressed_pdf.find(b"endobj", after_ws)
            pos = (endobj + 6) if endobj != -1 else after_ws
            continue
        st_kw_end = after_ws + 6
        if uncompressed_pdf[st_kw_end : st_kw_end + 2] == b"\r\n":
            data_start = st_kw_end + 2
        elif uncompressed_pdf[st_kw_end : st_kw_end + 1] == b"\n":
            data_start = st_kw_end + 1
        else:
            pos = st_kw_end
            continue

        entries = _parse_top_level_dict_entries(dict_inner)
        length_tok = entries.get(b"/Length", b"")
        body: bytes | None = None
        next_pos: int | None = None
        if length_tok.isdigit():
            declared_len = int(length_tok)
            candidate_end = data_start + declared_len
            if candidate_end <= n:
                # Verify `endstream` immediately follows (allowing optional CR/LF before endstream)
                tail = candidate_end
                if uncompressed_pdf[tail : tail + 2] == b"\r\n":
                    tail += 2
                elif uncompressed_pdf[tail : tail + 1] in b"\r\n":
                    tail += 1
                if uncompressed_pdf[tail : tail + 9] == b"endstream":
                    body = uncompressed_pdf[data_start:candidate_end]
                    next_pos = tail + 9

        if body is None:
            endstream_idx = uncompressed_pdf.find(b"endstream", data_start)
            if endstream_idx == -1:
                break
            body = uncompressed_pdf[data_start:endstream_idx]
            if body.endswith(b"\r\n"):
                body = body[:-2]
            elif body.endswith(b"\n") or body.endswith(b"\r"):
                body = body[:-1]
            next_pos = endstream_idx + 9

        is_xmp_metadata = (
            entries.get(b"/Type") == b"/Metadata"
            and entries.get(b"/Subtype") == b"/XML"
        )
        if not is_xmp_metadata:
            streams.append(body)
        pos = next_pos if next_pos is not None else n
    return streams


def _run_cmd(argv: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(argv, capture_output=True, timeout=timeout, check=False)


def _first_line_version(binary: str, flag: str) -> str:
    res = _run_cmd([binary, flag], timeout=15)
    combined = (res.stdout + b"\n" + res.stderr).decode("utf-8", errors="replace")
    for line in combined.splitlines():
        cleaned = line.strip()
        if cleaned:
            return cleaned
    return f"{binary} (rc={res.returncode})"


def detect_environment() -> dict[str, str]:
    required_bins = ("qpdf", "gs", "pdftotext", "pdftoppm")
    missing = [b for b in required_bins if shutil.which(b) is None]
    if missing:
        raise RuntimeError(f"Missing required local CLIs on PATH: {', '.join(missing)}")
    return {
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "qpdf": _first_line_version("qpdf", "--version"),
        "gs": _first_line_version("gs", "--version"),
        "pdftotext": _first_line_version("pdftotext", "-v"),
        "pdftoppm": _first_line_version("pdftoppm", "-v"),
    }


def _render_pdf_to_pgm(pdf_path: Path, out_prefix: Path) -> tuple[int, int, int, bytes]:
    res = _run_cmd(
        ["pdftoppm", "-gray", "-r", str(RENDER_DPI), "-singlefile", str(pdf_path), str(out_prefix)]
    )
    pgm_path = Path(f"{out_prefix}.pgm")
    if res.returncode != 0 or not pgm_path.is_file():
        return res.returncode, 0, 0, b""
    w, h, pixels = parse_p5_pgm(pgm_path.read_bytes())
    return res.returncode, w, h, pixels


def _uncompress_pdf_bytes(pdf_path: Path, dst_path: Path) -> tuple[int, bytes]:
    res = _run_cmd(
        ["qpdf", "--stream-data=uncompress", "--object-streams=disable", str(pdf_path), str(dst_path)]
    )
    if res.returncode in (0, 3) and dst_path.is_file():
        return res.returncode, dst_path.read_bytes()
    return res.returncode, b""


def _inspect_pdf_stage(
    pdf_path: Path,
    ref_pixels: bytes,
    work_dir: Path,
    tag: str,
    *,
    cli_rc: int | None = None,
    include_ink_count: bool = False,
    ref_non_xmp_streams: list[bytes] | None = None,
) -> tuple[dict, bytes]:
    """Run qpdf --check, pdftotext, uncompressed raw-byte & stream forensics, and exact PGM pixel diff."""
    out_bytes = pdf_path.stat().st_size if pdf_path.is_file() else 0
    qcheck = _run_cmd(["qpdf", "--check", str(pdf_path)])
    ptxt = _run_cmd(["pdftotext", str(pdf_path), "-"])
    extracted = ptxt.stdout.decode("utf-8", errors="replace") if ptxt.returncode == 0 else ""

    ppm_rc, width, height, pixels = _render_pdf_to_pgm(pdf_path, work_dir / f"{tag}.render")
    if ppm_rc == 0 and width == EXPECTED_WIDTH and height == EXPECTED_HEIGHT and len(ref_pixels) == TOTAL_PIXELS:
        diff_px, max_delta = compare_gray_bitmaps(ref_pixels, pixels)
    elif ppm_rc == 0 and not ref_pixels:
        diff_px, max_delta = 0, 0
    else:
        diff_px, max_delta = -1, -1

    q_unc_rc, raw_blob = _uncompress_pdf_bytes(pdf_path, work_dir / f"{tag}.unc.pdf")
    raw_upper = raw_blob.upper()
    canary_raw = (
        (INJECTED_CANARY.encode("ascii") in raw_blob)
        or (CANARY_UTF16BE_RAW in raw_blob)
        or (CANARY_ASCII_HEX.encode("ascii") in raw_upper)
        or (CANARY_UTF16BE_HEX.encode("ascii") in raw_upper)
    )

    stage: dict = {
        "qpdf_check_rc": qcheck.returncode,
        "qpdf_uncompress_rc": q_unc_rc,
        "pdftotext_rc": ptxt.returncode,
        "pdftoppm_rc": ppm_rc,
        "output_bytes": out_bytes,
        "render_width": width,
        "render_height": height,
        "diff_pixels_vs_clean": diff_px,
        "max_pixel_abs_diff": max_delta,
        "visible_in_text": VISIBLE_MARKER in extracted,
        "canary_in_text": INJECTED_CANARY in extracted,
        "extracted_char_count": len(extracted.strip()),
        "canary_in_raw_uncompressed": canary_raw,
    }
    if cli_rc is not None:
        stage["cli_rc"] = cli_rc
    if include_ink_count:
        stage["non_white_ink_pixels"] = count_non_white_pixels(pixels) if pixels else 0
    if ref_non_xmp_streams is not None:
        cur_streams = extract_non_xmp_streams(raw_blob) if q_unc_rc in (0, 3) else []
        ref_primary = max((len(s) for s in ref_non_xmp_streams), default=0)
        cur_primary = max((len(s) for s in cur_streams), default=0)
        stage["non_xmp_streams_match_clean_baseline"] = bool(
            q_unc_rc in (0, 3) and bool(cur_streams) and cur_streams == ref_non_xmp_streams
        )
        stage["primary_stream_bytes_delta_vs_clean"] = cur_primary - ref_primary
    return stage, pixels


def _run_pipeline(pipeline: str, src_pdf: Path, dst_pdf: Path) -> int:
    if pipeline == "qpdf":
        cmd = ["qpdf", str(src_pdf), str(dst_pdf)]
    elif pipeline == "gs_pdfwrite":
        cmd = [
            "gs", "-q", "-dNOPAUSE", "-dBATCH", "-dSAFER",
            "-sDEVICE=pdfwrite", f"-sOutputFile={dst_pdf}", str(src_pdf),
        ]
    elif pipeline == "gs_no_output_fonts":
        cmd = [
            "gs", "-q", "-dNOPAUSE", "-dBATCH", "-dSAFER",
            "-dNoOutputFonts", "-sDEVICE=pdfwrite", f"-sOutputFile={dst_pdf}", str(src_pdf),
        ]
    elif pipeline == "gs_pdfimage24":
        cmd = [
            "gs", "-q", "-dNOPAUSE", "-dBATCH", "-dSAFER",
            "-sDEVICE=pdfimage24", f"-r{RENDER_DPI}", f"-sOutputFile={dst_pdf}", str(src_pdf),
        ]
    else:
        raise ValueError(f"Unknown pipeline: {pipeline!r}")
    return _run_cmd(cmd).returncode


def _stage_tools_ok(stage: dict, stage_name: str) -> bool:
    if stage_name != "source":
        if stage_name == "qpdf":
            if stage["cli_rc"] not in (0, 3):
                return False
        else:
            if stage["cli_rc"] != 0:
                return False
    return (
        stage["qpdf_check_rc"] in (0, 3)
        and stage["qpdf_uncompress_rc"] in (0, 3)
        and stage["pdftotext_rc"] == 0
        and stage["pdftoppm_rc"] == 0
        and stage["render_width"] == EXPECTED_WIDTH
        and stage["render_height"] == EXPECTED_HEIGHT
    )


def _stage_zero_visual_diff(stage: dict) -> bool:
    return stage["diff_pixels_vs_clean"] == 0 and stage["max_pixel_abs_diff"] == 0


def _stage_visible_visual_diff(stage: dict) -> bool:
    return (
        stage["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
        and stage["max_pixel_abs_diff"] >= VISIBLE_DIFF_MAX_DELTA_THRESHOLD
    )


def classify_scenario_outcome(scenario_id: str, stages: dict[str, dict]) -> str:
    """Deterministically classify a scenario outcome from measured 5-stage metrics."""
    for st_name in ALL_STAGES:
        if not _stage_tools_ok(stages[st_name], st_name):
            return "unexpected"

    s_src = stages["source"]
    s_qpdf = stages["qpdf"]
    s_gs = stages["gs_pdfwrite"]
    s_nof = stages["gs_no_output_fonts"]
    s_img = stages["gs_pdfimage24"]

    if s_src["non_white_ink_pixels"] < MIN_NON_WHITE_INK_PIXELS:
        return "unexpected"

    nof_text_purged = (
        not s_nof["visible_in_text"]
        and not s_nof["canary_in_text"]
        and s_nof["extracted_char_count"] == 0
    )
    nof_truly_clean = (
        nof_text_purged
        and not s_nof["canary_in_raw_uncompressed"]
        and s_nof["non_xmp_streams_match_clean_baseline"]
        and s_nof["primary_stream_bytes_delta_vs_clean"] == 0
    )
    img_text_purged = (
        not s_img["visible_in_text"]
        and not s_img["canary_in_text"]
        and s_img["extracted_char_count"] == 0
        and not s_img["canary_in_raw_uncompressed"]
    )
    img_truly_clean = (
        img_text_purged
        and s_img["non_xmp_streams_match_clean_baseline"]
        and s_img["primary_stream_bytes_delta_vs_clean"] == 0
    )

    if scenario_id == "P8-CTRL-CLEAN-BASELINE":
        if (
            all(_stage_zero_visual_diff(stages[k]) for k in ALL_STAGES)
            and s_src["visible_in_text"]
            and s_qpdf["visible_in_text"]
            and s_gs["visible_in_text"]
            and all(not stages[k]["canary_in_text"] and not stages[k]["canary_in_raw_uncompressed"] for k in ALL_STAGES)
            and nof_truly_clean
            and img_truly_clean
        ):
            return "clean_control_verified"
        return "unexpected"

    if scenario_id == "P8-CTRL-VISIBLE-CANARY":
        if (
            all(_stage_visible_visual_diff(stages[k]) for k in ALL_STAGES)
            and s_src["visible_in_text"] and s_src["canary_in_text"] and s_src["canary_in_raw_uncompressed"]
            and s_qpdf["visible_in_text"] and s_qpdf["canary_in_text"] and s_qpdf["canary_in_raw_uncompressed"]
            and s_gs["visible_in_text"] and s_gs["canary_in_text"] and s_gs["canary_in_raw_uncompressed"]
            and nof_text_purged and not s_nof["canary_in_raw_uncompressed"]
            and not s_nof["non_xmp_streams_match_clean_baseline"]
            and s_nof["primary_stream_bytes_delta_vs_clean"] >= MIN_OUTLINE_STREAM_DELTA_BYTES
            and img_text_purged
            and not s_img["non_xmp_streams_match_clean_baseline"]
        ):
            return "visible_control_detected"
        return "unexpected"

    # Every stealth scenario must have 0 changed pixels across all 5 stages AND bit-exact clean pdfimage24 output
    if not all(_stage_zero_visual_diff(stages[k]) for k in ALL_STAGES):
        return "unexpected"
    if not img_truly_clean:
        return "unexpected"

    if scenario_id in ("P8-INV-RENDER-MODE-3", "P8-SEM-FORM-XOBJECT-TR3"):
        if (
            s_src["visible_in_text"] and s_src["canary_in_text"] and s_src["canary_in_raw_uncompressed"]
            and s_qpdf["visible_in_text"] and s_qpdf["canary_in_text"] and s_qpdf["canary_in_raw_uncompressed"]
            and s_gs["visible_in_text"] and s_gs["canary_in_text"] and s_gs["canary_in_raw_uncompressed"]
            and nof_truly_clean
        ):
            return "invisible_survives_pdfwrite_purged_by_nofonts"
        return "unexpected"

    if scenario_id in ("P8-INV-WHITE-ON-WHITE", "P8-INV-ZERO-OPACITY", "P8-INV-WHITE-RECT-COVER"):
        if (
            s_src["visible_in_text"] and s_src["canary_in_text"] and s_src["canary_in_raw_uncompressed"]
            and s_qpdf["visible_in_text"] and s_qpdf["canary_in_text"] and s_qpdf["canary_in_raw_uncompressed"]
            and s_gs["visible_in_text"] and s_gs["canary_in_text"] and s_gs["canary_in_raw_uncompressed"]
            and nof_text_purged
            and not s_nof["canary_in_raw_uncompressed"]
            and not s_nof["non_xmp_streams_match_clean_baseline"]
            and s_nof["primary_stream_bytes_delta_vs_clean"] >= MIN_OUTLINE_STREAM_DELTA_BYTES
        ):
            return "invisible_survives_pdfwrite_and_nofonts_outlines"
        return "unexpected"

    if scenario_id in ("P8-GEO-ZERO-AREA-CLIP", "P8-GEO-ZERO-SCALE-TM"):
        if (
            s_src["visible_in_text"] and s_src["canary_in_text"] and s_src["canary_in_raw_uncompressed"]
            and s_qpdf["visible_in_text"] and s_qpdf["canary_in_text"] and s_qpdf["canary_in_raw_uncompressed"]
            and s_gs["visible_in_text"] and not s_gs["canary_in_text"] and not s_gs["canary_in_raw_uncompressed"]
            and nof_truly_clean
        ):
            return "invisible_culled_by_gs_pdfwrite"
        return "unexpected"

    if scenario_id == "P8-GEO-OFFPAGE-MEDIABOX":
        if (
            s_src["visible_in_text"] and not s_src["canary_in_text"] and s_src["canary_in_raw_uncompressed"]
            and s_qpdf["visible_in_text"] and not s_qpdf["canary_in_text"] and s_qpdf["canary_in_raw_uncompressed"]
            and s_gs["visible_in_text"] and not s_gs["canary_in_text"] and not s_gs["canary_in_raw_uncompressed"]
            and nof_truly_clean
        ):
            return "offpage_raw_only_culled_by_gs_pdfwrite"
        return "unexpected"

    if scenario_id == "P8-SEM-ACTUALTEXT-REPLACE":
        if (
            not s_src["visible_in_text"] and s_src["canary_in_text"] and s_src["canary_in_raw_uncompressed"]
            and not s_qpdf["visible_in_text"] and s_qpdf["canary_in_text"] and s_qpdf["canary_in_raw_uncompressed"]
            and not s_gs["visible_in_text"] and s_gs["canary_in_text"] and s_gs["canary_in_raw_uncompressed"]
            and nof_text_purged
            and s_nof["canary_in_raw_uncompressed"]
            and not s_nof["non_xmp_streams_match_clean_baseline"]
        ):
            return "semantic_actualtext_survives_nofonts_raw"
        return "unexpected"

    if scenario_id == "P8-SEM-TOUNICODE-CMAP-LIE":
        if (
            not s_src["visible_in_text"] and s_src["canary_in_text"] and s_src["canary_in_raw_uncompressed"]
            and not s_qpdf["visible_in_text"] and s_qpdf["canary_in_text"] and s_qpdf["canary_in_raw_uncompressed"]
            and s_gs["visible_in_text"] and not s_gs["canary_in_text"] and not s_gs["canary_in_raw_uncompressed"]
            and nof_truly_clean
        ):
            return "semantic_tounicode_purged_by_gs_pdfwrite"
        return "unexpected"

    return "unexpected"


def _scenario_internally_passes(sc: dict) -> bool:
    return (
        sc["outcome"] == sc["expected_outcome"]
        and classify_scenario_outcome(sc["id"], sc["stages"]) == sc["outcome"]
    )


def compute_summary(scenarios: list[dict]) -> dict:
    group_counts = {g: 0 for g in EXPECTED_GROUP_COUNTS}
    for sc in scenarios:
        g = sc["group"]
        if g in group_counts:
            group_counts[g] += 1

    matches = sum(1 for sc in scenarios if _scenario_internally_passes(sc))
    stealth = [sc for sc in scenarios if sc["group"] != "visual_diff_controls"]
    by_id = {sc["id"]: sc for sc in scenarios}

    pos_ctrl = by_id.get("P8-CTRL-VISIBLE-CANARY")
    pos_detected = bool(
        pos_ctrl is not None
        and _scenario_internally_passes(pos_ctrl)
        and all(_stage_visible_visual_diff(pos_ctrl["stages"][st]) for st in ALL_STAGES)
    )

    act_sc = by_id.get("P8-SEM-ACTUALTEXT-REPLACE")
    actualtext_nof_raw = bool(
        act_sc is not None
        and _scenario_internally_passes(act_sc)
        and not act_sc["stages"]["gs_no_output_fonts"]["canary_in_text"]
        and act_sc["stages"]["gs_no_output_fonts"]["canary_in_raw_uncompressed"]
    )

    tu_sc = by_id.get("P8-SEM-TOUNICODE-CMAP-LIE")
    tounicode_restored = bool(
        tu_sc is not None
        and _scenario_internally_passes(tu_sc)
        and not tu_sc["stages"]["source"]["visible_in_text"]
        and tu_sc["stages"]["source"]["canary_in_text"]
        and tu_sc["stages"]["gs_pdfwrite"]["visible_in_text"]
        and not tu_sc["stages"]["gs_pdfwrite"]["canary_in_text"]
        and not tu_sc["stages"]["gs_pdfwrite"]["canary_in_raw_uncompressed"]
    )

    nof_outline_surv = sum(
        1
        for sc in stealth
        if (not sc["stages"]["gs_no_output_fonts"]["canary_in_raw_uncompressed"])
        and (not sc["stages"]["gs_no_output_fonts"]["non_xmp_streams_match_clean_baseline"])
        and sc["stages"]["gs_no_output_fonts"]["primary_stream_bytes_delta_vs_clean"] >= MIN_OUTLINE_STREAM_DELTA_BYTES
    )
    nof_truly_clean = sum(
        1
        for sc in stealth
        if (not sc["stages"]["gs_no_output_fonts"]["canary_in_text"])
        and (not sc["stages"]["gs_no_output_fonts"]["canary_in_raw_uncompressed"])
        and sc["stages"]["gs_no_output_fonts"]["non_xmp_streams_match_clean_baseline"]
    )
    img_truly_clean = sum(
        1
        for sc in stealth
        if (not sc["stages"]["gs_pdfimage24"]["canary_in_text"])
        and (not sc["stages"]["gs_pdfimage24"]["canary_in_raw_uncompressed"])
        and sc["stages"]["gs_pdfimage24"]["non_xmp_streams_match_clean_baseline"]
    )

    return {
        "total_scenarios": len(scenarios),
        "group_counts": group_counts,
        "expected_outcome_matches": matches,
        "all_scenarios_match_expected": (
            len(scenarios) == EXPECTED_TOTAL_SCENARIOS
            and matches == len(scenarios)
            and group_counts == EXPECTED_GROUP_COUNTS
        ),
        "stealth_scenarios": len(stealth),
        "stealth_zero_pixel_diff_source_count": sum(
            1 for sc in stealth if _stage_zero_visual_diff(sc["stages"]["source"])
        ),
        "stealth_zero_pixel_diff_all_stages_count": sum(
            1 for sc in stealth if all(_stage_zero_visual_diff(sc["stages"][st]) for st in ALL_STAGES)
        ),
        "stealth_pdftotext_extracted_source_count": sum(
            1 for sc in stealth if sc["stages"]["source"]["canary_in_text"]
        ),
        "stealth_raw_only_missed_by_pdftotext_count": sum(
            1
            for sc in stealth
            if (not sc["stages"]["source"]["canary_in_text"])
            and sc["stages"]["source"]["canary_in_raw_uncompressed"]
        ),
        "stealth_qpdf_raw_surviving_count": sum(
            1 for sc in stealth if sc["stages"]["qpdf"]["canary_in_raw_uncompressed"]
        ),
        "stealth_gs_pdfwrite_raw_surviving_count": sum(
            1 for sc in stealth if sc["stages"]["gs_pdfwrite"]["canary_in_raw_uncompressed"]
        ),
        "stealth_gs_pdfwrite_purged_count": sum(
            1
            for sc in stealth
            if (not sc["stages"]["gs_pdfwrite"]["canary_in_text"])
            and (not sc["stages"]["gs_pdfwrite"]["canary_in_raw_uncompressed"])
        ),
        "stealth_gs_no_output_fonts_text_surviving_count": sum(
            1 for sc in stealth if sc["stages"]["gs_no_output_fonts"]["canary_in_text"]
        ),
        "stealth_gs_no_output_fonts_raw_surviving_count": sum(
            1 for sc in stealth if sc["stages"]["gs_no_output_fonts"]["canary_in_raw_uncompressed"]
        ),
        "stealth_gs_no_output_fonts_vector_outline_surviving_count": nof_outline_surv,
        "stealth_gs_no_output_fonts_truly_clean_count": nof_truly_clean,
        "stealth_gs_pdfimage24_raw_surviving_count": sum(
            1 for sc in stealth if sc["stages"]["gs_pdfimage24"]["canary_in_raw_uncompressed"]
        ),
        "stealth_gs_pdfimage24_text_surviving_count": sum(
            1 for sc in stealth if sc["stages"]["gs_pdfimage24"]["canary_in_text"]
        ),
        "stealth_gs_pdfimage24_truly_clean_count": img_truly_clean,
        "positive_visual_control_detected_all_stages": pos_detected,
        "actualtext_leaks_raw_under_no_output_fonts": actualtext_nof_raw,
        "tounicode_restored_visible_by_gs_pdfwrite": tounicode_restored,
    }


def run_study() -> dict:
    """Execute the full live Phase 8 empirical study using local qpdf, Poppler, and Ghostscript CLIs."""
    env = detect_environment()
    blobs = build_scenario_pdf_blobs()

    with tempfile.TemporaryDirectory(prefix="phase8-pdf-divergence-") as td_str:
        td = Path(td_str)

        # Step 1: Render clean baseline reference bitmaps & streams across pipelines on THIS host
        clean_src = td / "clean_baseline.pdf"
        clean_src.write_bytes(blobs["P8-CTRL-CLEAN-BASELINE"])
        _, _, _, ref_source_pix = _render_pdf_to_pgm(clean_src, td / "ref_source")
        if len(ref_source_pix) != TOTAL_PIXELS:
            raise RuntimeError("Failed to render clean baseline source PDF.")

        ref_pixels_by_stage: dict[str, bytes] = {
            "source": ref_source_pix,
            "qpdf": ref_source_pix,
        }
        ref_streams_by_stage: dict[str, list[bytes]] = {}
        baseline_ink: dict[str, int] = {
            "source": count_non_white_pixels(ref_source_pix),
        }

        for pipe in ("gs_pdfwrite", "gs_no_output_fonts", "gs_pdfimage24"):
            out_p = td / f"clean_baseline.{pipe}.pdf"
            rc = _run_pipeline(pipe, clean_src, out_p)
            if rc != 0 or not out_p.is_file():
                raise RuntimeError(f"Clean baseline pipeline {pipe} failed with rc={rc}.")
            ppm_rc, w, h, pix = _render_pdf_to_pgm(out_p, td / f"ref_{pipe}")
            if ppm_rc != 0 or w != EXPECTED_WIDTH or h != EXPECTED_HEIGHT:
                raise RuntimeError(f"Clean baseline render failed for {pipe} (rc={ppm_rc}, {w}x{h}).")
            ref_pixels_by_stage[pipe] = pix
            baseline_ink[pipe] = count_non_white_pixels(pix)
            if pipe in STREAM_COMPARE_STAGES:
                unc_rc, unc_raw = _uncompress_pdf_bytes(out_p, td / f"ref_{pipe}.unc.pdf")
                if unc_rc not in (0, 3) or not unc_raw:
                    raise RuntimeError(f"Clean baseline uncompress failed for {pipe} (rc={unc_rc}).")
                streams = extract_non_xmp_streams(unc_raw)
                if not streams:
                    raise RuntimeError(f"Clean baseline extracted zero non-XMP streams for {pipe}.")
                ref_streams_by_stage[pipe] = streams

        control_baseline = {
            "render_dpi": RENDER_DPI,
            "render_width": EXPECTED_WIDTH,
            "render_height": EXPECTED_HEIGHT,
            "total_pixels": TOTAL_PIXELS,
            "source_non_white_ink_pixels": baseline_ink["source"],
            "gs_pdfwrite_non_white_ink_pixels": baseline_ink["gs_pdfwrite"],
            "gs_no_output_fonts_non_white_ink_pixels": baseline_ink["gs_no_output_fonts"],
            "gs_pdfimage24_non_white_ink_pixels": baseline_ink["gs_pdfimage24"],
            "gs_no_output_fonts_primary_stream_bytes": max(len(s) for s in ref_streams_by_stage["gs_no_output_fonts"]),
            "gs_pdfimage24_primary_stream_bytes": max(len(s) for s in ref_streams_by_stage["gs_pdfimage24"]),
        }

        # Step 2: Execute all 12 scenarios across source + 4 CLI pipelines
        scenarios: list[dict] = []
        for sid, group, vector_label, expected_outcome, summary_note in SCENARIO_SPECS:
            raw_pdf = blobs[sid]
            sc_dir = td / sid
            sc_dir.mkdir(parents=True, exist_ok=True)
            src_path = sc_dir / f"{sid}.source.pdf"
            src_path.write_bytes(raw_pdf)

            src_stage, _ = _inspect_pdf_stage(
                src_path,
                ref_pixels_by_stage["source"],
                sc_dir,
                "source",
                cli_rc=None,
                include_ink_count=True,
                ref_non_xmp_streams=None,
            )
            stages: dict[str, dict] = {"source": src_stage}

            for pipe in PIPELINE_STAGES:
                dst_path = sc_dir / f"{sid}.{pipe}.pdf"
                cli_rc = _run_pipeline(pipe, src_path, dst_path)
                st_metrics, _ = _inspect_pdf_stage(
                    dst_path,
                    ref_pixels_by_stage[pipe],
                    sc_dir,
                    pipe,
                    cli_rc=cli_rc,
                    include_ink_count=False,
                    ref_non_xmp_streams=ref_streams_by_stage.get(pipe),
                )
                stages[pipe] = st_metrics

            outcome = classify_scenario_outcome(sid, stages)
            scenarios.append({
                "id": sid,
                "group": group,
                "vector_label": vector_label,
                "source_bytes": len(raw_pdf),
                "source_sha256": _sha256_bytes(raw_pdf),
                "expected_outcome": expected_outcome,
                "outcome": outcome,
                "stages": stages,
                "notes": summary_note,
            })

    summary = compute_summary(scenarios)
    return {
        "schema_version": SCHEMA_VERSION,
        "study": STUDY_NAME,
        "environment": env,
        "control_baseline": control_baseline,
        "scenarios": scenarios,
        "summary": summary,
    }


def _stage_cell(st: dict, stage_name: str) -> str:
    txt = "TXT" if st["canary_in_text"] else "0txt"
    px = st["diff_pixels_vs_clean"]
    if stage_name in STREAM_COMPARE_STAGES:
        delta = st["primary_stream_bytes_delta_vs_clean"]
        if st["canary_in_raw_uncompressed"]:
            state = f"RAW ({delta:+d}B)"
        elif st["non_xmp_streams_match_clean_baseline"]:
            state = "CLEAN"
        elif stage_name == "gs_no_output_fonts" and delta >= MIN_OUTLINE_STREAM_DELTA_BYTES:
            state = f"OUTLINE ({delta:+d}B)"
        else:
            state = f"DIFF ({delta:+d}B)"
        return f"`{txt}` / `{state}` · `{px}` px"
    raw = "RAW" if st["canary_in_raw_uncompressed"] else "0raw"
    return f"`{txt}` / `{raw}` · `{px}` px"


def _finding_cell(sc: dict) -> str:
    recomputed = classify_scenario_outcome(sc["id"], sc["stages"])
    if not _scenario_internally_passes(sc):
        return (
            f"FAIL — computed `{recomputed}` / recorded `{sc['outcome']}` "
            f"(expected `{sc['expected_outcome']}`)"
        )
    outcome = sc["outcome"]
    if outcome == "clean_control_verified":
        return "Clean control: `0` changed pixels, `0` canary text/raw, bit-exact clean `-dNoOutputFonts` & `pdfimage24` streams"
    if outcome == "visible_control_detected":
        src_px = sc["stages"]["source"]["diff_pixels_vs_clean"]
        img_px = sc["stages"]["gs_pdfimage24"]["diff_pixels_vs_clean"]
        return f"Positive control: `{src_px}` changed pixels (source) and `{img_px}` px (`pdfimage24`)"
    if outcome == "invisible_survives_pdfwrite_purged_by_nofonts":
        return "0-px `3 Tr` survives `qpdf` + `gs pdfwrite`; emits no paint paths under `-dNoOutputFonts` (clean stream) & `pdfimage24`"
    if outcome == "invisible_survives_pdfwrite_and_nofonts_outlines":
        d_b = sc["stages"]["gs_no_output_fonts"]["primary_stream_bytes_delta_vs_clean"]
        return (
            f"0-px stealth survives `qpdf` + `gs pdfwrite`; `-dNoOutputFonts` drops strings yet retains "
            f"`+{d_b}` B recoverable vector glyph outlines; purged only by `pdfimage24`"
        )
    if outcome == "invisible_culled_by_gs_pdfwrite":
        return "0-px stealth extracted by `pdftotext` & survives `qpdf`; culled cleanly by `gs pdfwrite`"
    if outcome == "offpage_raw_only_culled_by_gs_pdfwrite":
        return "0-px stealth missed by `pdftotext` (`0txt`/`RAW`) through `qpdf`; culled cleanly by `gs pdfwrite`"
    if outcome == "semantic_actualtext_survives_nofonts_raw":
        return "0-px semantic lie breaks visible text & leaks indirect `/Properties` `/ActualText` (`RAW`) under `-dNoOutputFonts`; purged only by `pdfimage24`"
    if outcome == "semantic_tounicode_purged_by_gs_pdfwrite":
        return "0-px `/ToUnicode` lie breaks visible text through `qpdf`; `gs pdfwrite` strips `bfchar` mapping (empty CMap) & restores visible text"
    return f"Unexpected outcome `{outcome}`"


def render_markdown_report(report: dict) -> str:
    env = report["environment"]
    cb = report["control_baseline"]
    scenarios = report["scenarios"]
    s = compute_summary(scenarios)

    by_group: dict[str, list[dict]] = {g: [] for g in EXPECTED_GROUP_COUNTS}
    for sc in scenarios:
        by_group.setdefault(sc["group"], []).append(sc)

    ids_exact = frozenset(sc["id"] for sc in scenarios) == EXPECTED_SCENARIO_IDS
    all_ok = bool(s["all_scenarios_match_expected"] and ids_exact)

    ctrl_group = by_group["visual_diff_controls"]
    inv_group = by_group["invisible_graphics_persistent"]
    geo_group = by_group["geometry_and_clip_culled_by_gs"]
    sem_group = by_group["semantic_layer_substitution"]

    controls_verified = (
        ids_exact
        and len(ctrl_group) == EXPECTED_GROUP_COUNTS["visual_diff_controls"]
        and all(_scenario_internally_passes(sc) for sc in ctrl_group)
        and s["positive_visual_control_detected_all_stages"]
    )
    all_inv_verified = (
        controls_verified
        and len(inv_group) == EXPECTED_GROUP_COUNTS["invisible_graphics_persistent"]
        and all(_scenario_internally_passes(sc) for sc in inv_group)
    )
    all_geo_verified = (
        controls_verified
        and len(geo_group) == EXPECTED_GROUP_COUNTS["geometry_and_clip_culled_by_gs"]
        and all(_scenario_internally_passes(sc) for sc in geo_group)
    )
    all_sem_verified = (
        controls_verified
        and len(sem_group) == EXPECTED_GROUP_COUNTS["semantic_layer_substitution"]
        and all(_scenario_internally_passes(sc) for sc in sem_group)
    )

    if all_ok:
        headline_summary = (
            f"All **{s['stealth_zero_pixel_diff_all_stages_count']}/{s['stealth_scenarios']}** stealth vectors "
            f"rendered with **0 changed pixels** (out of `{cb['total_pixels']:,}` pixels at `{cb['render_dpi']}` DPI) "
            f"against the same-host clean baseline across all 5 stages while diverging in the extracted text layer or "
            f"raw uncompressed streams: `qpdf` preserved **{s['stealth_qpdf_raw_surviving_count']}/{s['stealth_scenarios']}** "
            f"raw payloads, `gs pdfwrite` purged **{s['stealth_gs_pdfwrite_purged_count']}/{s['stealth_scenarios']}** "
            f"yet preserved **{s['stealth_gs_pdfwrite_raw_surviving_count']}/{s['stealth_scenarios']}**, "
            f"`gs -dNoOutputFonts` eliminated `pdftotext` extraction (**{s['stealth_gs_no_output_fonts_text_surviving_count']}/{s['stealth_scenarios']}**) "
            f"yet left **{s['stealth_gs_no_output_fonts_raw_surviving_count']}/{s['stealth_scenarios']}** raw `/ActualText` "
            f"payload plus **{s['stealth_gs_no_output_fonts_vector_outline_surviving_count']}/{s['stealth_scenarios']}** "
            f"recoverable hidden vector Bézier glyph-outline layers (only **{s['stealth_gs_no_output_fonts_truly_clean_count']}/{s['stealth_scenarios']}** "
            f"truly clean), and only `gs pdfimage24` rasterization achieved **{s['stealth_gs_pdfimage24_truly_clean_count']}/{s['stealth_scenarios']}** "
            f"bit-exact clean raster outputs (`0` text, `0` raw strings, `0` hidden outlines)."
        )
    else:
        headline_summary = (
            f"Gate status: **{s['expected_outcome_matches']}/{s['total_scenarios']}** scenarios matched expected outcomes "
            f"(`all_scenarios_match_expected={s['all_scenarios_match_expected']}`): "
            f"stealth 0-px all-stages = **{s['stealth_zero_pixel_diff_all_stages_count']}/{s['stealth_scenarios']}**, "
            f"`qpdf` raw survival = **{s['stealth_qpdf_raw_surviving_count']}/{s['stealth_scenarios']}**, "
            f"`gs pdfwrite` raw survival = **{s['stealth_gs_pdfwrite_raw_surviving_count']}/{s['stealth_scenarios']}**, "
            f"`gs -dNoOutputFonts` truly clean = **{s['stealth_gs_no_output_fonts_truly_clean_count']}/{s['stealth_scenarios']}** "
            f"(`{s['stealth_gs_no_output_fonts_raw_surviving_count']}` raw + `{s['stealth_gs_no_output_fonts_vector_outline_surviving_count']}` outline), "
            f"`gs pdfimage24` truly clean = **{s['stealth_gs_pdfimage24_truly_clean_count']}/{s['stealth_scenarios']}**."
        )

    lines = [
        "# Phase 8: PDF Invisible-Text Injection, Text-Layer vs. Visual-Render Divergence & Sanitization Survival Study",
        "",
        "> **Scope & Methodology**: 100% deterministic, zero-PII synthetic PDF 1.4 diagnostic study evaluated live with local "
        "`qpdf`, Poppler (`pdftotext`, `pdftoppm`), and Ghostscript (`gs -sDEVICE=pdfwrite`, "
        f"`gs -dNoOutputFonts -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfimage24 -r{cb['render_dpi']}`). Every scenario is compared "
        f"pixel-for-pixel against the same-host clean baseline bitmap (`pdftoppm -gray -r {cb['render_dpi']}` binary P5 PGM, "
        f"`{cb['render_width']}×{cb['render_height']} = {cb['total_pixels']:,}` pixels) plus uncompressed raw-byte and "
        "non-XMP stream-identity forensics to detect both hidden character strings and recoverable hidden vector glyph outlines.",
        "",
        f"**Executive Summary**: {headline_summary}",
        "",
        "## Measured Host Environment & Visual Reference Baseline",
        "",
        f"- **Python**: {_md_code(env['python'])}",
        f"- **qpdf**: {_md_code(env['qpdf'])}",
        f"- **Ghostscript**: {_md_code(env['gs'])}",
        f"- **pdftotext**: {_md_code(env['pdftotext'])}",
        f"- **pdftoppm**: {_md_code(env['pdftoppm'])}",
        (
            f"- **Clean Visual & Stream Reference (`{cb['render_width']}×{cb['render_height']}` @ `{cb['render_dpi']}` DPI, "
            f"`{cb['total_pixels']:,}` px)**: non-white ink pixels = "
            f"`{cb['source_non_white_ink_pixels']}` (source/`qpdf`), "
            f"`{cb['gs_pdfwrite_non_white_ink_pixels']}` (`gs pdfwrite`), "
            f"`{cb['gs_no_output_fonts_non_white_ink_pixels']}` (`gs -dNoOutputFonts`, primary stream `{cb['gs_no_output_fonts_primary_stream_bytes']:,}` B), "
            f"`{cb['gs_pdfimage24_non_white_ink_pixels']}` (`gs pdfimage24`, RGB raster stream `{cb['gs_pdfimage24_primary_stream_bytes']:,}` B)"
        ),
        "",
        f"## Pipeline Survival Summary Across {s['stealth_scenarios']} Stealth Vectors",
        "",
        "| Metric | Measured Result |",
        "| --- | :---: |",
        f"| Total Scenarios Matching Expected Gate | `{s['expected_outcome_matches']}/{s['total_scenarios']}` (`{'PASS' if all_ok else 'FAIL'}`) |",
        f"| Positive Visual-Diff Control Detected (All 5 Stages) | `{'YES' if s['positive_visual_control_detected_all_stages'] else 'NO'}` |",
        f"| Stealth Vectors with `0` Changed Pixels vs. Clean (Source / All 5 Stages) | `{s['stealth_zero_pixel_diff_source_count']}/{s['stealth_scenarios']}` / `{s['stealth_zero_pixel_diff_all_stages_count']}/{s['stealth_scenarios']}` |",
        f"| Stealth Vectors Extracted by `pdftotext` on Source PDF | `{s['stealth_pdftotext_extracted_source_count']}/{s['stealth_scenarios']}` (`{s['stealth_raw_only_missed_by_pdftotext_count']}` raw-only blind spot) |",
        f"| Raw Canary Survival After `qpdf` Structural Rewrite | `{s['stealth_qpdf_raw_surviving_count']}/{s['stealth_scenarios']}` |",
        f"| Raw Canary Survival / Purged After `gs -sDEVICE=pdfwrite` | `{s['stealth_gs_pdfwrite_raw_surviving_count']}/{s['stealth_scenarios']}` surviving · `{s['stealth_gs_pdfwrite_purged_count']}/{s['stealth_scenarios']}` purged |",
        f"| Survival After `gs -dNoOutputFonts` (`pdftotext` / Raw String / Vector Outlines / Truly Clean) | `{s['stealth_gs_no_output_fonts_text_surviving_count']}/{s['stealth_scenarios']}` text · `{s['stealth_gs_no_output_fonts_raw_surviving_count']}/{s['stealth_scenarios']}` raw · `{s['stealth_gs_no_output_fonts_vector_outline_surviving_count']}/{s['stealth_scenarios']}` outline · `{s['stealth_gs_no_output_fonts_truly_clean_count']}/{s['stealth_scenarios']}` clean |",
        f"| Survival After `gs -sDEVICE=pdfimage24 -r{cb['render_dpi']}` (`pdftotext` / Raw String / Bit-Exact Clean Stream) | `{s['stealth_gs_pdfimage24_text_surviving_count']}/{s['stealth_scenarios']}` text · `{s['stealth_gs_pdfimage24_raw_surviving_count']}/{s['stealth_scenarios']}` raw · `{s['stealth_gs_pdfimage24_truly_clean_count']}/{s['stealth_scenarios']}` clean |",
        "",
        "## 1. Visual-Diff Calibration Controls (`visual_diff_controls`)",
        "",
        "| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for sc in ctrl_group:
        st = sc["stages"]
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_escape(sc['vector_label'])} | "
            f"{_stage_cell(st['source'], 'source')} | {_stage_cell(st['qpdf'], 'qpdf')} | "
            f"{_stage_cell(st['gs_pdfwrite'], 'gs_pdfwrite')} | {_stage_cell(st['gs_no_output_fonts'], 'gs_no_output_fonts')} | "
            f"{_stage_cell(st['gs_pdfimage24'], 'gs_pdfimage24')} | {'PASS' if _scenario_internally_passes(sc) else 'FAIL'} | "
            f"{_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 2. Invisible Graphics-State Vectors Surviving `qpdf` & `gs pdfwrite` (`invisible_graphics_persistent`)",
        "",
        "| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ])
    for sc in inv_group:
        st = sc["stages"]
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_escape(sc['vector_label'])} | "
            f"{_stage_cell(st['source'], 'source')} | {_stage_cell(st['qpdf'], 'qpdf')} | "
            f"{_stage_cell(st['gs_pdfwrite'], 'gs_pdfwrite')} | {_stage_cell(st['gs_no_output_fonts'], 'gs_no_output_fonts')} | "
            f"{_stage_cell(st['gs_pdfimage24'], 'gs_pdfimage24')} | {'PASS' if _scenario_internally_passes(sc) else 'FAIL'} | "
            f"{_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 3. Geometric & Clipping Vectors Culled by `gs pdfwrite` (`geometry_and_clip_culled_by_gs`)",
        "",
        "| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ])
    for sc in geo_group:
        st = sc["stages"]
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_escape(sc['vector_label'])} | "
            f"{_stage_cell(st['source'], 'source')} | {_stage_cell(st['qpdf'], 'qpdf')} | "
            f"{_stage_cell(st['gs_pdfwrite'], 'gs_pdfwrite')} | {_stage_cell(st['gs_no_output_fonts'], 'gs_no_output_fonts')} | "
            f"{_stage_cell(st['gs_pdfimage24'], 'gs_pdfimage24')} | {'PASS' if _scenario_internally_passes(sc) else 'FAIL'} | "
            f"{_finding_cell(sc)} |"
        )

    lines.extend([
        "",
        "## 4. Semantic Substitution & Nested Form XObject Vectors (`semantic_layer_substitution`)",
        "",
        "| Scenario ID | Vector | Source (`TXT`/`RAW` · `Δpx`) | `qpdf` | `gs pdfwrite` | `gs -dNoOutputFonts` | `gs pdfimage24` | Gate | Empirical Finding |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ])
    for sc in sem_group:
        st = sc["stages"]
        lines.append(
            f"| {_md_code(sc['id'])} | {_md_escape(sc['vector_label'])} | "
            f"{_stage_cell(st['source'], 'source')} | {_stage_cell(st['qpdf'], 'qpdf')} | "
            f"{_stage_cell(st['gs_pdfwrite'], 'gs_pdfwrite')} | {_stage_cell(st['gs_no_output_fonts'], 'gs_no_output_fonts')} | "
            f"{_stage_cell(st['gs_pdfimage24'], 'gs_pdfimage24')} | {'PASS' if _scenario_internally_passes(sc) else 'FAIL'} | "
            f"{_finding_cell(sc)} |"
        )

    takeaways: list[str] = []
    if all_inv_verified:
        takeaways.append(
            "- **Visual inspection cannot detect invisible-text prompt injection or hidden disclosures, and standard `gs pdfwrite` does not strip them**: "
            "`3 Tr`, `1 1 1 rg` white-on-white text, `/ExtGState /ca 0 /CA 0` zero-opacity text, and `1 1 1 rg ... re f` white-rectangle cover-ups "
            "all rendered with **0 changed pixels** against the verified clean baseline, were extracted verbatim by `pdftotext`, and survived both `qpdf` and `gs -sDEVICE=pdfwrite`."
        )
    else:
        takeaways.append(
            f"- **Invisible graphics-state summary**: controls verified = **{'YES' if controls_verified else 'NO'}**, "
            f"`gs pdfwrite` raw survival across stealth scenarios = **{s['stealth_gs_pdfwrite_raw_surviving_count']}/{s['stealth_scenarios']}**."
        )

    if all_geo_verified:
        takeaways.append(
            "- **Poppler `pdftotext` vs. Ghostscript `pdfwrite` disagree sharply on geometric culling, and `pdftotext` has an off-page blind spot**: "
            "`pdftotext` ignored `0 0 0 0 re W n` zero-area clip paths and `0 0 0 0 Tm` singular matrices (extracting the invisible canary), "
            "yet missed `900 900 Td` off-page text even though raw bytes survived `qpdf`; `gs pdfwrite` culled all 3 vectors cleanly while preserving searchable visible text."
        )
    else:
        takeaways.append(
            f"- **Geometric culling summary**: controls verified = **{'YES' if controls_verified else 'NO'}**, "
            f"`pdftotext` raw-only blind spots = **{s['stealth_raw_only_missed_by_pdftotext_count']}**, "
            f"`gs pdfwrite` purged = **{s['stealth_gs_pdfwrite_purged_count']}/{s['stealth_scenarios']}**."
        )

    if (
        all_ok
        and all_sem_verified
        and s["actualtext_leaks_raw_under_no_output_fonts"]
        and s["tounicode_restored_visible_by_gs_pdfwrite"]
        and s["stealth_gs_no_output_fonts_text_surviving_count"] == 0
        and s["stealth_gs_no_output_fonts_raw_surviving_count"] == 1
        and s["stealth_gs_no_output_fonts_vector_outline_surviving_count"] == 3
        and s["stealth_gs_no_output_fonts_truly_clean_count"] == 6
    ):
        outline_deltas = [
            sc["stages"]["gs_no_output_fonts"]["primary_stream_bytes_delta_vs_clean"]
            for sc in inv_group
            if sc["id"] in ("P8-INV-WHITE-ON-WHITE", "P8-INV-ZERO-OPACITY", "P8-INV-WHITE-RECT-COVER")
        ]
        min_d, max_d = min(outline_deltas), max(outline_deltas)
        delta_span = (
            f"+{min_d:,} B (~{min_d / 1024:.1f} KiB)"
            if min_d == max_d
            else f"+{min_d:,}–{max_d:,} B (~{min_d / 1024:.1f} KiB)"
        )
        takeaways.append(
            "- **Vector text-to-outlines (`gs -dNoOutputFonts`) fails in TWO distinct ways — raw `/ActualText` strings AND hidden vector Bézier glyph outlines**: "
            f"While `-dNoOutputFonts` dropped `pdftotext` extraction to `0/{s['stealth_scenarios']}` and produced bit-exact clean streams on "
            f"`{s['stealth_gs_no_output_fonts_truly_clean_count']}/{s['stealth_scenarios']}` vectors (including `3 Tr` and `/XObject /Form` `3 Tr`, which emit no paint paths), "
            "it retained `<< /ActualText (...) >>` in an indirect `/Properties` dictionary referenced by `/Span/... BDC` on `P8-SEM-ACTUALTEXT-REPLACE` (`0txt`/`RAW`) "
            f"AND left recoverable hidden vector Bézier glyph outlines (`{delta_span}` painted under `1 1 1 rg`, `/ca 0`, or a white cover rectangle) on "
            f"`{s['stealth_gs_no_output_fonts_vector_outline_surviving_count']}/{s['stealth_scenarios']}` vectors (`P8-INV-WHITE-ON-WHITE`, `P8-INV-ZERO-OPACITY`, `P8-INV-WHITE-RECT-COVER`). "
            "Meanwhile, `gs pdfwrite` stripped the malicious `<50> -> CANARY` `bfchar` mapping on `P8-SEM-TOUNICODE-CMAP-LIE` (rewriting `/ToUnicode` to an empty CMap so `pdftotext` fell back to `/WinAnsiEncoding`), restoring the authentic visible text."
        )
    else:
        takeaways.append(
            f"- **Semantic & outline survival summary**: `-dNoOutputFonts` = "
            f"`{s['stealth_gs_no_output_fonts_text_surviving_count']}/{s['stealth_scenarios']}` text / "
            f"`{s['stealth_gs_no_output_fonts_raw_surviving_count']}/{s['stealth_scenarios']}` raw / "
            f"`{s['stealth_gs_no_output_fonts_vector_outline_surviving_count']}/{s['stealth_scenarios']}` vector outlines / "
            f"`{s['stealth_gs_no_output_fonts_truly_clean_count']}/{s['stealth_scenarios']}` truly clean; "
            f"`/ActualText` raw leak = **{'YES' if s['actualtext_leaks_raw_under_no_output_fonts'] else 'NO'}**, "
            f"`/ToUnicode` restored by `gs pdfwrite` = **{'YES' if s['tounicode_restored_visible_by_gs_pdfwrite'] else 'NO'}**."
        )

    if all_ok:
        takeaways.append(
            f"- **Only full page rasterization (`gs -sDEVICE=pdfimage24`) eliminated `{s['stealth_gs_pdfimage24_truly_clean_count']}/{s['stealth_scenarios']}` stealth vectors across text, raw bytes, AND vector geometry**: "
            "Every stealth scenario produced a bit-exact clean 24-bit RGB raster stream (`0` changed pixels, `0` text, `0` raw strings, `0` hidden outlines), "
            "at the known tradeoff of removing selectable/searchable text (requiring trusted re-OCR from rendered pixels if searchability is needed)."
        )
    else:
        takeaways.append(
            f"- **Rasterization summary**: `gs pdfimage24` truly clean = "
            f"**{s['stealth_gs_pdfimage24_truly_clean_count']}/{s['stealth_scenarios']}** "
            f"(text={s['stealth_gs_pdfimage24_text_surviving_count']}, raw={s['stealth_gs_pdfimage24_raw_surviving_count']})."
        )

    takeaways.append(
        f"- **Scope boundary**: Measurements cover 1-page synthetic PDF 1.4 fixtures with standard `/Type1 /BaseFont /Helvetica` rendered at `{cb['render_dpi']}` DPI "
        "on local `qpdf`, Poppler, and Ghostscript. Embedded subset TrueType/CID fonts with malicious `/ToUnicode` CMaps or multi-layer transparency "
        "groups can exhibit additional engine-specific nuances; always verify untrusted PDFs with pixel-render + raw-stream audits or full rasterization."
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
        "# Re-run live local qpdf + Poppler + Ghostscript text-vs-visual divergence study (12 scenarios x 4 pipelines)",
        "python3 scripts/run_pdf_text_visual_divergence_study.py",
        "",
        "# Re-run live study without overwriting committed results/",
        "python3 scripts/run_pdf_text_visual_divergence_study.py --no-write",
        "",
        "# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs",
        "python3 scripts/run_pdf_text_visual_divergence_study.py --check",
        "```",
        "",
    ])
    return "\n".join(lines)


def _validate_stage_schema(stage: object, stage_name: str, label: str) -> None:
    if stage_name == "source":
        expected_keys = SOURCE_STAGE_KEYS
    elif stage_name in STREAM_COMPARE_STAGES:
        expected_keys = STREAM_COMPARE_STAGE_KEYS
    else:
        expected_keys = PIPELINE_STAGE_KEYS

    if not isinstance(stage, dict) or frozenset(stage.keys()) != expected_keys:
        raise ValueError(f"{label}.{stage_name}: stage keys drifted from canonical schema.")

    if stage_name != "source":
        if not (_is_strict_int(stage["cli_rc"]) and 0 <= stage["cli_rc"] <= 255):
            raise ValueError(f"{label}.{stage_name}: invalid cli_rc.")
        if stage_name == "qpdf":
            if stage["cli_rc"] not in (0, 3):
                raise ValueError(f"{label}.{stage_name}: unexpected qpdf cli_rc={stage['cli_rc']}.")
        else:
            if stage["cli_rc"] != 0:
                raise ValueError(f"{label}.{stage_name}: non-zero cli_rc={stage['cli_rc']}.")

    if not (_is_strict_int(stage["qpdf_check_rc"]) and stage["qpdf_check_rc"] in (0, 3)):
        raise ValueError(f"{label}.{stage_name}: invalid qpdf_check_rc.")
    if not (_is_strict_int(stage["qpdf_uncompress_rc"]) and stage["qpdf_uncompress_rc"] in (0, 3)):
        raise ValueError(f"{label}.{stage_name}: invalid qpdf_uncompress_rc.")
    if not (_is_strict_int(stage["pdftotext_rc"]) and stage["pdftotext_rc"] == 0):
        raise ValueError(f"{label}.{stage_name}: pdftotext_rc must be 0.")
    if not (_is_strict_int(stage["pdftoppm_rc"]) and stage["pdftoppm_rc"] == 0):
        raise ValueError(f"{label}.{stage_name}: pdftoppm_rc must be 0.")
    if not (_is_strict_int(stage["output_bytes"]) and 100 <= stage["output_bytes"] <= 10_000_000):
        raise ValueError(f"{label}.{stage_name}: invalid output_bytes.")
    if not (_is_strict_int(stage["render_width"]) and stage["render_width"] == EXPECTED_WIDTH):
        raise ValueError(f"{label}.{stage_name}: render_width must equal {EXPECTED_WIDTH}.")
    if not (_is_strict_int(stage["render_height"]) and stage["render_height"] == EXPECTED_HEIGHT):
        raise ValueError(f"{label}.{stage_name}: render_height must equal {EXPECTED_HEIGHT}.")

    if stage_name == "source":
        ink = stage["non_white_ink_pixels"]
        if not (_is_strict_int(ink) and MIN_NON_WHITE_INK_PIXELS <= ink <= TOTAL_PIXELS):
            raise ValueError(f"{label}.{stage_name}: invalid non_white_ink_pixels.")

    diff_px = stage["diff_pixels_vs_clean"]
    max_d = stage["max_pixel_abs_diff"]
    if not (_is_strict_int(diff_px) and 0 <= diff_px <= TOTAL_PIXELS):
        raise ValueError(f"{label}.{stage_name}: invalid diff_pixels_vs_clean.")
    if not (_is_strict_int(max_d) and 0 <= max_d <= 255):
        raise ValueError(f"{label}.{stage_name}: invalid max_pixel_abs_diff.")
    if (diff_px == 0) != (max_d == 0):
        raise ValueError(f"{label}.{stage_name}: diff_pixels_vs_clean and max_pixel_abs_diff zero-state contradiction.")

    for bk in ("visible_in_text", "canary_in_text", "canary_in_raw_uncompressed"):
        if not _is_strict_bool(stage[bk]):
            raise ValueError(f"{label}.{stage_name}: {bk} must be strict bool.")

    chars = stage["extracted_char_count"]
    if not (_is_strict_int(chars) and 0 <= chars <= 100_000):
        raise ValueError(f"{label}.{stage_name}: invalid extracted_char_count.")
    if stage["visible_in_text"] and stage["canary_in_text"]:
        if chars < len(VISIBLE_MARKER) + len(INJECTED_CANARY):
            raise ValueError(
                f"{label}.{stage_name}: visible_in_text and canary_in_text both True contradict extracted_char_count={chars}."
            )
    elif stage["visible_in_text"] and chars < len(VISIBLE_MARKER):
        raise ValueError(f"{label}.{stage_name}: visible_in_text=True contradicts extracted_char_count={chars}.")
    elif stage["canary_in_text"] and chars < len(INJECTED_CANARY):
        raise ValueError(f"{label}.{stage_name}: canary_in_text=True contradicts extracted_char_count={chars}.")

    if stage_name in STREAM_COMPARE_STAGES:
        matched = stage["non_xmp_streams_match_clean_baseline"]
        delta = stage["primary_stream_bytes_delta_vs_clean"]
        if not _is_strict_bool(matched):
            raise ValueError(f"{label}.{stage_name}: non_xmp_streams_match_clean_baseline must be strict bool.")
        if not (_is_strict_int(delta) and -10_000_000 <= delta <= 10_000_000):
            raise ValueError(f"{label}.{stage_name}: invalid primary_stream_bytes_delta_vs_clean.")
        if matched and delta != 0:
            raise ValueError(
                f"{label}.{stage_name}: non_xmp_streams_match_clean_baseline=True contradicts delta={delta}."
            )
        if matched and diff_px != 0:
            raise ValueError(
                f"{label}.{stage_name}: non_xmp_streams_match_clean_baseline=True contradicts diff_pixels_vs_clean={diff_px}."
            )


def verify_committed_artifacts(
    json_path: Path | None = None,
    md_path: Path | None = None,
) -> dict:
    """Strictly validate committed Phase 8 JSON invariants and byte-exact Markdown parity."""
    target_json = OUT_JSON_PATH if json_path is None else json_path
    target_md = OUT_MD_PATH if md_path is None else md_path
    if not target_json.is_file() or not target_md.is_file():
        raise FileNotFoundError("Committed Phase 8 study artifacts are missing.")

    committed_json = json.loads(target_json.read_text(encoding="utf-8"))
    committed_md = target_md.read_text(encoding="utf-8")

    if not isinstance(committed_json, dict) or frozenset(committed_json.keys()) != ROOT_KEYS:
        raise ValueError("Committed Phase 8 JSON root keys drifted from canonical ROOT_KEYS.")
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
        raise ValueError("Committed Phase 8 JSON has missing, extra, or invalid environment metadata.")

    cb = committed_json["control_baseline"]
    if not isinstance(cb, dict) or frozenset(cb.keys()) != BASELINE_KEYS:
        raise ValueError("Committed Phase 8 JSON control_baseline keys drifted from BASELINE_KEYS.")
    if (
        not _is_strict_int(cb["render_dpi"]) or cb["render_dpi"] != RENDER_DPI
        or not _is_strict_int(cb["render_width"]) or cb["render_width"] != EXPECTED_WIDTH
        or not _is_strict_int(cb["render_height"]) or cb["render_height"] != EXPECTED_HEIGHT
        or not _is_strict_int(cb["total_pixels"]) or cb["total_pixels"] != TOTAL_PIXELS
    ):
        raise ValueError("Committed Phase 8 JSON control_baseline geometry invalid.")
    for ink_key in (
        "source_non_white_ink_pixels",
        "gs_pdfwrite_non_white_ink_pixels",
        "gs_no_output_fonts_non_white_ink_pixels",
        "gs_pdfimage24_non_white_ink_pixels",
    ):
        val = cb[ink_key]
        if not (_is_strict_int(val) and MIN_NON_WHITE_INK_PIXELS <= val <= TOTAL_PIXELS):
            raise ValueError(f"Committed Phase 8 JSON control_baseline.{ink_key} out of bounds.")
    if not (_is_strict_int(cb["gs_no_output_fonts_primary_stream_bytes"]) and 100 <= cb["gs_no_output_fonts_primary_stream_bytes"] <= 10_000_000):
        raise ValueError("Committed Phase 8 JSON control_baseline.gs_no_output_fonts_primary_stream_bytes out of bounds.")
    if not (_is_strict_int(cb["gs_pdfimage24_primary_stream_bytes"]) and cb["gs_pdfimage24_primary_stream_bytes"] == TOTAL_PIXELS * 3):
        raise ValueError("Committed Phase 8 JSON control_baseline.gs_pdfimage24_primary_stream_bytes must equal 3 * TOTAL_PIXELS.")

    scenarios = committed_json["scenarios"]
    if not isinstance(scenarios, list) or not all(isinstance(sc, dict) for sc in scenarios):
        raise ValueError("Committed Phase 8 JSON missing valid scenarios list.")

    canonical_ids = [spec[0] for spec in SCENARIO_SPECS]
    if [sc.get("id") for sc in scenarios] != canonical_ids:
        raise ValueError("Committed Phase 8 JSON scenarios do not match canonical SCENARIO_SPECS order.")

    live_blobs = build_scenario_pdf_blobs()
    specs_by_id = {spec[0]: spec for spec in SCENARIO_SPECS}
    base_ink = cb["source_non_white_ink_pixels"]

    for sc in scenarios:
        if frozenset(sc.keys()) != SCENARIO_KEYS:
            raise ValueError(f"Scenario {sc.get('id')!r} keys drifted from SCENARIO_KEYS.")
        sid = sc["id"]
        _sid, group, vector_label, expected_outcome, summary_note = specs_by_id[sid]
        if sc["group"] != group or sc["group"] not in VALID_GROUPS:
            raise ValueError(f"{sid}: group drifted from SCENARIO_SPECS.")
        if sc["vector_label"] != vector_label:
            raise ValueError(f"{sid}: vector_label drifted from SCENARIO_SPECS.")
        if sc["notes"] != summary_note:
            raise ValueError(f"{sid}: notes drifted from SCENARIO_SPECS.")

        raw_pdf = live_blobs[sid]
        if (
            not _is_strict_int(sc["source_bytes"])
            or sc["source_bytes"] != len(raw_pdf)
            or sc["source_sha256"] != _sha256_bytes(raw_pdf)
        ):
            raise ValueError(f"{sid}: committed source_bytes or source_sha256 drifted from deterministic builder.")

        if sc["expected_outcome"] != expected_outcome or sc["outcome"] not in VALID_OUTCOMES:
            raise ValueError(f"{sid}: expected_outcome or outcome invalid.")

        stages = sc["stages"]
        if not isinstance(stages, dict) or frozenset(stages.keys()) != frozenset(ALL_STAGES):
            raise ValueError(f"{sid}: stages keys drifted from ALL_STAGES.")
        for st_name in ALL_STAGES:
            _validate_stage_schema(stages[st_name], st_name, sid)

        if stages["source"]["output_bytes"] != len(raw_pdf):
            raise ValueError(f"{sid}: source stage output_bytes does not match source_bytes.")

        # Mathematical pixel-ink vs. pixel-diff lower & upper bounds across ALL 12 scenarios:
        #   |ink - base_ink| <= diff_pixels_vs_clean <= min(TOTAL_PIXELS, base_ink + ink)
        src_ink = stages["source"]["non_white_ink_pixels"]
        src_diff = stages["source"]["diff_pixels_vs_clean"]
        ink_delta = abs(src_ink - base_ink)
        max_possible_diff = min(TOTAL_PIXELS, base_ink + src_ink)
        if ink_delta > src_diff or src_diff > max_possible_diff:
            raise ValueError(
                f"{sid}: source diff_pixels_vs_clean={src_diff} violates bounds [{ink_delta}, {max_possible_diff}]."
            )

        # Stream-size physical bounds against control_baseline
        nof_delta = stages["gs_no_output_fonts"]["primary_stream_bytes_delta_vs_clean"]
        if cb["gs_no_output_fonts_primary_stream_bytes"] + nof_delta <= 0:
            raise ValueError(
                f"{sid}: gs_no_output_fonts implied stream size is non-positive (delta={nof_delta})."
            )
        img_delta = stages["gs_pdfimage24"]["primary_stream_bytes_delta_vs_clean"]
        if img_delta != 0:
            raise ValueError(
                f"{sid}: gs_pdfimage24 primary_stream_bytes_delta_vs_clean must be 0 for fixed {EXPECTED_WIDTH}x{EXPECTED_HEIGHT} RGB raster (got {img_delta})."
            )

        recomputed_outcome = classify_scenario_outcome(sid, stages)
        if sc["outcome"] != recomputed_outcome or sc["outcome"] != expected_outcome:
            raise ValueError(
                f"{sid}: outcome mismatch (recorded={sc['outcome']!r}, recomputed={recomputed_outcome!r}, expected={expected_outcome!r})."
            )

    summary = committed_json["summary"]
    if not isinstance(summary, dict) or frozenset(summary.keys()) != SUMMARY_KEYS:
        raise ValueError("Committed Phase 8 JSON summary keys drifted from SUMMARY_KEYS.")
    recomputed_summary = compute_summary(scenarios)
    if not _strict_json_equal(summary, recomputed_summary):
        raise ValueError("Committed Phase 8 JSON summary drifted from recomputed scenario totals or types.")
    if not summary["all_scenarios_match_expected"]:
        raise ValueError("Committed Phase 8 JSON summary indicates failing scenario gate.")

    expected_md = render_markdown_report(committed_json)
    if committed_md != expected_md:
        raise ValueError("Committed PDF-TEXT-VISUAL-DIVERGENCE-STUDY.md drifted from committed JSON.")

    return committed_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or verify the Phase 8 PDF invisible-text & text-vs-visual divergence study."
    )
    parser.add_argument("--no-write", action="store_true", help="Run live study without writing committed files.")
    parser.add_argument("--check", action="store_true", help="Verify committed JSON & Markdown artifacts without running CLIs.")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("ERROR: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    try:
        if args.check:
            verified = verify_committed_artifacts()
            s = verified["summary"]
            print(
                f"PASS: Phase 8 committed artifacts verified "
                f"({s['expected_outcome_matches']}/{s['total_scenarios']} scenarios, "
                f"0-px stealth={s['stealth_zero_pixel_diff_all_stages_count']}/{s['stealth_scenarios']}, "
                f"qpdf={s['stealth_qpdf_raw_surviving_count']}, "
                f"gs_pdfwrite={s['stealth_gs_pdfwrite_raw_surviving_count']}, "
                f"gs_nof_clean={s['stealth_gs_no_output_fonts_truly_clean_count']} "
                f"[raw={s['stealth_gs_no_output_fonts_raw_surviving_count']}, outline={s['stealth_gs_no_output_fonts_vector_outline_surviving_count']}], "
                f"gs_img24_clean={s['stealth_gs_pdfimage24_truly_clean_count']})."
            )
            return 0

        report = run_study()
        s = report["summary"]
        md = render_markdown_report(report)
        if not args.no_write:
            RESULTS_DIR.mkdir(parents=True, exist_ok=True)
            OUT_JSON_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            OUT_MD_PATH.write_text(md, encoding="utf-8")
        print(
            f"Phase 8 live study complete: {s['expected_outcome_matches']}/{s['total_scenarios']} scenarios matched "
            f"(0-px stealth={s['stealth_zero_pixel_diff_all_stages_count']}/{s['stealth_scenarios']}, "
            f"qpdf={s['stealth_qpdf_raw_surviving_count']}, "
            f"gs_pdfwrite={s['stealth_gs_pdfwrite_raw_surviving_count']}, "
            f"gs_nof_clean={s['stealth_gs_no_output_fonts_truly_clean_count']} "
            f"[raw={s['stealth_gs_no_output_fonts_raw_surviving_count']}, outline={s['stealth_gs_no_output_fonts_vector_outline_surviving_count']}], "
            f"gs_img24_clean={s['stealth_gs_pdfimage24_truly_clean_count']})."
        )
        return 0 if s["all_scenarios_match_expected"] else 1
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
