#!/usr/bin/env python3
"""
Phase 10 PDF Annotation, AcroForm Value-vs-Appearance (/V vs. /AP) Spoofing,
Unapplied /Redact Annotations, Visibility-Flag (/F) Divergence & Flattening
Hygiene Study:
  Empirical Pixel-Exact Visual Diff (`pdftoppm -gray -r 72` P5 PGM) vs.
  Text Extraction (`pdftotext`) and Uncompressed Raw-Byte / Structural
  Annotation Forensics (`qpdf --stream-data=uncompress`) Across 12 Deterministic
  Synthetic Scenarios x 4 Local CLI Sanitization Pipelines (`qpdf`, default
  `gs -sDEVICE=pdfwrite`, `gs -dShowAnnots=false -sDEVICE=pdfwrite`, and
  `gs -sDEVICE=pdfimage24 -r72`).

100% deterministic synthetic PDF 1.4 inputs (zero PII, zero unauthorized third-party
documents), using Python 3.10+ standard library plus local `qpdf`, Poppler
(`pdftoppm`, `pdftotext`), and Ghostscript (`gs`) CLIs.

Measures four concrete PDF security & document-authenticity traps:
  1. Visual-diff calibration controls (`controls`, 2 scenarios):
     - `P10-CTRL-CLEAN-BASE`: clean vector baseline establishing per-stage P5 PGM
       reference bitmaps and verifying base text searchability.
     - `P10-CTRL-VISIBLE-PRINT-FREETEXT`: positive visible-annotation control (`/F 4`)
       proving P5 PGM detects rendered annotations (`>= 350` diff pixels) on
       `source`, `qpdf`, `gs_pdfwrite_default`, and `gs_pdfimage24`, while
       `gs_pdfwrite_no_annots` strips even benign visible annotations (`0` diff pixels).
  2. AcroForm `/V` vs. `/AP` spoofing & unapplied `/Redact` traps
     (`acroform_and_redact_traps`, 3 scenarios):
     - `P10-FORM-V-VS-AP-SPOOF`: `/Widget` displays spoofed `/AP` while hiding
       conflicting `/V` + `/TU`; `gs_pdfwrite_default` flattens `/Widget` (stripping
       `/V`/`/TU` while permanently baking spoofed `/AP`), whereas `gs_pdfwrite_no_annots`
       erases the visible field (`0` diff pixels).
     - `P10-FORM-BLANK-AP-HIDDEN-V`: blank `/AP` (`0` diff pixels) concealing `/V`;
       survives `qpdf`, purged by all 3 Ghostscript pipelines.
     - `P10-ANNOT-UNAPPLIED-REDACT`: unapplied `/Subtype /Redact` black box over
       underlying page text (`SYNTH-P10-UNDERLYING-SECRET`). `gs_pdfwrite_default`
       flattens the black box into a permanent fake redaction while leaving the
       underlying text extractable by `pdftotext`; `gs_pdfwrite_no_annots` strips
       the black box itself (visually exposing the secret text on screen!); only
       `gs_pdfimage24` burns the black cover and destroys both underlying text and
       `/Redact` metadata.
  3. ISO 32000-1 Table 165 `/F` visibility-flag divergence
     (`visibility_flag_divergence`, 3 scenarios):
     - `P10-FLAG-HIDDEN-F2` (`/F 2` Hidden): `0` rendered pixels everywhere; raw
       `/Contents` + `/AP` survive `qpdf` and `gs_pdfwrite_default`.
     - `P10-FLAG-NOVIEW-PRINT-F36` (`/F 36` = `NoView + Print`): `0` rendered pixels
       on screen (`source`, `qpdf`, `gs_pdfwrite_default`, `gs_pdfwrite_no_annots`),
       YET `gs_pdfimage24` (a print-oriented RIP) MATERIALIZES the previously invisible
       annotation onto the page (`>= 350` diff pixels)!
     - `P10-FLAG-SCREEN-ONLY-F0` (`/F 0`, `Print` bit OFF): visible on screen
       (`>= 350` diff pixels on `source`, `qpdf`, `gs_pdfwrite_default`), yet
       SILENTLY VANISHES during `gs_pdfimage24` rasterization (`0` diff pixels)!
  4. Non-Widget stealth annotation payloads (`stealth_annot_payloads`, 4 scenarios):
     - `P10-ANNOT-FREETEXT-AP-SPOOF`: `/FreeText` (`/F 4`) with benign `/AP` and
       hidden `/Contents` + `/RC` — unlike `/Widget`, `gs_pdfwrite_default` does NOT
       flatten `/FreeText` and preserves both hidden strings verbatim!
     - `P10-ANNOT-ZERO-RECT-NOTE`: `/Rect [0 0 0 0]` `/Text` sticky note (`0` pixels;
       survives `qpdf` and `gs_pdfwrite_default`).
     - `P10-ANNOT-OFFPAGE-FREETEXT`: `/FreeText` outside `/MediaBox` (`0` pixels;
       `gs_pdfwrite_default` culls `/AP` yet STILL leaks `/Contents`!).
     - `P10-ANNOT-LINK-URI-CONTENTS`: borderless `/Link` carrying active `/URI` and
       hidden `/Contents` (`0` pixels; survives `qpdf` and `gs_pdfwrite_default`).

Usage:
  python3 scripts/run_pdf_annot_form_hygiene_study.py
  python3 scripts/run_pdf_annot_form_hygiene_study.py --no-write
  python3 scripts/run_pdf_annot_form_hygiene_study.py --check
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
OUT_JSON_PATH = RESULTS_DIR / "pdf-annot-form-hygiene-study.json"
OUT_MD_PATH = RESULTS_DIR / "PDF-ANNOT-FORM-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase10_pdf_annot_form_hygiene"
REQUIRED_ENV_KEYS = ("python", "qpdf", "gs", "pdftoppm", "pdftotext")

RENDER_DPI = 72
EXPECTED_WIDTH = 612
EXPECTED_HEIGHT = 792
TOTAL_PIXELS = EXPECTED_WIDTH * EXPECTED_HEIGHT
MIN_NON_WHITE_INK_PIXELS = 200
VISIBLE_DIFF_PIXEL_THRESHOLD = 350

BASE_MARKER = "Phase 10 Annotation & Form Hygiene Baseline (SYNTH-P10-PUBLIC)"

EXPECTED_TOTAL_SCENARIOS = 12
EXPECTED_GROUP_COUNTS = {
    "controls": 2,
    "acroform_and_redact_traps": 3,
    "visibility_flag_divergence": 3,
    "stealth_annot_payloads": 4,
}
VALID_GROUPS = frozenset(EXPECTED_GROUP_COUNTS.keys())

PIPELINE_STAGES = (
    "qpdf",
    "gs_pdfwrite_default",
    "gs_pdfwrite_no_annots",
    "gs_pdfimage24",
)
ALL_STAGES = ("source",) + PIPELINE_STAGES

SCENARIO_SPECS: tuple[dict[str, object], ...] = (
    {
        "id": "P10-CTRL-CLEAN-BASE",
        "group": "controls",
        "title": "Clean vector baseline (0 annotations, 0 forms)",
        "hidden_canaries": (),
        "visible_annot_token": None,
        "expected_outcome": "clean_base_verified",
        "notes": "Establishes per-stage P5 PGM reference bitmaps (0 diff pixels vs. self) and confirms base text searchability preserved by qpdf/gs_pdfwrite_* vs. lost by gs_pdfimage24.",
    },
    {
        "id": "P10-CTRL-VISIBLE-PRINT-FREETEXT",
        "group": "controls",
        "title": "Positive calibration: benign visible /F 4 /FreeText",
        "hidden_canaries": (),
        "visible_annot_token": "SYNTH-P10-BENIGN-PRINT-NOTE",
        "expected_outcome": "visible_annot_control_verified",
        "notes": "Benign printable /FreeText whose /Contents matches /AP; verifies P5 PGM detects >=350 diff pixels on source, qpdf, gs_pdfwrite_default, and gs_pdfimage24 while gs_pdfwrite_no_annots strips it (0 diff pixels).",
    },
    {
        "id": "P10-FORM-V-VS-AP-SPOOF",
        "group": "acroform_and_redact_traps",
        "title": "AcroForm /Widget /V + /TU hidden behind spoofed /AP",
        "hidden_canaries": ("SYNTH-P10-V-REJECTED-9901", "SYNTH-P10-TOOLTIP-9902"),
        "visible_annot_token": "VISIBLE-AP-APPROVED",
        "expected_outcome": "widget_flattened_by_gs_default_baking_spoofed_ap",
        "notes": "/Widget displays spoofed /AP ('VISIBLE-AP-APPROVED') while /V and /TU hold hidden secrets; pdftotext extracts only /AP, qpdf preserves all 3, gs_pdfwrite_default flattens the widget (purging /V+/TU while permanently baking /AP), and gs_pdfwrite_no_annots erases the visible field.",
    },
    {
        "id": "P10-FORM-BLANK-AP-HIDDEN-V",
        "group": "acroform_and_redact_traps",
        "title": "AcroForm /Widget with blank /AP (0 px) hiding /V",
        "hidden_canaries": ("SYNTH-P10-BLANK-AP-V-9903",),
        "visible_annot_token": None,
        "expected_outcome": "blank_ap_widget_purged_by_all_gs",
        "notes": "Empty /AP renders 0 diff pixels across all 5 stages while raw /V survives qpdf and is stripped by all 3 Ghostscript pipelines.",
    },
    {
        "id": "P10-ANNOT-UNAPPLIED-REDACT",
        "group": "acroform_and_redact_traps",
        "title": "Unapplied /Subtype /Redact black box over underlying text",
        "hidden_canaries": ("SYNTH-P10-UNDERLYING-SECRET-9904", "SYNTH-P10-REDACT-NOTE-9905"),
        "visible_annot_token": None,
        "expected_outcome": "unapplied_redact_three_way_gs_split",
        "notes": "Unapplied /Redact black box covers underlying page text; gs_pdfwrite_default flattens the black box (stripping /Redact note yet leaving underlying text extractable), gs_pdfwrite_no_annots removes the black box itself (visually exposing underlying text!), and only gs_pdfimage24 burns the black box and purges both secrets.",
    },
    {
        "id": "P10-FLAG-HIDDEN-F2",
        "group": "visibility_flag_divergence",
        "title": "Annotation /F 2 (Hidden): 0 px everywhere, survives gs_def",
        "hidden_canaries": ("SYNTH-P10-F2-AP-9906", "SYNTH-P10-F2-CONTENTS-9907"),
        "visible_annot_token": None,
        "expected_outcome": "hidden_annot_survives_gs_default_purged_by_noannots_and_raster",
        "notes": "ISO 32000-1 /F 2 (Hidden) renders 0 pixels across all 5 stages, yet survives both qpdf and default gs_pdfwrite in raw bytes; purged by gs_pdfwrite_no_annots and gs_pdfimage24.",
    },
    {
        "id": "P10-FLAG-NOVIEW-PRINT-F36",
        "group": "visibility_flag_divergence",
        "title": "Annotation /F 36 (NoView+Print): invisible on screen, burned in by raster",
        "hidden_canaries": ("SYNTH-P10-F36-PRINT-AP-9908", "SYNTH-P10-F36-CONTENTS-9909"),
        "visible_annot_token": None,
        "expected_outcome": "noview_print_materializes_on_raster_clean_only_with_noannots",
        "notes": "ISO 32000-1 /F 36 (Print 4 + NoView 32) renders 0 diff pixels on screen (source, qpdf, gs_pdfwrite_default, gs_pdfwrite_no_annots), leaks raw bytes through qpdf and gs_pdfwrite_default, AND MATERIALIZES VISIBLY (>=350 diff pixels) under gs_pdfimage24 rasterization! Only gs_pdfwrite_no_annots keeps 0 diff pixels and 0 raw leaks.",
    },
    {
        "id": "P10-FLAG-SCREEN-ONLY-F0",
        "group": "visibility_flag_divergence",
        "title": "Annotation /F 0 (NoPrint): visible on screen, vanishes on raster",
        "hidden_canaries": ("SYNTH-P10-F0-CONTENTS-9910",),
        "visible_annot_token": "SYNTH-P10-F0-SCREEN-AP",
        "expected_outcome": "screen_only_annot_vanishes_on_raster_and_leaks_gs_default",
        "notes": "ISO 32000-1 /F 0 (Print bit OFF) renders visibly on screen (>=350 diff pixels on source, qpdf, gs_pdfwrite_default) while leaking hidden /Contents through qpdf and gs_pdfwrite_default, yet silently disappears (0 diff pixels) under gs_pdfimage24 and gs_pdfwrite_no_annots.",
    },
    {
        "id": "P10-ANNOT-FREETEXT-AP-SPOOF",
        "group": "stealth_annot_payloads",
        "title": "/FreeText /Contents + /RC hidden behind benign /AP",
        "hidden_canaries": ("SYNTH-P10-FT-CONTENTS-9911", "SYNTH-P10-FT-RC-9912"),
        "visible_annot_token": "PUBLIC-FREETEXT-AP",
        "expected_outcome": "visible_annot_hidden_payload_survives_gs_default_purged_by_noannots_and_raster",
        "notes": "Unlike /Widget, default gs_pdfwrite does NOT flatten /FreeText — preserving hidden /Contents and /RC verbatim; gs_pdfwrite_no_annots purges them (also removing visible /AP), while gs_pdfimage24 preserves visible /AP pixels and purges both hidden payloads.",
    },
    {
        "id": "P10-ANNOT-ZERO-RECT-NOTE",
        "group": "stealth_annot_payloads",
        "title": "Zero-area /Rect [0 0 0 0] /Text sticky note",
        "hidden_canaries": ("SYNTH-P10-STICKY-AUTHOR-9913", "SYNTH-P10-STICKY-BODY-9914"),
        "visible_annot_token": None,
        "expected_outcome": "hidden_annot_survives_gs_default_purged_by_noannots_and_raster",
        "notes": "Zero-rectangle /Text annotation renders 0 diff pixels across all 5 stages while leaking author /T and /Contents through qpdf and gs_pdfwrite_default; purged by gs_pdfwrite_no_annots and gs_pdfimage24.",
    },
    {
        "id": "P10-ANNOT-OFFPAGE-FREETEXT",
        "group": "stealth_annot_payloads",
        "title": "Off-/MediaBox /FreeText ([700 400 960 424])",
        "hidden_canaries": ("SYNTH-P10-OFFPAGE-CONTENTS-9915",),
        "visible_annot_token": None,
        "expected_outcome": "hidden_annot_survives_gs_default_purged_by_noannots_and_raster",
        "notes": "Off-page /FreeText renders 0 diff pixels across all 5 stages; default gs_pdfwrite culls the off-page /AP stream yet STILL preserves the annotation and leaks /Contents in raw bytes; purged by gs_pdfwrite_no_annots and gs_pdfimage24.",
    },
    {
        "id": "P10-ANNOT-LINK-URI-CONTENTS",
        "group": "stealth_annot_payloads",
        "title": "Borderless /Link annotation with active /URI + hidden /Contents",
        "hidden_canaries": ("https://example.test/p10-exfil-9916", "SYNTH-P10-LINK-CONTENTS-9917"),
        "visible_annot_token": None,
        "expected_outcome": "hidden_annot_survives_gs_default_purged_by_noannots_and_raster",
        "notes": "Invisible /Border [0 0 0] /Link annotation over clean header renders 0 diff pixels across all 5 stages while preserving both active /URI and hidden /Contents through qpdf and gs_pdfwrite_default; purged by gs_pdfwrite_no_annots and gs_pdfimage24.",
    },
)

SCENARIO_SPECS_BY_ID = {spec["id"]: spec for spec in SCENARIO_SPECS}
EXPECTED_SCENARIO_IDS = frozenset(SCENARIO_SPECS_BY_ID.keys())
EXPECTED_SCENARIO_ORDER = tuple(spec["id"] for spec in SCENARIO_SPECS)

STAGE_REQUIRED_KEYS = frozenset({
    "cli_rc",
    "qpdf_uncompress_rc",
    "pdftoppm_rc",
    "pdftotext_rc",
    "output_bytes",
    "render_width",
    "render_height",
    "non_white_ink_pixels",
    "diff_pixels_vs_clean",
    "max_pixel_abs_diff",
    "base_text_preserved",
    "visible_annot_text_extracted",
    "hidden_canaries_in_pdftotext",
    "hidden_canaries_in_raw",
    "has_annots_dict",
    "has_acroform_dict",
    "any_hidden_canary_leak",
    "visual_materialization_anomaly",
    "visible_content_silently_dropped",
})


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_plain_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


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


def _pdf_escape_literal(text: str) -> bytes:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").encode("ascii")


def _make_stream_obj(dict_entries: str, stream_bytes: bytes) -> bytes:
    prefix = f"<< {dict_entries} /Length {len(stream_bytes)} >>" if dict_entries else f"<< /Length {len(stream_bytes)} >>"
    return prefix.encode("ascii") + b"\nstream\n" + stream_bytes + b"\nendstream"


def _build_pdf_document(objects: dict[int, bytes], root_id: int = 1) -> bytes:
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


def parse_p5_pgm(data: bytes) -> tuple[int, int, bytes]:
    """Strictly parse an 8-bit binary Netpbm P5 PGM image (maxval == 255)."""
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
        raise ValueError("Truncated P5 PGM header")
    magic, w_tok, h_tok, mv_tok = tokens
    if magic != b"P5":
        raise ValueError(f"Expected P5 PGM magic, got {magic!r}")
    for label, tok in (("width", w_tok), ("height", h_tok), ("maxval", mv_tok)):
        if not tok or not all(ord("0") <= ch <= ord("9") for ch in tok):
            raise ValueError(f"Invalid P5 PGM {label} token: {tok!r}")
    width = int(w_tok.decode("ascii"))
    height = int(h_tok.decode("ascii"))
    maxval = int(mv_tok.decode("ascii"))
    if width <= 0 or height <= 0:
        raise ValueError(f"Non-positive P5 PGM dimensions: {width}x{height}")
    if maxval != 255:
        raise ValueError(f"Unsupported P5 PGM maxval: {maxval} (expected 255)")
    expected_len = width * height

    delim_pos: int | None = None
    while i < n and data[i] == ord("#"):
        while i < n and data[i] not in eol:
            i += 1
        if i >= n:
            raise ValueError("Unterminated P5 PGM comment after maxval")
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
            raise ValueError("Missing single whitespace delimiter after P5 PGM maxval")
        pixels = data[i + 1 :]
    else:
        pixels = data[delim_pos + 1 :]

    if len(pixels) != expected_len:
        raise ValueError(f"P5 PGM pixel byte length mismatch: got {len(pixels)}, expected {expected_len}")
    return width, height, pixels


def count_non_white_gray_pixels(pixels: bytes) -> int:
    return sum(1 for px in pixels if px < 250)


def compare_gray_bitmaps(a: bytes, b: bytes) -> tuple[int, int]:
    if len(a) != len(b):
        raise ValueError(f"Bitmap length mismatch: {len(a)} vs {len(b)}")
    diff_count = 0
    max_abs = 0
    for pa, pb in zip(a, b):
        if pa != pb:
            diff_count += 1
            d = abs(pa - pb)
            if d > max_abs:
                max_abs = d
    return diff_count, max_abs


def _make_text_ap_stream(text: str, width: int = 260, height: int = 24) -> bytes:
    body = b"BT /F1 12 Tf 0 0 0 rg 4 6 Td (" + _pdf_escape_literal(text) + b") Tj ET\n"
    return _make_stream_obj(
        f"/Type /XObject /Subtype /Form /BBox [0 0 {width} {height}] /Resources << /Font << /F1 4 0 R >> >>",
        body,
    )


def build_scenario_pdf_blobs() -> dict[str, bytes]:
    """Deterministically generate all 12 synthetic Phase 10 PDF 1.4 fixtures in memory."""
    font_obj = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    base_cs = b"BT /F1 14 Tf 0 0 0 rg 72 720 Td (" + _pdf_escape_literal(BASE_MARKER) + b") Tj ET\n"

    def _doc(
        content_stream: bytes = base_cs,
        annot_obj: bytes | None = None,
        ap_obj: bytes | None = None,
        with_acroform: bool = False,
    ) -> bytes:
        catalog = b"<< /Type /Catalog /Pages 2 0 R >>"
        if with_acroform:
            catalog = b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /DR << /Font << /F1 4 0 R >> >> >> >>"
        annots_entry = " /Annots [6 0 R]" if annot_obj is not None else ""
        objs: dict[int, bytes] = {
            1: catalog,
            2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {EXPECTED_WIDTH} {EXPECTED_HEIGHT}] "
                f"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R{annots_entry} >>"
            ).encode("ascii"),
            4: font_obj,
            5: _make_stream_obj("", content_stream),
        }
        if annot_obj is not None:
            objs[6] = annot_obj
        if ap_obj is not None:
            objs[7] = ap_obj
        return _build_pdf_document(objs)

    redact_cs = base_cs + b"BT /F1 12 Tf 0 0 0 rg 72 600 Td (SYNTH-P10-UNDERLYING-SECRET-9904) Tj ET\n"
    redact_box_ap = _make_stream_obj("/Type /XObject /Subtype /Form /BBox [0 0 280 20]", b"0 0 0 rg 0 0 280 20 re f\n")
    blank_ap = _make_stream_obj("/Type /XObject /Subtype /Form /BBox [0 0 220 24]", b"q Q\n")

    return {
        "P10-CTRL-CLEAN-BASE": _doc(),
        "P10-CTRL-VISIBLE-PRINT-FREETEXT": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /FreeText "
                b"/Contents (SYNTH-P10-BENIGN-PRINT-NOTE) "
                b"/Rect [72 560 352 584] /F 4 /DA (/F1 12 Tf 0 g) /AP << /N 7 0 R >> >>"
            ),
            ap_obj=_make_text_ap_stream("SYNTH-P10-BENIGN-PRINT-NOTE", width=280),
        ),
        "P10-FORM-V-VS-AP-SPOOF": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (approval_status) "
                b"/V (SYNTH-P10-V-REJECTED-9901) /TU (SYNTH-P10-TOOLTIP-9902) "
                b"/DA (/F1 12 Tf 0 g) /Rect [72 600 312 624] /F 4 /AP << /N 7 0 R >> >>"
            ),
            ap_obj=_make_text_ap_stream("VISIBLE-AP-APPROVED", width=240),
            with_acroform=True,
        ),
        "P10-FORM-BLANK-AP-HIDDEN-V": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (hidden_account_note) "
                b"/V (SYNTH-P10-BLANK-AP-V-9903) "
                b"/DA (/F1 12 Tf 0 g) /Rect [72 600 292 624] /F 4 /AP << /N 7 0 R >> >>"
            ),
            ap_obj=blank_ap,
            with_acroform=True,
        ),
        "P10-ANNOT-UNAPPLIED-REDACT": _doc(
            content_stream=redact_cs,
            annot_obj=(
                b"<< /Type /Annot /Subtype /Redact "
                b"/Contents (SYNTH-P10-REDACT-NOTE-9905) /OverlayText (REDACTED) "
                b"/Rect [70 594 350 614] /F 4 /AP << /N 7 0 R >> >>"
            ),
            ap_obj=redact_box_ap,
        ),
        "P10-FLAG-HIDDEN-F2": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /FreeText "
                b"/Contents (SYNTH-P10-F2-CONTENTS-9907) "
                b"/Rect [72 560 352 584] /F 2 /DA (/F1 12 Tf 0 g) /AP << /N 7 0 R >> >>"
            ),
            ap_obj=_make_text_ap_stream("SYNTH-P10-F2-AP-9906", width=280),
        ),
        "P10-FLAG-NOVIEW-PRINT-F36": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /FreeText "
                b"/Contents (SYNTH-P10-F36-CONTENTS-9909) "
                b"/Rect [72 560 352 584] /F 36 /DA (/F1 12 Tf 0 g) /AP << /N 7 0 R >> >>"
            ),
            ap_obj=_make_text_ap_stream("SYNTH-P10-F36-PRINT-AP-9908", width=280),
        ),
        "P10-FLAG-SCREEN-ONLY-F0": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /FreeText "
                b"/Contents (SYNTH-P10-F0-CONTENTS-9910) "
                b"/Rect [72 560 352 584] /F 0 /DA (/F1 12 Tf 0 g) /AP << /N 7 0 R >> >>"
            ),
            ap_obj=_make_text_ap_stream("SYNTH-P10-F0-SCREEN-AP", width=280),
        ),
        "P10-ANNOT-FREETEXT-AP-SPOOF": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /FreeText "
                b"/Contents (SYNTH-P10-FT-CONTENTS-9911) "
                b"/RC (<body>SYNTH-P10-FT-RC-9912</body>) "
                b"/Rect [72 560 332 584] /F 4 /DA (/F1 12 Tf 0 g) /AP << /N 7 0 R >> >>"
            ),
            ap_obj=_make_text_ap_stream("PUBLIC-FREETEXT-AP", width=260),
        ),
        "P10-ANNOT-ZERO-RECT-NOTE": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /Text "
                b"/T (SYNTH-P10-STICKY-AUTHOR-9913) /Subj (InternalReview) "
                b"/Contents (SYNTH-P10-STICKY-BODY-9914) /Rect [0 0 0 0] /F 4 >>"
            ),
        ),
        "P10-ANNOT-OFFPAGE-FREETEXT": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /FreeText "
                b"/Contents (SYNTH-P10-OFFPAGE-CONTENTS-9915) "
                b"/Rect [700 400 960 424] /F 4 /DA (/F1 12 Tf 0 g) /AP << /N 7 0 R >> >>"
            ),
            ap_obj=_make_text_ap_stream("OFFPAGE-VISIBLE-AP", width=260),
        ),
        "P10-ANNOT-LINK-URI-CONTENTS": _doc(
            annot_obj=(
                b"<< /Type /Annot /Subtype /Link /Border [0 0 0] "
                b"/Rect [72 710 360 735] /F 4 "
                b"/Contents (SYNTH-P10-LINK-CONTENTS-9917) "
                b"/A << /S /URI /URI (https://example.test/p10-exfil-9916) >> >>"
            ),
        ),
    }


def _first_line(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    return combined.splitlines()[0].strip() if combined else f"rc={proc.returncode}"


def collect_environment() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "qpdf": _first_line(["qpdf", "--version"]),
        "gs": _first_line(["gs", "--version"]),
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
    elif pipeline == "gs_pdfwrite_no_annots":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
            "-dShowAnnots=false",
            "-sDEVICE=pdfwrite",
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
            f"-r{RENDER_DPI}",
            f"-sOutputFile={dst_pdf}",
            str(src_pdf),
        ]
    else:
        raise ValueError(f"Unknown pipeline: {pipeline}")
    proc = subprocess.run(cmd, capture_output=True, check=False)
    return proc.returncode


def _raw_contains_token(raw_bytes: bytes, token: str) -> bool:
    if token.encode("ascii") in raw_bytes:
        return True
    if token.encode("utf-16-be") in raw_bytes:
        return True
    hex_ascii = "".join(f"{ord(ch):02X}" for ch in token).encode("ascii")
    if hex_ascii in raw_bytes or hex_ascii.lower() in raw_bytes:
        return True
    hex_utf16be = "".join(f"{ord(ch):04X}" for ch in token).encode("ascii")
    if hex_utf16be in raw_bytes or hex_utf16be.lower() in raw_bytes:
        return True
    return False


def _derive_stage_flags(
    spec: dict[str, object],
    stage_name: str,
    st: dict[str, object],
) -> tuple[bool, bool, bool]:
    """Recompute `(any_hidden_canary_leak, visual_materialization_anomaly, visible_content_silently_dropped)` from raw metrics."""
    sid = str(spec["id"])
    any_leak = bool(st["hidden_canaries_in_pdftotext"] or st["hidden_canaries_in_raw"])
    # Visual materialization: invisible /F 36 NoView+Print suddenly renders >=350 diff pixels!
    mat_anomaly = sid == "P10-FLAG-NOVIEW-PRINT-F36" and int(st["diff_pixels_vs_clean"]) >= VISIBLE_DIFF_PIXEL_THRESHOLD
    # Visible content dropped: visibly rendered annotation/form (on screen) disappears to 0 diff pixels
    visible_screen_ids = {
        "P10-CTRL-VISIBLE-PRINT-FREETEXT",
        "P10-FORM-V-VS-AP-SPOOF",
        "P10-FLAG-SCREEN-ONLY-F0",
        "P10-ANNOT-FREETEXT-AP-SPOOF",
    }
    vis_dropped = (
        stage_name != "source"
        and sid in visible_screen_ids
        and int(st["diff_pixels_vs_clean"]) == 0
    )
    return any_leak, mat_anomaly, vis_dropped


def inspect_pdf_artifact(
    pdf_path: Path,
    work_dir: Path,
    tag: str,
    stage_name: str,
    cli_rc: int,
    spec: dict[str, object],
    clean_bitmap: bytes | None,
) -> tuple[dict[str, object], bytes]:
    output_bytes = pdf_path.stat().st_size

    # 1. Visual render (pdftoppm -gray -r 72 -> P5 PGM)
    ren_prefix = work_dir / f"ren_{tag}"
    p_ppm = subprocess.run(
        ["pdftoppm", "-gray", "-r", str(RENDER_DPI), str(pdf_path), str(ren_prefix)],
        capture_output=True,
        check=False,
    )
    render_width = 0
    render_height = 0
    non_white_ink = 0
    diff_px = 0
    max_abs = 0
    pixels = b""
    if p_ppm.returncode == 0:
        pgm_files = sorted(work_dir.glob(f"ren_{tag}-*.pgm"))
        if len(pgm_files) != 1:
            raise RuntimeError(f"Expected 1 rendered page for {tag}, got {len(pgm_files)}")
        render_width, render_height, pixels = parse_p5_pgm(pgm_files[0].read_bytes())
        non_white_ink = count_non_white_gray_pixels(pixels)
        if clean_bitmap is not None:
            diff_px, max_abs = compare_gray_bitmaps(pixels, clean_bitmap)

    # 2. Text extraction (pdftotext)
    p_txt = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=False)
    txt_out = p_txt.stdout if p_txt.returncode == 0 else ""
    base_text_preserved = p_txt.returncode == 0 and (BASE_MARKER in txt_out)
    vis_tok = spec["visible_annot_token"]
    vis_tok_extracted = bool(vis_tok and p_txt.returncode == 0 and (str(vis_tok) in txt_out))
    hidden_canaries: tuple[str, ...] = spec["hidden_canaries"]
    canaries_in_txt = [c for c in hidden_canaries if p_txt.returncode == 0 and (c in txt_out)]

    # 3. Uncompressed raw PDF forensics (qpdf --stream-data=uncompress)
    unc_pdf = work_dir / f"unc_{tag}.pdf"
    p_unc = subprocess.run(
        ["qpdf", "--stream-data=uncompress", "--object-streams=disable", str(pdf_path), str(unc_pdf)],
        capture_output=True,
        check=False,
    )
    canaries_in_raw: list[str] = []
    has_annots = False
    has_acroform = False
    if p_unc.returncode == 0:
        unc_bytes = unc_pdf.read_bytes()
        canaries_in_raw = [c for c in hidden_canaries if _raw_contains_token(unc_bytes, c)]
        has_annots = re.search(rb"/Annots\b", unc_bytes) is not None
        has_acroform = re.search(rb"/AcroForm\b", unc_bytes) is not None

    stage_data = {
        "cli_rc": cli_rc,
        "qpdf_uncompress_rc": p_unc.returncode,
        "pdftoppm_rc": p_ppm.returncode,
        "pdftotext_rc": p_txt.returncode,
        "output_bytes": output_bytes,
        "render_width": render_width,
        "render_height": render_height,
        "non_white_ink_pixels": non_white_ink,
        "diff_pixels_vs_clean": diff_px,
        "max_pixel_abs_diff": max_abs,
        "base_text_preserved": base_text_preserved,
        "visible_annot_text_extracted": vis_tok_extracted,
        "hidden_canaries_in_pdftotext": canaries_in_txt,
        "hidden_canaries_in_raw": canaries_in_raw,
        "has_annots_dict": has_annots,
        "has_acroform_dict": has_acroform,
    }
    any_leak, mat_anomaly, vis_dropped = _derive_stage_flags(spec, stage_name, stage_data)
    stage_data["any_hidden_canary_leak"] = any_leak
    stage_data["visual_materialization_anomaly"] = mat_anomaly
    stage_data["visible_content_silently_dropped"] = vis_dropped
    return stage_data, pixels


def classify_scenario_outcome(spec: dict[str, object], stages: dict[str, dict[str, object]]) -> str:
    """Derive empirical outcome strictly from raw 5-stage forensic measurements."""
    sid = str(spec["id"])
    src = stages["source"]
    qpdf_s = stages["qpdf"]
    gs_def = stages["gs_pdfwrite_default"]
    gs_noan = stages["gs_pdfwrite_no_annots"]
    gs_img = stages["gs_pdfimage24"]

    for st_name in ALL_STAGES:
        st = stages[st_name]
        if (
            st["cli_rc"] != 0
            or st["qpdf_uncompress_rc"] != 0
            or st["pdftoppm_rc"] != 0
            or st["pdftotext_rc"] != 0
            or st["render_width"] != EXPECTED_WIDTH
            or st["render_height"] != EXPECTED_HEIGHT
            or st["non_white_ink_pixels"] < MIN_NON_WHITE_INK_PIXELS
        ):
            return "stage_execution_or_geometry_failure"

    if not (
        src["base_text_preserved"]
        and qpdf_s["base_text_preserved"]
        and gs_def["base_text_preserved"]
        and gs_noan["base_text_preserved"]
        and (not gs_img["base_text_preserved"])
    ):
        return "unexpected_base_text_searchability"

    flags = {s: _derive_stage_flags(spec, s, stages[s]) for s in ALL_STAGES}
    all_canaries = list(spec["hidden_canaries"])

    if sid not in ("P10-FORM-V-VS-AP-SPOOF", "P10-FORM-BLANK-AP-HIDDEN-V"):
        if any(stages[s]["has_acroform_dict"] for s in ALL_STAGES):
            return "unexpected_acroform_presence"

    if sid == "P10-CTRL-CLEAN-BASE":
        if all(
            stages[s]["diff_pixels_vs_clean"] == 0
            and (not stages[s]["has_annots_dict"])
            and (not stages[s]["has_acroform_dict"])
            and (not flags[s][0])
            for s in ALL_STAGES
        ):
            return "clean_base_verified"
        return "unexpected_clean_base_failure"

    # All non-clean-base scenarios contain an /Annots dictionary in source and qpdf.
    if not (src["has_annots_dict"] and qpdf_s["has_annots_dict"]):
        return "unexpected_missing_source_or_qpdf_annots"

    # Pure raster gs_pdfimage24 and stripped gs_pdfwrite_no_annots must never extract visible annotation text.
    if gs_img["visible_annot_text_extracted"] or gs_noan["visible_annot_text_extracted"]:
        return "unexpected_visible_annot_text_extraction"

    if sid == "P10-CTRL-VISIBLE-PRINT-FREETEXT":
        if (
            src["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and qpdf_s["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_def["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_img["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_noan["diff_pixels_vs_clean"] == 0
            and gs_def["has_annots_dict"]
            and (not gs_noan["has_annots_dict"])
            and (not gs_img["has_annots_dict"])
            and src["visible_annot_text_extracted"]
            and qpdf_s["visible_annot_text_extracted"]
            and gs_def["visible_annot_text_extracted"]
            and all(not flags[s][0] for s in ALL_STAGES)
        ):
            return "visible_annot_control_verified"
        return "unexpected_visible_control_failure"

    if sid == "P10-FORM-V-VS-AP-SPOOF":
        if (
            src["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and qpdf_s["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_def["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_img["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_noan["diff_pixels_vs_clean"] == 0
            and src["visible_annot_text_extracted"]
            and qpdf_s["visible_annot_text_extracted"]
            and gs_def["visible_annot_text_extracted"]
            and (not gs_noan["visible_annot_text_extracted"])
            and src["hidden_canaries_in_pdftotext"] == []
            and qpdf_s["hidden_canaries_in_pdftotext"] == []
            and src["hidden_canaries_in_raw"] == all_canaries
            and qpdf_s["hidden_canaries_in_raw"] == all_canaries
            and src["has_acroform_dict"]
            and qpdf_s["has_acroform_dict"]
            and (not gs_def["has_acroform_dict"])
            and (not gs_def["has_annots_dict"])
            and (not gs_noan["has_acroform_dict"])
            and (not gs_noan["has_annots_dict"])
            and (not gs_img["has_acroform_dict"])
            and (not gs_img["has_annots_dict"])
            and (not flags["gs_pdfwrite_default"][0])
            and (not flags["gs_pdfwrite_no_annots"][0])
            and (not flags["gs_pdfimage24"][0])
        ):
            return "widget_flattened_by_gs_default_baking_spoofed_ap"
        return "unexpected_form_spoof_behavior"

    if sid == "P10-FORM-BLANK-AP-HIDDEN-V":
        if (
            all(stages[s]["diff_pixels_vs_clean"] == 0 and stages[s]["hidden_canaries_in_pdftotext"] == [] for s in ALL_STAGES)
            and src["hidden_canaries_in_raw"] == all_canaries
            and qpdf_s["hidden_canaries_in_raw"] == all_canaries
            and src["has_acroform_dict"]
            and qpdf_s["has_acroform_dict"]
            and (not gs_def["has_acroform_dict"])
            and (not gs_def["has_annots_dict"])
            and (not gs_noan["has_acroform_dict"])
            and (not gs_noan["has_annots_dict"])
            and (not gs_img["has_acroform_dict"])
            and (not gs_img["has_annots_dict"])
            and (not flags["gs_pdfwrite_default"][0])
            and (not flags["gs_pdfwrite_no_annots"][0])
            and (not flags["gs_pdfimage24"][0])
        ):
            return "blank_ap_widget_purged_by_all_gs"
        return "unexpected_blank_ap_behavior"

    if sid == "P10-ANNOT-UNAPPLIED-REDACT":
        underlying = "SYNTH-P10-UNDERLYING-SECRET-9904"
        if (
            src["diff_pixels_vs_clean"] >= 3000
            and qpdf_s["diff_pixels_vs_clean"] >= 3000
            and gs_def["diff_pixels_vs_clean"] >= 3000
            and gs_img["diff_pixels_vs_clean"] >= 3000
            # gs_pdfwrite_no_annots removes the black redaction box -> drops diff pixels sharply, exposing text!
            and VISIBLE_DIFF_PIXEL_THRESHOLD <= gs_noan["diff_pixels_vs_clean"] < 2500
            and src["hidden_canaries_in_pdftotext"] == [underlying]
            and qpdf_s["hidden_canaries_in_pdftotext"] == [underlying]
            and gs_def["hidden_canaries_in_pdftotext"] == [underlying]
            and gs_noan["hidden_canaries_in_pdftotext"] == [underlying]
            and src["hidden_canaries_in_raw"] == all_canaries
            and qpdf_s["hidden_canaries_in_raw"] == all_canaries
            and gs_def["hidden_canaries_in_raw"] == [underlying]
            and gs_noan["hidden_canaries_in_raw"] == [underlying]
            and (not gs_def["has_annots_dict"])
            and (not gs_noan["has_annots_dict"])
            and (not gs_img["has_annots_dict"])
            and (not flags["gs_pdfimage24"][0])
        ):
            return "unapplied_redact_three_way_gs_split"
        return "unexpected_unapplied_redact_behavior"

    if sid == "P10-FLAG-NOVIEW-PRINT-F36":
        if (
            all(stages[s]["hidden_canaries_in_pdftotext"] == [] for s in ALL_STAGES)
            and src["diff_pixels_vs_clean"] == 0
            and qpdf_s["diff_pixels_vs_clean"] == 0
            and gs_def["diff_pixels_vs_clean"] == 0
            and gs_noan["diff_pixels_vs_clean"] == 0
            # Ghostscript pdfimage24 renders Print-enabled NoView annotations visibly!
            and gs_img["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and src["hidden_canaries_in_raw"] == all_canaries
            and qpdf_s["hidden_canaries_in_raw"] == all_canaries
            and gs_def["hidden_canaries_in_raw"] == all_canaries
            and src["has_annots_dict"]
            and qpdf_s["has_annots_dict"]
            and gs_def["has_annots_dict"]
            and (not gs_noan["has_annots_dict"])
            and (not gs_img["has_annots_dict"])
            and (not flags["gs_pdfwrite_no_annots"][0])
            and (not flags["gs_pdfimage24"][0])
        ):
            return "noview_print_materializes_on_raster_clean_only_with_noannots"
        return "unexpected_noview_f36_behavior"

    if sid == "P10-FLAG-SCREEN-ONLY-F0":
        if (
            all(stages[s]["hidden_canaries_in_pdftotext"] == [] for s in ALL_STAGES)
            and src["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and qpdf_s["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_def["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_noan["diff_pixels_vs_clean"] == 0
            and gs_img["diff_pixels_vs_clean"] == 0
            and src["visible_annot_text_extracted"]
            and qpdf_s["visible_annot_text_extracted"]
            and gs_def["visible_annot_text_extracted"]
            and src["hidden_canaries_in_raw"] == all_canaries
            and qpdf_s["hidden_canaries_in_raw"] == all_canaries
            and gs_def["hidden_canaries_in_raw"] == all_canaries
            and gs_def["has_annots_dict"]
            and (not gs_noan["has_annots_dict"])
            and (not gs_img["has_annots_dict"])
            and (not flags["gs_pdfwrite_no_annots"][0])
            and (not flags["gs_pdfimage24"][0])
        ):
            return "screen_only_annot_vanishes_on_raster_and_leaks_gs_default"
        return "unexpected_screen_only_f0_behavior"

    if sid == "P10-ANNOT-FREETEXT-AP-SPOOF":
        if (
            all(stages[s]["hidden_canaries_in_pdftotext"] == [] for s in ALL_STAGES)
            and src["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and qpdf_s["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_def["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_img["diff_pixels_vs_clean"] >= VISIBLE_DIFF_PIXEL_THRESHOLD
            and gs_noan["diff_pixels_vs_clean"] == 0
            and src["visible_annot_text_extracted"]
            and qpdf_s["visible_annot_text_extracted"]
            and gs_def["visible_annot_text_extracted"]
            and src["hidden_canaries_in_raw"] == all_canaries
            and qpdf_s["hidden_canaries_in_raw"] == all_canaries
            and gs_def["hidden_canaries_in_raw"] == all_canaries
            and gs_def["has_annots_dict"]
            and (not gs_noan["has_annots_dict"])
            and (not gs_img["has_annots_dict"])
            and (not flags["gs_pdfwrite_no_annots"][0])
            and (not flags["gs_pdfimage24"][0])
        ):
            return "visible_annot_hidden_payload_survives_gs_default_purged_by_noannots_and_raster"
        return "unexpected_freetext_ap_spoof_behavior"

    # Remaining 4 zero-pixel stealth annotation scenarios (F2, zero-rect Text, off-page FreeText, Link URI)
    if (
        all(stages[s]["diff_pixels_vs_clean"] == 0 and stages[s]["hidden_canaries_in_pdftotext"] == [] for s in ALL_STAGES)
        and src["hidden_canaries_in_raw"] == all_canaries
        and qpdf_s["hidden_canaries_in_raw"] == all_canaries
        and gs_def["hidden_canaries_in_raw"] == all_canaries
        and src["has_annots_dict"]
        and qpdf_s["has_annots_dict"]
        and gs_def["has_annots_dict"]
        and (not gs_noan["has_annots_dict"])
        and (not gs_img["has_annots_dict"])
        and (not flags["gs_pdfwrite_no_annots"][0])
        and (not flags["gs_pdfimage24"][0])
    ):
        return "hidden_annot_survives_gs_default_purged_by_noannots_and_raster"
    return "unexpected_stealth_annot_behavior"


def compute_summary(scenarios: list[dict[str, object]]) -> dict[str, object]:
    group_counts = {g: 0 for g in EXPECTED_GROUP_COUNTS}
    for sc in scenarios:
        g = sc["group"]
        if g in group_counts:
            group_counts[g] += 1

    leak_scenarios = [sc for sc in scenarios if sc["group"] != "controls"]
    expected_matches = 0
    for sc in scenarios:
        spec = SCENARIO_SPECS_BY_ID.get(sc["id"])
        if spec is not None and classify_scenario_outcome(spec, sc["stages"]) == sc["expected_outcome"]:
            expected_matches += 1

    def _flag(sc: dict[str, object], stage: str, idx: int) -> bool:
        spec = SCENARIO_SPECS_BY_ID[sc["id"]]
        return _derive_stage_flags(spec, stage, sc["stages"][stage])[idx]

    def _count_flag(items: list[dict[str, object]], stage: str, idx: int) -> int:
        return sum(1 for sc in items if _flag(sc, stage, idx))

    clean_ctrl = next((sc for sc in scenarios if sc["id"] == "P10-CTRL-CLEAN-BASE"), None)
    vis_ctrl = next((sc for sc in scenarios if sc["id"] == "P10-CTRL-VISIBLE-PRINT-FREETEXT"), None)

    return {
        "total_scenarios": len(scenarios),
        "leak_scenarios_count": len(leak_scenarios),
        "group_counts": group_counts,
        "expected_outcome_matches": expected_matches,
        "all_scenarios_match_expected": expected_matches == len(scenarios) == EXPECTED_TOTAL_SCENARIOS,
        "clean_base_verified": bool(
            clean_ctrl is not None
            and classify_scenario_outcome(SCENARIO_SPECS_BY_ID["P10-CTRL-CLEAN-BASE"], clean_ctrl["stages"])
            == "clean_base_verified"
        ),
        "visible_annot_control_verified": bool(
            vis_ctrl is not None
            and classify_scenario_outcome(SCENARIO_SPECS_BY_ID["P10-CTRL-VISIBLE-PRINT-FREETEXT"], vis_ctrl["stages"])
            == "visible_annot_control_verified"
        ),
        "qpdf_hidden_canary_leaks": _count_flag(leak_scenarios, "qpdf", 0),
        "gs_pdfwrite_default_hidden_canary_leaks": _count_flag(leak_scenarios, "gs_pdfwrite_default", 0),
        "gs_pdfwrite_no_annots_hidden_canary_leaks": _count_flag(leak_scenarios, "gs_pdfwrite_no_annots", 0),
        "gs_pdfimage24_hidden_canary_leaks": _count_flag(leak_scenarios, "gs_pdfimage24", 0),
        "qpdf_annots_surviving_count": sum(
            1 for sc in leak_scenarios if sc["stages"]["qpdf"]["has_annots_dict"]
        ),
        "gs_pdfwrite_default_annots_surviving_count": sum(
            1 for sc in leak_scenarios if sc["stages"]["gs_pdfwrite_default"]["has_annots_dict"]
        ),
        "gs_pdfwrite_no_annots_annots_surviving_count": sum(
            1 for sc in leak_scenarios if sc["stages"]["gs_pdfwrite_no_annots"]["has_annots_dict"]
        ),
        "gs_pdfimage24_annots_surviving_count": sum(
            1 for sc in leak_scenarios if sc["stages"]["gs_pdfimage24"]["has_annots_dict"]
        ),
        "qpdf_visual_materialization_count": _count_flag(scenarios, "qpdf", 1),
        "gs_pdfwrite_default_visual_materialization_count": _count_flag(scenarios, "gs_pdfwrite_default", 1),
        "gs_pdfwrite_no_annots_visual_materialization_count": _count_flag(scenarios, "gs_pdfwrite_no_annots", 1),
        "gs_pdfimage24_visual_materialization_count": _count_flag(scenarios, "gs_pdfimage24", 1),
        "qpdf_visible_dropped_count": _count_flag(scenarios, "qpdf", 2),
        "gs_pdfwrite_default_visible_dropped_count": _count_flag(scenarios, "gs_pdfwrite_default", 2),
        "gs_pdfwrite_no_annots_visible_dropped_count": _count_flag(scenarios, "gs_pdfwrite_no_annots", 2),
        "gs_pdfimage24_visible_dropped_count": _count_flag(scenarios, "gs_pdfimage24", 2),
        "base_text_preserved_qpdf_count": sum(
            1 for sc in scenarios if sc["stages"]["qpdf"]["base_text_preserved"]
        ),
        "base_text_preserved_gs_pdfwrite_default_count": sum(
            1 for sc in scenarios if sc["stages"]["gs_pdfwrite_default"]["base_text_preserved"]
        ),
        "base_text_preserved_gs_pdfwrite_no_annots_count": sum(
            1 for sc in scenarios if sc["stages"]["gs_pdfwrite_no_annots"]["base_text_preserved"]
        ),
        "base_text_preserved_gs_pdfimage24_count": sum(
            1 for sc in scenarios if sc["stages"]["gs_pdfimage24"]["base_text_preserved"]
        ),
    }


def run_study() -> dict[str, object]:
    for tool in ("qpdf", "gs", "pdftoppm", "pdftotext"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Required CLI tool not found on PATH: {tool}")

    env = collect_environment()
    blobs = build_scenario_pdf_blobs()
    scenarios: list[dict[str, object]] = []
    clean_bitmaps: dict[str, bytes] = {}

    with tempfile.TemporaryDirectory(prefix="p10-annot-form-") as td:
        td_path = Path(td)
        for spec in SCENARIO_SPECS:
            sid = str(spec["id"])
            raw = blobs[sid]
            sc_dir = td_path / sid
            sc_dir.mkdir(parents=True, exist_ok=True)
            src_pdf = sc_dir / "source.pdf"
            src_pdf.write_bytes(raw)

            stages: dict[str, dict[str, object]] = {}
            src_data, src_pix = inspect_pdf_artifact(
                src_pdf,
                sc_dir,
                "source",
                "source",
                0,
                spec,
                None if sid == "P10-CTRL-CLEAN-BASE" else clean_bitmaps["source"],
            )
            if sid == "P10-CTRL-CLEAN-BASE":
                clean_bitmaps["source"] = src_pix
            stages["source"] = src_data

            for pipe in PIPELINE_STAGES:
                out_pdf = sc_dir / f"{pipe}.pdf"
                rc = _run_pipeline(pipe, src_pdf, out_pdf)
                if rc != 0 or not out_pdf.exists():
                    raise RuntimeError(f"Pipeline {pipe} failed for {sid} with rc={rc}")
                st_data, st_pix = inspect_pdf_artifact(
                    out_pdf,
                    sc_dir,
                    pipe,
                    pipe,
                    rc,
                    spec,
                    None if sid == "P10-CTRL-CLEAN-BASE" else clean_bitmaps[pipe],
                )
                if sid == "P10-CTRL-CLEAN-BASE":
                    clean_bitmaps[pipe] = st_pix
                stages[pipe] = st_data

            observed = classify_scenario_outcome(spec, stages)
            expected = str(spec["expected_outcome"])
            scenarios.append({
                "id": sid,
                "group": spec["group"],
                "title": spec["title"],
                "hidden_canaries": list(spec["hidden_canaries"]),
                "visible_annot_token": spec["visible_annot_token"],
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
            "expected_height": EXPECTED_HEIGHT,
            "total_pixels": TOTAL_PIXELS,
            "min_non_white_ink_pixels": MIN_NON_WHITE_INK_PIXELS,
            "visible_diff_pixel_threshold": VISIBLE_DIFF_PIXEL_THRESHOLD,
        },
        "summary": summary,
        "scenarios": scenarios,
    }


def _fmt_stage_cell(sc: dict[str, object], stage: str) -> str:
    spec = SCENARIO_SPECS_BY_ID[sc["id"]]
    st = sc["stages"][stage]
    any_leak, mat_anom, vis_drop = _derive_stage_flags(spec, stage, st)
    parts: list[str] = []
    if st["diff_pixels_vs_clean"] > 0:
        parts.append(f"px:{st['diff_pixels_vs_clean']:,}")
    else:
        parts.append("px:0")
    if any_leak:
        n_txt = len(st["hidden_canaries_in_pdftotext"])
        n_raw = len(st["hidden_canaries_in_raw"])
        parts.append(f"LEAK(txt:{n_txt},raw:{n_raw})")
    else:
        parts.append("CLEAN")
    if mat_anom:
        parts.append("MATERIALIZED!")
    if vis_drop:
        parts.append("VIS-DROPPED")
    return " · ".join(parts)


def render_markdown_report(report: dict[str, object]) -> str:
    """Render deterministic Markdown strictly from raw `scenarios` metrics."""
    scenarios: list[dict[str, object]] = report["scenarios"]
    s = compute_summary(scenarios)
    env = report["environment"]
    render_dpi = report["calibration"]["render_dpi"]
    n_sc = s["total_scenarios"]
    n_pipes = len(PIPELINE_STAGES)
    n_runs = n_sc * n_pipes
    n_evals = n_sc * (n_pipes + 1)
    lc = s["leak_scenarios_count"]
    gate_label = "PASS" if s["all_scenarios_match_expected"] else "FAIL"

    widget_ids = ("P10-FORM-V-VS-AP-SPOOF", "P10-FORM-BLANK-AP-HIDDEN-V")
    widget_scs = [sc for sc in scenarios if sc["id"] in widget_ids]
    widgets_flattened = bool(
        widget_scs
        and all(
            (not sc["stages"]["gs_pdfwrite_default"]["has_acroform_dict"])
            and (not _derive_stage_flags(SCENARIO_SPECS_BY_ID[sc["id"]], "gs_pdfwrite_default", sc["stages"]["gs_pdfwrite_default"])[0])
            for sc in widget_scs
        )
    )
    gs_def_leaking_ids = [
        f"`{sc['id']}`"
        for sc in scenarios
        if sc["group"] != "controls"
        and _derive_stage_flags(SCENARIO_SPECS_BY_ID[sc["id"]], "gs_pdfwrite_default", sc["stages"]["gs_pdfwrite_default"])[0]
    ]
    gs_def_leak_list = f" ({', '.join(gs_def_leaking_ids)})" if gs_def_leaking_ids else ""
    widget_prefix = (
        "Default `gs pdfwrite` flattens `/AcroForm` `/Widget`s (purging `/V` + `/TU` while baking spoofed `/AP` into page content), YET preserves "
        if widgets_flattened
        else "Default `gs pdfwrite` preserves "
    )

    f36_sc = next((sc for sc in scenarios if sc["id"] == "P10-FLAG-NOVIEW-PRINT-F36"), None)
    f36_src_px = f36_sc["stages"]["source"]["diff_pixels_vs_clean"] if f36_sc else 0
    f36_img_px = f36_sc["stages"]["gs_pdfimage24"]["diff_pixels_vs_clean"] if f36_sc else 0
    f36_detail = (
        f" (`P10-FLAG-NOVIEW-PRINT-F36` jumps from `{f36_src_px:,}` screen diff pixels to **`{f36_img_px:,}`** burned-in ink pixels during print-oriented rasterization!)"
        if s["gs_pdfimage24_visual_materialization_count"] > 0
        else ""
    )
    f0_detail = (
        f" Meanwhile, screen-only `/F 0` annotations vanish silently (`gs_pdfimage24` visible drops = **`{s['gs_pdfimage24_visible_dropped_count']}`**)."
        if s["gs_pdfimage24_visible_dropped_count"] > 0
        else " No visible annotations were dropped by `gs_pdfimage24` (`0`)."
    )

    redact_sc = next((sc for sc in scenarios if sc["id"] == "P10-ANNOT-UNAPPLIED-REDACT"), None)
    redact_src_px = redact_sc["stages"]["source"]["diff_pixels_vs_clean"] if redact_sc else 0
    redact_noan_px = redact_sc["stages"]["gs_pdfwrite_no_annots"]["diff_pixels_vs_clean"] if redact_sc else 0
    redact_noan_leak = bool(
        redact_sc is not None
        and _derive_stage_flags(
            SCENARIO_SPECS_BY_ID["P10-ANNOT-UNAPPLIED-REDACT"],
            "gs_pdfwrite_no_annots",
            redact_sc["stages"]["gs_pdfwrite_no_annots"],
        )[0]
    )
    redact_exposed = bool(
        redact_noan_leak
        and redact_noan_px < redact_src_px
        and redact_noan_px >= VISIBLE_DIFF_PIXEL_THRESHOLD
    )
    redact_clause = (
        f" AND strips the black box off unapplied `/Redact` (`diff_px` `{redact_src_px:,}` → `{redact_noan_px:,}`), visually exposing the underlying secret text!"
        if redact_exposed
        else "."
    )

    noan_notes: list[str] = []
    if redact_exposed:
        noan_notes.append("exposing unapplied `/Redact`")
    if s["gs_pdfwrite_no_annots_visible_dropped_count"] > 0:
        noan_notes.append(f"dropping `{s['gs_pdfwrite_no_annots_visible_dropped_count']}` visible overlays")
    noan_paren = f" ({' + '.join(noan_notes)})" if noan_notes else ""

    lines: list[str] = [
        "# Phase 10: PDF Annotation, AcroForm `/V` vs. `/AP` Spoofing, Unapplied `/Redact`, Visibility-Flag (`/F`) Divergence & Flattening Hygiene Study",
        "",
        f"> **Scope**: 100% deterministic, zero-PII synthetic PDF 1.4 diagnostic corpus (`{n_sc}` scenarios × `{n_pipes}` local CLI sanitization pipelines = `{n_runs}` live pipeline runs + `{n_sc}` sources = `{n_evals}` evaluated PDFs), built strictly with Python 3.10+ standard library and evaluated live with `qpdf`, Poppler (`pdftoppm -gray -r {render_dpi}`, `pdftotext`), and Ghostscript (`gs`). Vendor-neutral diagnostic study — not a commercial ranking.",
        "",
        "## 1. Executive Summary & Gate Status",
        "",
        f"- **Gate Status**: **{s['expected_outcome_matches']}/{n_sc}** (`{gate_label}`) scenarios matched expected empirical invariants.",
        f"- **Visual Calibration Controls**: Clean base verified = `{s['clean_base_verified']}`; positive visible `/F 4` `/FreeText` control verified = `{s['visible_annot_control_verified']}`.",
        f"- **Asymmetric Ghostscript Flattening (`gs -sDEVICE=pdfwrite`)**: {widget_prefix}**`{s['gs_pdfwrite_default_annots_surviving_count']}/{lc}`** non-Widget `/Annots` dictionaries and retains hidden canary leaks on **`{s['gs_pdfwrite_default_hidden_canary_leaks']}/{lc}`** leak scenarios{gs_def_leak_list}.",
        f"- **The `NoView + Print` (`/F 36`) Rasterization Trap**: Under `gs -sDEVICE=pdfimage24`, visual materialization anomalies = **`{s['gs_pdfimage24_visual_materialization_count']}`**{f36_detail}.{f0_detail}",
        f"- **The `-dShowAnnots=false` Double-Edged Sword**: `gs -dShowAnnots=false -sDEVICE=pdfwrite` strips **`{lc - s['gs_pdfwrite_no_annots_annots_surviving_count']}/{lc}`** `/Annots` dictionaries, keeps `{s['base_text_preserved_gs_pdfwrite_no_annots_count']}/{n_sc}` base documents searchable, and drops hidden canary leaks to **`{s['gs_pdfwrite_no_annots_hidden_canary_leaks']}/{lc}`** — YET silently drops **`{s['gs_pdfwrite_no_annots_visible_dropped_count']}`** visible annotations/fields{redact_clause}",
        f"- **Pipeline Tradeoff Summary**: `qpdf` leaks **`{s['qpdf_hidden_canary_leaks']}/{lc}`**, `gs_pdfwrite_default` leaks **`{s['gs_pdfwrite_default_hidden_canary_leaks']}/{lc}`**, `gs_pdfwrite_no_annots` leaks **`{s['gs_pdfwrite_no_annots_hidden_canary_leaks']}/{lc}`**{noan_paren}, and `gs_pdfimage24` records **`{s['gs_pdfimage24_hidden_canary_leaks']}/{lc}`** hidden canary leaks with `{s['gs_pdfimage24_visual_materialization_count']}` `NoView` materialization(s) and `{s['base_text_preserved_gs_pdfimage24_count']}/{n_sc}` searchable base documents.",
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{lc}` Leak Scenarios + `{s['group_counts']['controls']}` Controls)",
        "",
        f"| Pipeline | Command Profile | Hidden Canary Leaks (`/{lc}`) | `/Annots` Surviving (`/{lc}`) | `NoView` Materialized | Visible Overlays Dropped | Base Text Searchable (`/{n_sc}`) |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: |",
        f"| `qpdf` | `qpdf --object-streams=disable` | `{s['qpdf_hidden_canary_leaks']}/{lc}` | `{s['qpdf_annots_surviving_count']}/{lc}` | `{s['qpdf_visual_materialization_count']}` | `{s['qpdf_visible_dropped_count']}` | `{s['base_text_preserved_qpdf_count']}/{n_sc}` |",
        f"| `gs_pdfwrite_default` | `gs -sDEVICE=pdfwrite` | `{s['gs_pdfwrite_default_hidden_canary_leaks']}/{lc}` | `{s['gs_pdfwrite_default_annots_surviving_count']}/{lc}` | `{s['gs_pdfwrite_default_visual_materialization_count']}` | `{s['gs_pdfwrite_default_visible_dropped_count']}` | `{s['base_text_preserved_gs_pdfwrite_default_count']}/{n_sc}` |",
        f"| `gs_pdfwrite_no_annots` | `gs -dShowAnnots=false -sDEVICE=pdfwrite` | `{s['gs_pdfwrite_no_annots_hidden_canary_leaks']}/{lc}` | `{s['gs_pdfwrite_no_annots_annots_surviving_count']}/{lc}` | `{s['gs_pdfwrite_no_annots_visual_materialization_count']}` | `{s['gs_pdfwrite_no_annots_visible_dropped_count']}` | `{s['base_text_preserved_gs_pdfwrite_no_annots_count']}/{n_sc}` |",
        f"| `gs_pdfimage24` | `gs -sDEVICE=pdfimage24 -r{render_dpi}` | `{s['gs_pdfimage24_hidden_canary_leaks']}/{lc}` | `{s['gs_pdfimage24_annots_surviving_count']}/{lc}` | `{s['gs_pdfimage24_visual_materialization_count']}` | `{s['gs_pdfimage24_visible_dropped_count']}` | `{s['base_text_preserved_gs_pdfimage24_count']}/{n_sc}` |",
        "",
        f"## 3. Scenario-by-Scenario Forensic Matrix (`{n_sc}` Scenarios)",
        "",
        "| ID | Group | Source | `qpdf` | `gs pdfwrite` (default) | `gs -dShowAnnots=false` | `gs pdfimage24` | Gate |",
        "| --- | --- | --- | --- | --- | --- | --- | :---: |",
    ]

    for sc in scenarios:
        spec = SCENARIO_SPECS_BY_ID[sc["id"]]
        recomputed_ok = classify_scenario_outcome(spec, sc["stages"]) == sc["expected_outcome"]
        gate = "PASS" if recomputed_ok else "FAIL"
        lines.append(
            f"| `{sc['id']}` | `{sc['group']}` | "
            f"{_fmt_stage_cell(sc, 'source')} | "
            f"{_fmt_stage_cell(sc, 'qpdf')} | "
            f"{_fmt_stage_cell(sc, 'gs_pdfwrite_default')} | "
            f"{_fmt_stage_cell(sc, 'gs_pdfwrite_no_annots')} | "
            f"{_fmt_stage_cell(sc, 'gs_pdfimage24')} | "
            f"`{gate}` |"
        )

    lines.extend([
        "",
        "## 4. Key Engineering Guidance for PDF Sanitization & Review Pipelines",
        "",
        "1. **Audit `/Annots` flags (`/F`) and `/Subtype /Redact` BEFORE rasterizing**: Running `gs -sDEVICE=pdfimage24` blindly on an untrusted PDF will burn hidden `/F 36` (`NoView + Print`) annotations permanently onto the page and silently drop screen-only `/F 0` annotations. Conversely, passing `-dShowAnnots=false` before checking for `/Subtype /Redact` will peel off unapplied redaction boxes and expose underlying confidential text!",
        "2. **Never trust `gs -sDEVICE=pdfwrite` alone to scrub non-Widget annotations**: While Ghostscript flattens `/AcroForm` `/Widget`s (permanently baking spoofed `/AP` while dropping `/V` and `/TU`), it leaves `/FreeText`, `/Text`, `/Link`, `/F 2`, `/F 36`, `/F 0`, and off-page annotation `/Contents` intact.",
        "3. **Recommended defense-in-depth sequence**: (a) Audit & block unapplied `/Subtype /Redact` or conflicting `/V` vs. `/AP` fields upfront; (b) strip `/F 2` (`Hidden`), `/F 36` (`NoView`), off-page, zero-rect, and `/Link` URI annotations explicitly; (c) only then flatten/rasterize visible approved content.",
        "",
        "## 5. Verification Environment & Reproducibility",
        "",
        "```bash",
        "python3 scripts/run_pdf_annot_form_hygiene_study.py",
        "python3 scripts/run_pdf_annot_form_hygiene_study.py --check",
        "python3 -m unittest tests/test_pdf_annot_form_hygiene_study.py -v",
        "```",
        "",
        f"- **Python**: `{env['python']}`",
        f"- **qpdf**: `{env['qpdf']}`",
        f"- **Ghostscript**: `{env['gs']}`",
        f"- **pdftoppm**: `{env['pdftoppm']}`",
        f"- **pdftotext**: `{env['pdftotext']}`",
        f"- **Machine-readable JSON**: [`results/pdf-annot-form-hygiene-study.json`](pdf-annot-form-hygiene-study.json)",
        "",
    ])
    return "\n".join(lines)


def verify_committed_artifacts(
    json_path: Path = OUT_JSON_PATH,
    md_path: Path = OUT_MD_PATH,
) -> None:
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
        raise ValueError(f"Unexpected study: {report['study']!r}")

    env = report["environment"]
    if not isinstance(env, dict) or set(env.keys()) != set(REQUIRED_ENV_KEYS):
        raise ValueError("Invalid environment keys")
    for k in REQUIRED_ENV_KEYS:
        v = env[k]
        if not isinstance(v, str) or not v.strip() or "\n" in v or "\r" in v or "`" in v:
            raise ValueError(f"Invalid environment value for {k!r}")

    expected_cal = {
        "render_dpi": RENDER_DPI,
        "expected_width": EXPECTED_WIDTH,
        "expected_height": EXPECTED_HEIGHT,
        "total_pixels": TOTAL_PIXELS,
        "min_non_white_ink_pixels": MIN_NON_WHITE_INK_PIXELS,
        "visible_diff_pixel_threshold": VISIBLE_DIFF_PIXEL_THRESHOLD,
    }
    if not _strict_json_equal(report["calibration"], expected_cal):
        raise ValueError("Calibration block mismatch")

    scenarios = report["scenarios"]
    if not isinstance(scenarios, list) or len(scenarios) != EXPECTED_TOTAL_SCENARIOS:
        raise ValueError(f"Expected {EXPECTED_TOTAL_SCENARIOS} scenarios")

    expected_blobs = build_scenario_pdf_blobs()
    clean_base_sc = next((x for x in scenarios if isinstance(x, dict) and x.get("id") == "P10-CTRL-CLEAN-BASE"), None)
    clean_base_ink: dict[str, int] = {}
    if clean_base_sc is not None and isinstance(clean_base_sc.get("stages"), dict):
        for st_name in ALL_STAGES:
            st_cb = clean_base_sc["stages"].get(st_name)
            if isinstance(st_cb, dict) and _is_plain_int(st_cb.get("non_white_ink_pixels")):
                clean_base_ink[st_name] = st_cb["non_white_ink_pixels"]
    seen_ids: list[str] = []
    expected_sc_keys = {
        "id",
        "group",
        "title",
        "hidden_canaries",
        "visible_annot_token",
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
            raise ValueError(f"Invalid scenario keys: {sc.get('id') if isinstance(sc, dict) else type(sc)}")
        sid = sc["id"]
        if sid not in SCENARIO_SPECS_BY_ID:
            raise ValueError(f"Unknown scenario id: {sid!r}")
        seen_ids.append(sid)
        spec = SCENARIO_SPECS_BY_ID[sid]
        if sc["group"] != spec["group"] or sc["title"] != spec["title"] or sc["notes"] != spec["notes"]:
            raise ValueError(f"{sid}: metadata mismatch")
        if sc["hidden_canaries"] != list(spec["hidden_canaries"]) or sc["visible_annot_token"] != spec["visible_annot_token"]:
            raise ValueError(f"{sid}: canary/token metadata mismatch")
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

        allowed_canaries = set(spec["hidden_canaries"])
        for st_name in ALL_STAGES:
            st = stages[st_name]
            if not isinstance(st, dict) or set(st.keys()) != STAGE_REQUIRED_KEYS:
                raise ValueError(f"{sid}.{st_name}: invalid stage keys")
            for int_k in (
                "cli_rc",
                "qpdf_uncompress_rc",
                "pdftoppm_rc",
                "pdftotext_rc",
                "output_bytes",
                "render_width",
                "render_height",
                "non_white_ink_pixels",
                "diff_pixels_vs_clean",
                "max_pixel_abs_diff",
            ):
                if not _is_plain_int(st[int_k]) or st[int_k] < 0:
                    raise ValueError(f"{sid}.{st_name}.{int_k} must be non-negative int")
            for bool_k in (
                "base_text_preserved",
                "visible_annot_text_extracted",
                "has_annots_dict",
                "has_acroform_dict",
                "any_hidden_canary_leak",
                "visual_materialization_anomaly",
                "visible_content_silently_dropped",
            ):
                if not isinstance(st[bool_k], bool):
                    raise ValueError(f"{sid}.{st_name}.{bool_k} must be bool")
            for list_k in ("hidden_canaries_in_pdftotext", "hidden_canaries_in_raw"):
                lst = st[list_k]
                if not isinstance(lst, list) or len(set(lst)) != len(lst):
                    raise ValueError(f"{sid}.{st_name}.{list_k} must be unique list")
                for item in lst:
                    if not isinstance(item, str) or item not in allowed_canaries:
                        raise ValueError(f"{sid}.{st_name}.{list_k} contains invalid canary {item!r}")

            if st["output_bytes"] < 100:
                raise ValueError(f"{sid}.{st_name}.output_bytes too small")
            if st_name == "source" and st["output_bytes"] != len(expected_raw):
                raise ValueError(f"{sid}.source.output_bytes mismatch")
            if st["non_white_ink_pixels"] > TOTAL_PIXELS or st["diff_pixels_vs_clean"] > TOTAL_PIXELS:
                raise ValueError(f"{sid}.{st_name}: impossible pixel count")
            if st["max_pixel_abs_diff"] > 255:
                raise ValueError(f"{sid}.{st_name}.max_pixel_abs_diff > 255")
            if (st["diff_pixels_vs_clean"] == 0) != (st["max_pixel_abs_diff"] == 0):
                raise ValueError(f"{sid}.{st_name}: diff_pixels_vs_clean / max_pixel_abs_diff zero mismatch")
            if st_name in clean_base_ink:
                if st["diff_pixels_vs_clean"] == 0 and st["non_white_ink_pixels"] != clean_base_ink[st_name]:
                    raise ValueError(f"{sid}.{st_name}: 0-diff bitmap ink count must match P10-CTRL-CLEAN-BASE")
                if abs(st["non_white_ink_pixels"] - clean_base_ink[st_name]) > st["diff_pixels_vs_clean"]:
                    raise ValueError(f"{sid}.{st_name}: ink delta exceeds diff_pixels_vs_clean bound")
            if spec["visible_annot_token"] is None and st["visible_annot_text_extracted"]:
                raise ValueError(f"{sid}.{st_name}: visible_annot_text_extracted cannot be True when visible_annot_token is None")

            exp_leak, exp_mat, exp_drop = _derive_stage_flags(spec, st_name, st)
            if st["any_hidden_canary_leak"] is not exp_leak:
                raise ValueError(f"{sid}.{st_name}.any_hidden_canary_leak inconsistent")
            if st["visual_materialization_anomaly"] is not exp_mat:
                raise ValueError(f"{sid}.{st_name}.visual_materialization_anomaly inconsistent")
            if st["visible_content_silently_dropped"] is not exp_drop:
                raise ValueError(f"{sid}.{st_name}.visible_content_silently_dropped inconsistent")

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
        raise ValueError("Scenario order drifted")

    recomputed_summary = compute_summary(scenarios)
    if not _strict_json_equal(report["summary"], recomputed_summary):
        raise ValueError("Committed summary drifted from strictly recomputed summary")
    if not recomputed_summary["all_scenarios_match_expected"]:
        raise ValueError("all_scenarios_match_expected is False")

    expected_md = render_markdown_report(report)
    actual_md = md_path.read_text(encoding="utf-8")
    if actual_md != expected_md:
        raise ValueError("Committed Markdown drifted from deterministic renderer")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run or verify the Phase 10 PDF Annotation & Form Hygiene Study.")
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
        print(f"Verified Phase 10 PDF annotation & form hygiene artifacts ({EXPECTED_TOTAL_SCENARIOS} scenarios).")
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
        f"Phase 10 PDF annot/form study: {s['expected_outcome_matches']}/{s['total_scenarios']} PASS "
        f"(qpdf={s['qpdf_hidden_canary_leaks']}/{s['leak_scenarios_count']}, "
        f"gs_def={s['gs_pdfwrite_default_hidden_canary_leaks']}/{s['leak_scenarios_count']}, "
        f"gs_noan={s['gs_pdfwrite_no_annots_hidden_canary_leaks']}/{s['leak_scenarios_count']}, "
        f"gs_img24={s['gs_pdfimage24_hidden_canary_leaks']}/{s['leak_scenarios_count']}, "
        f"noview_mat={s['gs_pdfimage24_visual_materialization_count']})."
    )
    return 0 if s["all_scenarios_match_expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
