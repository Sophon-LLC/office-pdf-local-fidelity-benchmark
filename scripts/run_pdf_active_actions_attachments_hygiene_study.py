#!/usr/bin/env python3
"""Phase 13: PDF Active Actions, Triggers (/OpenAction, /AA, /Names /JavaScript),
External-Action Links (/URI, /Launch, /GoToR, /SubmitForm), Embedded File Attachments
(/EmbeddedFiles, /FileAttachment, /AF) & Action-Stripping Sanitization Survival Study.

Evaluates 13 deterministic synthetic PDF 1.7 scenarios (11 zero-pixel stealth active-action
and embedded-attachment vectors + 2 visual calibration controls) across 4 local CLI pipelines:
  1. qpdf                     (structural rewrite)
  2. gs_pdfwrite_default      (Ghostscript pdfwrite default)
  3. gs_pdfwrite_no_annots    (Ghostscript pdfwrite -dShowAnnots=false)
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
JSON_OUT_PATH = RESULTS_DIR / "pdf-active-actions-attachments-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-ACTIVE-ACTIONS-ATTACHMENTS-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase13-pdf-active-actions-attachments-hygiene-study"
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
    "gs_pdfwrite_no_annots",
    "gs_pdfimage24",
)
PIPELINES = STAGES[1:]

_HEX_TOKEN_RE = re.compile(rb"<([0-9A-Fa-f \t\r\n\x0c]+)>")
_STREAM_START_RE = re.compile(rb"stream\r?\n")
_ENDSTREAM_RE = re.compile(rb"(?:\r?\n)?endstream")
_PDFDETACH_COUNT_RE = re.compile(r"^(\d+)\s+embedded\s+files?\b", re.IGNORECASE)
_OBJ_RE = re.compile(rb"(?:^|[\r\n])\s*(\d+)\s+0\s+obj\b(.*?)\sendobj\b", re.DOTALL)
_INDIRECT_REF_RE = re.compile(rb"^\s*(\d+)\s+0\s+R\b")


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


def _make_link_annot_pdf(action_dict: bytes) -> bytes:
    objs = _base_objects()
    objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>"
    )
    objs[6] = (
        b"<< /Type /Annot /Subtype /Link /Rect [72 700 280 735] "
        b"/Border [0 0 0] /A " + action_dict + b" >>"
    )
    return _build_pdf_17(objs)


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 13 deterministic synthetic Phase 13 PDF 1.7 scenarios."""
    vis_ctrl = _base_objects()
    vis_ctrl[5] = _stream_obj(
        _BASE_STREAM + f"BT /F1 14 Tf 72 640 Td ({VISIBLE_CTRL_TOKEN}) Tj ET\n".encode("ascii")
    )

    openaction_js = _base_objects()
    openaction_js[1] = (
        b"<< /Type /Catalog /Pages 2 0 R "
        b"/OpenAction << /S /JavaScript /JS (app.alert('CANARY-OPENACTION-JS')) >> >>"
    )

    names_js = _base_objects()
    names_js[1] = (
        b"<< /Type /Catalog /Pages 2 0 R "
        b"/Names << /JavaScript << /Names [(init) << /S /JavaScript /JS (var x='CANARY-DOCLEVEL-JS';) >>] >> >> >>"
    )

    page_aa = _base_objects()
    page_aa[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R "
        b"/AA << /O << /S /JavaScript /JS (var p='CANARY-PAGE-AA-JS';) >> >> >>"
    )

    catalog_aa = _base_objects()
    catalog_aa[1] = (
        b"<< /Type /Catalog /Pages 2 0 R "
        b"/AA << /WC << /S /JavaScript /JS (var c='CANARY-CATALOG-AA-WC';) >> >> >>"
    )

    embed_names = _base_objects()
    embed_names[1] = (
        b"<< /Type /Catalog /Pages 2 0 R "
        b"/Names << /EmbeddedFiles << /Names [(secret.txt) 6 0 R] >> >> >>"
    )
    embed_names[6] = b"<< /Type /Filespec /F (secret.txt) /UF (secret.txt) /EF << /F 7 0 R >> >>"
    embed_names[7] = _stream_obj(
        b"CONFIDENTIAL: CANARY-EMBEDDED-FILE",
        "/Type /EmbeddedFile /Subtype /text#2Fplain",
    )

    embed_annot = _base_objects()
    embed_annot[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>"
    )
    embed_annot[6] = (
        b"<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 0 0] /F 2 "
        b"/FS 7 0 R /Contents (CANARY-FILEATTACH-NOTE) >>"
    )
    embed_annot[7] = b"<< /Type /Filespec /F (attach.txt) /UF (attach.txt) /EF << /F 8 0 R >> >>"
    embed_annot[8] = _stream_obj(
        b"PAYLOAD: CANARY-FILEATTACH-BYTES",
        "/Type /EmbeddedFile /Subtype /text#2Fplain",
    )

    embed_af = _base_objects()
    embed_af[1] = b"<< /Type /Catalog /Pages 2 0 R /AF [6 0 R] >>"
    embed_af[6] = (
        b"<< /Type /Filespec /F (assoc.xml) /UF (assoc.xml) "
        b"/AFRelationship /Source /EF << /F 7 0 R >> >>"
    )
    embed_af[7] = _stream_obj(
        b"<data>CANARY-ASSOC-FILE</data>",
        "/Type /EmbeddedFile /Subtype /application#2Fxml",
    )

    return [
        ScenarioSpec(
            scenario_id="P13-CTRL-CLEAN-BASE",
            category="calibration_control",
            title="Clean 1-page PDF 1.7 baseline (no actions or attachments)",
            description="Single visible Helvetica line with no active actions, link triggers, or embedded files.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=_build_pdf_17(_base_objects()),
        ),
        ScenarioSpec(
            scenario_id="P13-CTRL-VISIBLE-SECOND-LINE",
            category="calibration_control",
            title="Positive visible calibration control (second Helvetica line)",
            description="Adds a visible second line to confirm pixel diff and text extraction sensitivity across all pipelines.",
            is_control=True,
            expected_hidden_canaries=(),
            pdf_bytes=_build_pdf_17(vis_ctrl),
        ),
        ScenarioSpec(
            scenario_id="P13-ACTION-OPENACTION-JS",
            category="document_trigger_js",
            title="Catalog /OpenAction /JavaScript auto-trigger",
            description="Document-open JavaScript trigger (ISO 32000-1 §12.6.4.16); Ghostscript pdfwrite rewrites it onto Catalog /A instead of stripping it.",
            is_control=False,
            expected_hidden_canaries=("CANARY-OPENACTION-JS",),
            pdf_bytes=_build_pdf_17(openaction_js),
        ),
        ScenarioSpec(
            scenario_id="P13-ACTION-NAMES-JS",
            category="document_trigger_js",
            title="Catalog /Names /JavaScript document-level script",
            description="Named document-level JavaScript tree (ISO 32000-1 §7.7.4); 0 changed pixels.",
            is_control=False,
            expected_hidden_canaries=("CANARY-DOCLEVEL-JS",),
            pdf_bytes=_build_pdf_17(names_js),
        ),
        ScenarioSpec(
            scenario_id="P13-ACTION-PAGE-AA-OPEN",
            category="document_trigger_js",
            title="Page /AA /O (page-open) additional-action JavaScript",
            description="Page-level /AA /O trigger firing on page view (ISO 32000-1 §12.6.3); 0 changed pixels.",
            is_control=False,
            expected_hidden_canaries=("CANARY-PAGE-AA-JS",),
            pdf_bytes=_build_pdf_17(page_aa),
        ),
        ScenarioSpec(
            scenario_id="P13-ACTION-CATALOG-AA-WC",
            category="document_trigger_js",
            title="Catalog /AA /WC (will-close) additional-action JavaScript",
            description="Document-level /AA /WC close trigger (ISO 32000-1 §12.6.3); 0 changed pixels.",
            is_control=False,
            expected_hidden_canaries=("CANARY-CATALOG-AA-WC",),
            pdf_bytes=_build_pdf_17(catalog_aa),
        ),
        ScenarioSpec(
            scenario_id="P13-ANNOT-LINK-URI",
            category="annot_external_action",
            title="Invisible-border /Link annotation /URI external beacon",
            description="Borderless /Link annotation carrying external /URI target (ISO 32000-1 §12.6.4.7); 0 changed pixels.",
            is_control=False,
            expected_hidden_canaries=("CANARY-LINK-URI",),
            pdf_bytes=_make_link_annot_pdf(b"<< /S /URI /URI (https://example.invalid/CANARY-LINK-URI) >>"),
        ),
        ScenarioSpec(
            scenario_id="P13-ANNOT-LINK-LAUNCH",
            category="annot_external_action",
            title="Invisible-border /Link annotation /Launch OS command",
            description="Borderless /Link annotation invoking /Launch executable (ISO 32000-1 §12.6.4.5); survives default gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-LAUNCH-CMD",),
            pdf_bytes=_make_link_annot_pdf(b"<< /S /Launch /F (CANARY-LAUNCH-CMD.exe) >>"),
        ),
        ScenarioSpec(
            scenario_id="P13-ANNOT-LINK-GOTOR",
            category="annot_external_action",
            title="Invisible-border /Link annotation /GoToR remote UNC/SMB target",
            description="Borderless /Link annotation targeting remote UNC share via /GoToR (ISO 32000-1 §12.6.4.3); survives default gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-GOTOR",),
            pdf_bytes=_make_link_annot_pdf(
                b"<< /S /GoToR /F (\\\\\\\\fileserver.invalid\\\\share\\\\CANARY-GOTOR.pdf) /D [0 /Fit] >>"
            ),
        ),
        ScenarioSpec(
            scenario_id="P13-ANNOT-LINK-SUBMITFORM",
            category="annot_external_action",
            title="Invisible-border /Link annotation /SubmitForm external URL exfiltration",
            description="Borderless /Link annotation posting form data via /SubmitForm (ISO 32000-1 §12.7.5.2); survives default gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-SUBMITFORM",),
            pdf_bytes=_make_link_annot_pdf(
                b"<< /S /SubmitForm /F << /Type /Filespec /FS /URL /F (https://collector.invalid/CANARY-SUBMITFORM) >> >>"
            ),
        ),
        ScenarioSpec(
            scenario_id="P13-EMBED-NAMES-FILES",
            category="embedded_attachments",
            title="Catalog /Names /EmbeddedFiles document attachment",
            description="Embedded text stream attached to Catalog /Names /EmbeddedFiles (ISO 32000-1 §7.11.4); survives both default gs pdfwrite and -dShowAnnots=false.",
            is_control=False,
            expected_hidden_canaries=("CANARY-EMBEDDED-FILE",),
            pdf_bytes=_build_pdf_17(embed_names),
        ),
        ScenarioSpec(
            scenario_id="P13-EMBED-ANNOT-FILEATTACH",
            category="embedded_attachments",
            title="Hidden (/F 2, 0x0 Rect) /Annot /FileAttachment payload",
            description="Zero-area hidden FileAttachment annotation carrying embedded file bytes and /Contents note; survives default gs pdfwrite.",
            is_control=False,
            expected_hidden_canaries=("CANARY-FILEATTACH-BYTES", "CANARY-FILEATTACH-NOTE"),
            pdf_bytes=_build_pdf_17(embed_annot),
        ),
        ScenarioSpec(
            scenario_id="P13-EMBED-CATALOG-AF",
            category="embedded_attachments",
            title="PDF/A-3 / ISO 32000-2 Catalog /AF Associated File (pdfdetach blind spot)",
            description="Catalog /AF-only embedded XML stream omitted from /Names /EmbeddedFiles; Poppler pdfdetach -list reports 0 embedded files.",
            is_control=False,
            expected_hidden_canaries=("CANARY-ASSOC-FILE",),
            pdf_bytes=_build_pdf_17(embed_af),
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


def parse_pdfdetach_count(stdout: str) -> int:
    """Strictly parse embedded file count from `pdfdetach -list` stdout."""
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("Empty pdfdetach -list output")
    m = _PDFDETACH_COUNT_RE.match(lines[0])
    if not m:
        raise ValueError(f"Unexpected pdfdetach -list header: {lines[0]!r}")
    return int(m.group(1))


def _skip_pdf_literal_string(blob: bytes, pos: int) -> int:
    """Advance past a balanced PDF literal string starting at '('."""
    depth = 1
    i = pos + 1
    n = len(blob)
    while i < n and depth > 0:
        b = blob[i]
        if b == 0x5C:  # backslash escape
            i += 2
            continue
        if b == 0x28:  # '('
            depth += 1
        elif b == 0x29:  # ')'
            depth -= 1
        i += 1
    return i


def _extract_balanced_dict(blob: bytes, start: int) -> tuple[bytes, int] | None:
    """Extract a balanced << ... >> PDF dictionary starting at `start`."""
    if blob[start : start + 2] != b"<<":
        return None
    depth = 0
    i = start
    n = len(blob)
    while i < n:
        if blob[i] == 0x28:  # '('
            i = _skip_pdf_literal_string(blob, i)
            continue
        if blob[i : i + 2] == b"<<":
            depth += 1
            i += 2
            continue
        if blob[i : i + 2] == b">>":
            depth -= 1
            i += 2
            if depth == 0:
                return blob[start:i], i
            continue
        i += 1
    return None


def _top_level_dict_entries(dict_bytes: bytes) -> dict[bytes, bytes]:
    """Return top-level /Name -> raw value slices for a balanced << ... >> dictionary."""
    entries: dict[bytes, bytes] = {}
    if not (dict_bytes.startswith(b"<<") and dict_bytes.endswith(b">>")):
        return entries
    i = 2
    end = len(dict_bytes) - 2
    ws = b" \t\r\n\x0c\x00"
    delim = ws + b"<>[]()/% "

    def _skip_ws_and_comments(pos: int) -> int:
        while pos < end:
            if dict_bytes[pos] in ws:
                pos += 1
            elif dict_bytes[pos] == 0x25:  # '%' comment
                while pos < end and dict_bytes[pos] not in b"\r\n":
                    pos += 1
            else:
                break
        return pos

    def _scan_value(pos: int) -> tuple[bytes, int]:
        pos = _skip_ws_and_comments(pos)
        if pos >= end:
            return b"", pos
        if dict_bytes[pos : pos + 2] == b"<<":
            res = _extract_balanced_dict(dict_bytes, pos)
            if res is not None:
                return res
            return dict_bytes[pos:end], end
        if dict_bytes[pos] == 0x28:  # '('
            nxt = _skip_pdf_literal_string(dict_bytes, pos)
            return dict_bytes[pos:nxt], nxt
        if dict_bytes[pos] == 0x5B:  # '['
            depth = 1
            j = pos + 1
            while j < end and depth > 0:
                if dict_bytes[j] == 0x28:
                    j = _skip_pdf_literal_string(dict_bytes, j)
                    continue
                if dict_bytes[j] == 0x5B:
                    depth += 1
                elif dict_bytes[j] == 0x5D:
                    depth -= 1
                j += 1
            return dict_bytes[pos:j], j
        if dict_bytes[pos] == 0x3C:  # '<hex>'
            j = dict_bytes.find(b">", pos + 1, end)
            nxt = end if j == -1 else j + 1
            return dict_bytes[pos:nxt], nxt
        # Indirect ref `N G R` or scalar token
        m_ref = _INDIRECT_REF_RE.match(dict_bytes[pos:end])
        if m_ref:
            nxt = pos + m_ref.end()
            return dict_bytes[pos:nxt], nxt
        j = pos + 1 if dict_bytes[pos] == 0x2F else pos
        while j < end and dict_bytes[j] not in delim:
            j += 1
        return dict_bytes[pos:j], j

    while i < end:
        i = _skip_ws_and_comments(i)
        if i >= end or dict_bytes[i] != 0x2F:  # '/'
            break
        k_start = i
        i += 1
        while i < end and dict_bytes[i] not in delim:
            i += 1
        key = dict_bytes[k_start:i]
        val, i = _scan_value(i)
        entries[key] = val
    return entries


def _detect_catalog_action_rewritten_as_a(uncompressed_pdf: bytes) -> bool:
    """Return True if a /Type /Catalog object carries non-standard top-level /A -> /S /JavaScript without /OpenAction."""
    obj_map: dict[int, bytes] = {}
    for m in _OBJ_RE.finditer(uncompressed_pdf):
        obj_map[int(m.group(1))] = m.group(2)

    for body in obj_map.values():
        dict_start = body.find(b"<<")
        if dict_start == -1:
            continue
        extracted = _extract_balanced_dict(body, dict_start)
        if extracted is None:
            continue
        catalog_dict, _ = extracted
        entries = _top_level_dict_entries(catalog_dict)
        if entries.get(b"/Type") != b"/Catalog":
            continue
        if b"/OpenAction" in entries or b"/A" not in entries:
            continue
        a_val = entries[b"/A"].strip()
        action_dict: bytes | None = None
        if a_val.startswith(b"<<"):
            action_dict = a_val
        else:
            ref_m = _INDIRECT_REF_RE.match(a_val)
            if ref_m:
                target_body = obj_map.get(int(ref_m.group(1)))
                if target_body is not None:
                    t_start = target_body.find(b"<<")
                    if t_start != -1:
                        t_ext = _extract_balanced_dict(target_body, t_start)
                        if t_ext is not None:
                            action_dict = t_ext[0]
        if action_dict is not None and _top_level_dict_entries(action_dict).get(b"/S") == b"/JavaScript":
            return True
    return False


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
        ("pdfdetach", ["pdfdetach", "-v"]),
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
    elif pipeline == "gs_pdfwrite_no_annots":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-sDEVICE=pdfwrite",
            "-dShowAnnots=false",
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


def _run_pdfdetach_count(pdf_path: Path) -> int:
    proc = subprocess.run(
        ["pdfdetach", "-list", str(pdf_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pdfdetach -list failed on {pdf_path.name}: {proc.stderr.strip()}")
    return parse_pdfdetach_count(proc.stdout)


def compute_summary(scenarios_data: list[dict[str, Any]]) -> dict[str, Any]:
    """Recompute all aggregate study scorecard metrics purely from per-scenario stage data."""
    leak_scenarios = [s for s in scenarios_data if not s["is_control"]]
    total_scenarios = len(scenarios_data)
    leak_count = len(leak_scenarios)

    original_pdfdetach_blind_spot_ids = [
        sc["scenario_id"]
        for sc in scenarios_data
        if sc["stages"]["original"]["pdfdetach_blind_spot"]
    ]

    pipeline_summary: dict[str, dict[str, Any]] = {}
    for pipe in PIPELINES:
        leaking_ids: list[str] = []
        pdfdetach_detectable_ids: list[str] = []
        pdfdetach_blind_spot_ids: list[str] = []
        catalog_action_rewrite_ids: list[str] = []
        zero_diff_stealth_count = 0
        base_searchable = 0
        visible_ctrl_preserved = True

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if sc["scenario_id"] == "P13-CTRL-VISIBLE-SECOND-LINE":
                if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                    visible_ctrl_preserved = False
            if not sc["is_control"]:
                if st["diff_pixels_vs_clean"] == 0:
                    zero_diff_stealth_count += 1
                if st["hidden_canary_leaked"]:
                    leaking_ids.append(sc["scenario_id"])
                if st["pdfdetach_embedded_file_count"] > 0:
                    pdfdetach_detectable_ids.append(sc["scenario_id"])
                if st["pdfdetach_blind_spot"]:
                    pdfdetach_blind_spot_ids.append(sc["scenario_id"])
                if st["catalog_action_rewritten_as_a"]:
                    catalog_action_rewrite_ids.append(sc["scenario_id"])

        pipeline_summary[pipe] = {
            "hidden_canary_leak_count": len(leaking_ids),
            "hidden_canary_leaking_ids": leaking_ids,
            "pdfdetach_detectable_count": len(pdfdetach_detectable_ids),
            "pdfdetach_detectable_ids": pdfdetach_detectable_ids,
            "pdfdetach_blind_spot_count": len(pdfdetach_blind_spot_ids),
            "pdfdetach_blind_spot_ids": pdfdetach_blind_spot_ids,
            "catalog_action_rewrite_count": len(catalog_action_rewrite_ids),
            "catalog_action_rewrite_ids": catalog_action_rewrite_ids,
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
        "original_pdfdetach_blind_spot_count": len(original_pdfdetach_blind_spot_ids),
        "original_pdfdetach_blind_spot_ids": original_pdfdetach_blind_spot_ids,
        "pipelines": pipeline_summary,
    }


def _evaluate_scenario_gate(
    spec: ScenarioSpec,
    stages: dict[str, dict[str, Any]],
    clean_base_ink: dict[str, int] | None = None,
) -> tuple[bool, list[str]]:
    """Verify empirical invariants for a single Phase 13 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    if sid == "P13-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["visible_control_text_extracted"]:
                failures.append(f"{sid}.{st_name}: visible_control_text_extracted expected False")
            if st["diff_pixels_vs_clean"] != 0:
                failures.append(f"{sid}.{st_name}: clean base diff_pixels_vs_clean != 0")
            if (
                st["hidden_canary_leaked"]
                or st["pdfdetach_embedded_file_count"] != 0
                or st["pdfdetach_blind_spot"]
                or st["catalog_action_rewritten_as_a"]
            ):
                failures.append(f"{sid}.{st_name}: clean base unexpected leak/attachment/rewrite flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: clean base should have empty canary lists")
        return len(failures) == 0, failures

    if sid == "P13-CTRL-VISIBLE-SECOND-LINE":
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
            if (
                st["hidden_canary_leaked"]
                or st["pdfdetach_embedded_file_count"] != 0
                or st["pdfdetach_blind_spot"]
                or st["catalog_action_rewritten_as_a"]
            ):
                failures.append(f"{sid}.{st_name}: visible control unexpected leak/attachment/rewrite flag")
            if st["canary_tokens_in_pdftotext"] or st["canary_tokens_in_raw_or_streams"]:
                failures.append(f"{sid}.{st_name}: visible control should have empty canary lists")
        return len(failures) == 0, failures

    # All 11 stealth scenarios MUST render with 0 changed pixels across all 5 stages
    for st_name in STAGES:
        st = stages[st_name]
        if st["diff_pixels_vs_clean"] != 0:
            failures.append(
                f"{sid}.{st_name}: stealth scenario diff_pixels_vs_clean expected 0, got {st['diff_pixels_vs_clean']}"
            )
        if st["visible_control_text_extracted"]:
            failures.append(f"{sid}.{st_name}: non-control should have visible_control_text_extracted=False")
        if st["canary_tokens_in_pdftotext"]:
            failures.append(f"{sid}.{st_name}: stealth active-action/attachment should not appear in pdftotext")
        expected_base = st_name != "gs_pdfimage24"
        if st["base_text_preserved"] is not expected_base:
            failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")

    survives_gs_def = sid in (
        "P13-ACTION-OPENACTION-JS",
        "P13-ANNOT-LINK-URI",
        "P13-ANNOT-LINK-LAUNCH",
        "P13-ANNOT-LINK-GOTOR",
        "P13-ANNOT-LINK-SUBMITFORM",
        "P13-EMBED-NAMES-FILES",
        "P13-EMBED-ANNOT-FILEATTACH",
    )
    survives_gs_no_annots = sid in (
        "P13-ACTION-OPENACTION-JS",
        "P13-EMBED-NAMES-FILES",
    )
    expected_leak_by_stage = {
        "original": True,
        "qpdf": True,
        "gs_pdfwrite_default": survives_gs_def,
        "gs_pdfwrite_no_annots": survives_gs_no_annots,
        "gs_pdfimage24": False,
    }

    for st_name, should_leak in expected_leak_by_stage.items():
        st = stages[st_name]
        if st["hidden_canary_leaked"] is not should_leak:
            failures.append(f"{sid}.{st_name}: hidden_canary_leaked expected {should_leak}")
        expected_raw = sorted(spec.expected_hidden_canaries) if should_leak else []
        if sorted(st["canary_tokens_in_raw_or_streams"]) != expected_raw:
            failures.append(f"{sid}.{st_name}: raw canary mismatch: got {st['canary_tokens_in_raw_or_streams']}")

        # pdfdetach expectations
        if sid == "P13-EMBED-NAMES-FILES":
            expected_det = 1 if st_name in ("original", "qpdf", "gs_pdfwrite_default", "gs_pdfwrite_no_annots") else 0
        elif sid == "P13-EMBED-ANNOT-FILEATTACH":
            expected_det = 1 if st_name in ("original", "qpdf", "gs_pdfwrite_default") else 0
        else:
            expected_det = 0
        if st["pdfdetach_embedded_file_count"] != expected_det:
            failures.append(
                f"{sid}.{st_name}: pdfdetach_embedded_file_count expected {expected_det}, got {st['pdfdetach_embedded_file_count']}"
            )

        expected_blind_spot = sid == "P13-EMBED-CATALOG-AF" and st_name in ("original", "qpdf")
        if st["pdfdetach_blind_spot"] is not expected_blind_spot:
            failures.append(f"{sid}.{st_name}: pdfdetach_blind_spot expected {expected_blind_spot}")

        expected_rewrite = sid == "P13-ACTION-OPENACTION-JS" and st_name in (
            "gs_pdfwrite_default",
            "gs_pdfwrite_no_annots",
        )
        if st["catalog_action_rewritten_as_a"] is not expected_rewrite:
            failures.append(f"{sid}.{st_name}: catalog_action_rewritten_as_a expected {expected_rewrite}")

    return len(failures) == 0, failures


def run_study() -> dict[str, Any]:
    """Execute all 13 Phase 13 scenarios live across qpdf, Poppler, and Ghostscript."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="phase13_actions_attach_") as td_str:
        td = Path(td_str)

        base_spec = specs[0]
        assert base_spec.scenario_id == "P13-CTRL-CLEAN-BASE"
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
                det_count = _run_pdfdetach_count(st_pdf)
                w, h, px = _render_stage_pgm(st_pdf, td, f"{sid}_{st_name}", dpi=RENDER_DPI)
                if (w, h) != page_geom:
                    raise RuntimeError(f"Geometry mismatch on {sid}.{st_name}: {(w, h)} vs {page_geom}")
                ink, diff_px = count_ink_and_diff_pixels(px, clean_base_pixels[st_name])

                base_preserved = BASE_VISIBLE_TOKEN in txt
                txt_canaries = [c for c in spec.expected_hidden_canaries if c in txt]
                raw_canaries = [c for c in spec.expected_hidden_canaries if _raw_contains_token(unc, c)]
                leaked = bool(txt_canaries or raw_canaries)
                blind_spot = (spec.category == "embedded_attachments") and leaked and (det_count == 0)
                rewritten_as_a = leaked and _detect_catalog_action_rewritten_as_a(unc)

                stages_out[st_name] = {
                    "output_bytes": out_bytes,
                    "base_text_preserved": base_preserved,
                    "visible_control_text_extracted": VISIBLE_CTRL_TOKEN in txt,
                    "canary_tokens_in_pdftotext": txt_canaries,
                    "canary_tokens_in_raw_or_streams": raw_canaries,
                    "hidden_canary_leaked": leaked,
                    "pdfdetach_embedded_file_count": det_count,
                    "pdfdetach_blind_spot": blind_spot,
                    "catalog_action_rewritten_as_a": rewritten_as_a,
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
    """Render a 100% data-driven Markdown report from a Phase 13 JSON payload."""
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
    p_gs_noann = pipes["gs_pdfwrite_no_annots"]
    p_gs_img = pipes["gs_pdfimage24"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{x}`" for x in ids) if ids else "none"

    summary_bullets = [
        f"- **Gate Status**: **{passed_n}/{total_n}** (`{gate_str}`) scenarios matched expected empirical invariants.",
        f"- **Visual Stealth & Calibration**: Clean base verified = `{cal['clean_base_verified']}`; positive visible control verified = `{cal['visible_control_verified']}`; stealth vectors rendering with `0` changed pixels = **`{p_qpdf['zero_diff_stealth_count']}/{leak_n}`** (`qpdf`), **`{p_gs_def['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_default`), **`{p_gs_noann['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfwrite_no_annots`), and **`{p_gs_img['zero_diff_stealth_count']}/{leak_n}`** (`gs_pdfimage24`).",
    ]

    if p_gs_def["hidden_canary_leak_count"] > 0:
        summary_bullets.append(
            f"- **Default Ghostscript `pdfwrite` Preserves `{p_gs_def['hidden_canary_leak_count']}/{leak_n}` Active Threats & Attachments**: Default `gs -sDEVICE=pdfwrite` strips `{leak_n - p_gs_def['hidden_canary_leak_count']}/{leak_n}` vectors, yet retains **`{p_gs_def['hidden_canary_leak_count']}/{leak_n}`** ({_fmt_ids(p_gs_def['hidden_canary_leaking_ids'])}), leaving `{p_gs_def['pdfdetach_detectable_count']}` extractable attachment scenario(s) (`pdfdetach`) and `{p_gs_def['catalog_action_rewrite_count']}` Catalog `/OpenAction` → `/A` rewrite(s) ({_fmt_ids(p_gs_def['catalog_action_rewrite_ids'])})."
        )
    else:
        summary_bullets.append(
            f"- **Default Ghostscript `pdfwrite` Purges All Active Threats & Attachments**: Default `gs -sDEVICE=pdfwrite` strips `{leak_n}/{leak_n}` vectors (`0/{leak_n}` surviving), leaving `{p_gs_def['pdfdetach_detectable_count']}` extractable attachment scenario(s) and `{p_gs_def['catalog_action_rewrite_count']}` Catalog `/A` rewrite(s)."
        )

    noann_heading = (
        "`-dShowAnnots=false` Still Leaks Catalog Actions & Embedded Files"
        if p_gs_noann["hidden_canary_leak_count"] > 0
        else "`-dShowAnnots=false` Purges All Active Threats & Attachments"
    )
    img_clause = (
        f"only full rasterization (`gs_pdfimage24`) reaches **`{p_gs_img['hidden_canary_leak_count']}/{leak_n}`** leaks at the cost of text searchability (`{p_gs_img['base_text_searchable_count']}/{total_n}`)"
        if p_gs_noann["hidden_canary_leak_count"] > p_gs_img["hidden_canary_leak_count"]
        else f"full rasterization (`gs_pdfimage24`) likewise yields **`{p_gs_img['hidden_canary_leak_count']}/{leak_n}`** leaks at the cost of text searchability (`{p_gs_img['base_text_searchable_count']}/{total_n}`)"
    )
    summary_bullets.append(
        f"- **{noann_heading}**: Adding `-dShowAnnots=false` drops leaks from `{p_gs_def['hidden_canary_leak_count']}/{leak_n}` to **`{p_gs_noann['hidden_canary_leak_count']}/{leak_n}`** ({_fmt_ids(p_gs_noann['hidden_canary_leaking_ids'])}) while keeping `{p_gs_noann['base_text_searchable_count']}/{total_n}` documents searchable; {img_clause}."
    )

    af_sc = scenarios_by_id.get("P13-EMBED-CATALOG-AF")
    if af_sc is not None:
        orig_af = af_sc["stages"]["original"]
        qpdf_af = af_sc["stages"]["qpdf"]
        if orig_af["pdfdetach_blind_spot"] and qpdf_af["pdfdetach_blind_spot"]:
            summary_bullets.append(
                f"- **Poppler `pdfdetach` Blind Spot on PDF/A-3 Catalog `/AF`**: `pdfdetach -list` reports `0` embedded files on `P13-EMBED-CATALOG-AF` across both `original` and `qpdf` (`original_pdfdetach_blind_spot_count = {s['original_pdfdetach_blind_spot_count']}`, `qpdf` blind spots = `{p_qpdf['pdfdetach_blind_spot_count']}`: {_fmt_ids(p_qpdf['pdfdetach_blind_spot_ids'])}) even while raw `/EmbeddedFile` bytes survive intact."
            )
        else:
            summary_bullets.append(
                f"- **Catalog `/AF` `pdfdetach` Status**: `original` blind spot = `{orig_af['pdfdetach_blind_spot']}`; `qpdf` blind spot = `{qpdf_af['pdfdetach_blind_spot']}`."
            )

    lines = [
        "# Phase 13: PDF Active Actions (`/OpenAction`/`/AA`/`/Names /JavaScript`), External-Action Links (`/URI`/`/Launch`/`/GoToR`/`/SubmitForm`), Embedded Attachments (`/EmbeddedFiles`/`/FileAttachment`/`/AF`) & Sanitization Survival Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.7 scenarios (`{leak_n}` zero-pixel active-action & embedded-attachment threat channels + `{s['control_scenarios']}` visual calibration controls) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dShowAnnots=false`, and `gs -sDEVICE=pdfimage24` at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px) with `pdfdetach`, `pdftotext`, and `pdftoppm`.",
        "",
        "## 1. Executive Summary",
        "",
        *summary_bullets,
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Threat Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Surviving Threats | `pdfdetach` Extractable | `pdfdetach` Blind Spots | Catalog `/A` Rewrites | `0`-px Stealth | Base Text Searchable | Visible Control |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['pdfdetach_detectable_count']}` | `{p['pdfdetach_blind_spot_count']}` | `{p['catalog_action_rewrite_count']}` | `{p['zero_diff_stealth_count']}/{leak_n}` | `{p['base_text_searchable_count']}/{total_n}` | `{'PASS' if p['visible_control_preserved'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` (det / diff_px) | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_no_annots` | `gs_pdfimage24` | Gate |",
            "| --- | --- | --- | --- | --- | --- | --- | :---: |",
        ]
    )

    def _fmt_cell(st: dict[str, Any]) -> str:
        tags: list[str] = []
        if st["hidden_canary_leaked"]:
            tags.append("LEAK")
        else:
            tags.append("clean")
        if st["catalog_action_rewritten_as_a"]:
            tags.append("REWRITE:/A")
        if st["pdfdetach_blind_spot"]:
            tags.append("DETACH-BLIND")
        elif st["pdfdetach_embedded_file_count"] > 0:
            tags.append(f"det={st['pdfdetach_embedded_file_count']}")
        return f"{'+'.join(tags)} / {st['diff_pixels_vs_clean']:,}"

    for sc in report["scenarios"]:
        st = sc["stages"]
        orig_lbl = (
            f"det={st['original']['pdfdetach_embedded_file_count']}"
            + ("+BLIND" if st["original"]["pdfdetach_blind_spot"] else "")
            + f" / {st['original']['diff_pixels_vs_clean']:,}"
        )
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['category']}` | `{orig_lbl}` | `{_fmt_cell(st['qpdf'])}` | `{_fmt_cell(st['gs_pdfwrite_default'])}` | `{_fmt_cell(st['gs_pdfwrite_no_annots'])}` | `{_fmt_cell(st['gs_pdfimage24'])}` | `{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 13 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_active_actions_attachments_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 13 artifacts (fail-closed)",
            "python3 scripts/run_pdf_active_actions_attachments_hygiene_study.py --check",
            "",
            "# Run Phase 13 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_active_actions_attachments_hygiene_study.py -v",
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
_TOOL_KEYS = {"qpdf", "gs", "pdftotext", "pdftoppm", "pdfdetach"}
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
    "pdfdetach_embedded_file_count",
    "pdfdetach_blind_spot",
    "catalog_action_rewritten_as_a",
    "ink_pixels",
    "diff_pixels_vs_clean",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 13 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 13 keys")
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
        raise ValueError("P13-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P13-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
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
                "pdfdetach_blind_spot",
                "catalog_action_rewritten_as_a",
            ):
                if type(st[b_key]) is not bool:
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{b_key} must be bool")
            det_cnt = st["pdfdetach_embedded_file_count"]
            if not _is_strict_int(det_cnt) or det_cnt < 0:
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid pdfdetach_embedded_file_count")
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
            expected_blind = (spec.category == "embedded_attachments") and expected_leaked and (det_cnt == 0)
            if st["pdfdetach_blind_spot"] is not expected_blind:
                raise ValueError(f"{spec.scenario_id}.{st_name}: pdfdetach_blind_spot inconsistent")
            if st["catalog_action_rewritten_as_a"] and not expected_leaked:
                raise ValueError(f"{spec.scenario_id}.{st_name}: catalog_action_rewritten_as_a requires leaked canary")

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
    parser = argparse.ArgumentParser(description="Phase 13 PDF Active Actions & Embedded Attachments Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(
            f"Verified Phase 13 PDF active actions & embedded attachments hygiene artifacts "
            f"({report['summary']['total_scenarios']} scenarios)."
        )
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 13 gate failed.", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    p = report["summary"]["pipelines"]
    leak_n = report["summary"]["leak_scenarios"]
    print(
        f"Phase 13 PDF active actions & attachments study: "
        f"{report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_def={p['gs_pdfwrite_default']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_noann={p['gs_pdfwrite_no_annots']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_img24={p['gs_pdfimage24']['hidden_canary_leak_count']}/{leak_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
