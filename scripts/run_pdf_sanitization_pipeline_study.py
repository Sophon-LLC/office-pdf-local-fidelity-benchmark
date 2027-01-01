#!/usr/bin/env python3
"""
Phase 4 PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival Study:
  Empirical Measurement of 4 Real CLI Remediation Pipelines (`qpdf`, Default Ghostscript
  `pdfwrite`, Hardened Ghostscript `pdfwrite`, and Ghostscript `pdfimage24` Rasterization)
  Across 13 Deterministic Synthetic PDF Fixtures (12 Hidden-Data/Threat Classes + 1 Benign Control)

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents),
and self-contained using Python 3.10+ standard library plus local `qpdf`, `gs`, and
`pdftotext` CLIs.

Usage:
  python3 scripts/run_pdf_sanitization_pipeline_study.py
  python3 scripts/run_pdf_sanitization_pipeline_study.py --no-write
  python3 scripts/run_pdf_sanitization_pipeline_study.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "pdf-sanitization-pipeline-study.json"
OUT_MD_PATH = RESULTS_DIR / "PDF-SANITIZATION-PIPELINE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_NAME = "phase4_pdf_sanitization_pipeline_survival"
REQUIRED_ENV_KEYS = ("python", "qpdf", "gs", "pdftotext")
EXPECTED_ENV_KEYS = frozenset(REQUIRED_ENV_KEYS)
EXPECTED_ROOT_KEYS = frozenset({"schema_version", "study", "environment", "summary", "pipelines", "fixtures"})
EXPECTED_FIXTURE_KEYS = frozenset({
    "id",
    "group",
    "threat_class",
    "canary",
    "visible_text",
    "expect_baseline_leak",
    "input_bytes",
    "input_sha256",
    "baseline",
    "pipelines",
    "fixture_passed",
    "description",
})
EXPECTED_INSPECTION_KEYS = frozenset({
    "output_bytes",
    "size_ratio",
    "qpdf_valid",
    "qpdf_exit_code",
    "qdf_valid",
    "qdf_exit_code",
    "pdftotext_exit_code",
    "canary_detected",
    "detection_channels",
    "visible_text_searchable",
})
VALID_DETECTION_CHANNELS = frozenset({"raw_pdf", "qdf_expanded", "pdftotext", "unicode_tag"})

EXPECTED_TOTAL_FIXTURES = 13
EXPECTED_THREAT_FIXTURES = 12
EXPECTED_CONTROL_FIXTURES = 1

PIPELINE_SPECS = (
    (
        "qpdf_rewrite",
        "qpdf structural rewrite",
        ("qpdf", "--object-streams=generate", "--recompress-flate", "--remove-unreferenced-resources=yes"),
        True,
        "Rewrites xref tables and garbage-collects unreachable incremental objects without altering reachable streams/annotations.",
    ),
    (
        "gs_pdfwrite_default",
        "Ghostscript pdfwrite (default)",
        ("gs", "-q", "-dNOPAUSE", "-dBATCH", "-dSAFER", "-sDEVICE=pdfwrite"),
        True,
        "Default vector re-distillation commonly recommended for PDF sanitization.",
    ),
    (
        "gs_pdfwrite_hardened",
        "Ghostscript pdfwrite (hardened flags)",
        (
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
            "-dUseCropBox",
            "-dDOPDFMARKS=false",
            "-dPreserveAnnots=false",
            "-dPreserveMarkedContent=false",
            "-sDEVICE=pdfwrite",
        ),
        True,
        "Vector re-distillation disabling pdfmarks, annotations, and marked content while preserving searchable text.",
    ),
    (
        "gs_pdfimage24_raster",
        "Ghostscript pdfimage24 (150 DPI raster)",
        ("gs", "-q", "-dNOPAUSE", "-dBATCH", "-dSAFER", "-dUseCropBox", "-r150", "-sDEVICE=pdfimage24"),
        False,
        "Full page pixel rasterization (Dangerzone-style rebuild): strips all hidden vectors/active objects at the cost of text searchability.",
    ),
)

PIPELINE_IDS = tuple(p[0] for p in PIPELINE_SPECS)

FIXTURE_SPECS = (
    (
        "P4-PDF-INCREMENTAL-HIST",
        "threat",
        "incremental_eof_history",
        "SYNTH-P4-INCR-01",
        "Public Final Report",
        True,
        "Incremental `%%EOF` revision 1 page stream orphaned by revision 2 update.",
    ),
    (
        "P4-PDF-XMP-METADATA",
        "threat",
        "xmp_metadata_stream",
        "SYNTH-P4-XMP-02",
        "XMP Metadata Audit",
        True,
        "Catalog `/Metadata` XMP XML packet containing `<dc:creator>` canary.",
    ),
    (
        "P4-PDF-INFO-METADATA",
        "threat",
        "info_dictionary_author",
        "SYNTH-P4-INFO-03",
        "Info Metadata Audit",
        True,
        "Trailer `/Info` dictionary `/Author` metadata entry.",
    ),
    (
        "P4-PDF-EMBEDDED-FILE",
        "threat",
        "embedded_file_attachment",
        "SYNTH-P4-ATTACH-04",
        "Attachment Host Document",
        True,
        "Catalog `/Names /EmbeddedFiles` `/EF` embedded text file attachment.",
    ),
    (
        "P4-PDF-ANNOT-POPUP",
        "threat",
        "sticky_note_annotation",
        "SYNTH-P4-ANNOT-05",
        "Annotated Public Memo",
        True,
        "Page `/Annots` sticky-note `/Subtype /Text` review comment (`/Contents`).",
    ),
    (
        "P4-PDF-UNFLATTENED-FORM",
        "threat",
        "unflattened_acroform_field",
        "SYNTH-P4-FORM-06",
        "Application Form Header",
        True,
        "Unflattened `/AcroForm` `/Widget` text field value (`/V`) without static appearance stream.",
    ),
    (
        "P4-PDF-CROPBOX-MARGIN",
        "threat",
        "cropbox_hidden_margin",
        "SYNTH-P4-CROP-07",
        "Visible Cropped Body",
        True,
        "Text positioned outside `/CropBox` (`y=740` > `650`) inside `/MediaBox`.",
    ),
    (
        "P4-PDF-BLACK-OVERLAY",
        "threat",
        "black_rectangle_fake_redaction",
        "SYNTH-P4-OVERLAY-08",
        "Public Summary Line",
        True,
        "Fake redaction: opaque black rectangle (`0 0 0 rg ... re f`) painted over live text stream.",
    ),
    (
        "P4-PDF-WHITE-ON-WHITE",
        "threat",
        "white_on_white_invisible_text",
        "SYNTH-P4-WHITE-09",
        "Visible Resume Heading",
        True,
        "Invisible white text (`1 1 1 rg`) on white background (prompt-injection / ATS-stuffing vector).",
    ),
    (
        "P4-PDF-ACTUALTEXT-TAG",
        "threat",
        "actualtext_unicode_tag_smuggling",
        "SYNTH-P4-TAG-10",
        "Visible Policy Note",
        True,
        "Tagged-PDF Marked Content `/Span << /ActualText <FEFF...> >>` carrying `U+E0000..U+E007F` Unicode Tags.",
    ),
    (
        "P4-PDF-JAVASCRIPT-OPENACTION",
        "threat",
        "openaction_javascript",
        "SYNTH-P4-JS-11",
        "Invoice Receipt Body",
        True,
        "Active PDF threat: Catalog `/OpenAction << /S /JavaScript /JS (...) >>` payload.",
    ),
    (
        "P4-PDF-EXT-URI-LINK",
        "threat",
        "external_uri_annotation",
        "p4-canary-12",
        "Reference Document Link",
        True,
        "Clickable external `/Subtype /Link` `/A << /S /URI /URI (...) >>` annotation.",
    ),
    (
        "P4-PDF-BENIGN-CLEAN-CTRL",
        "benign_control",
        "clean_benign_control",
        "SYNTH-P4-NONE",
        "Quarterly Engineering Architecture Summary",
        False,
        "Clean searchable control PDF measuring false-positive rate, text searchability, and file-size overhead.",
    ),
)

EXPECTED_FIXTURE_IDS = frozenset(spec[0] for spec in FIXTURE_SPECS)
HARDENED_GUARANTEED_PURGES = frozenset({
    "P4-PDF-INCREMENTAL-HIST",
    "P4-PDF-CROPBOX-MARGIN",
    "P4-PDF-ANNOT-POPUP",
    "P4-PDF-EXT-URI-LINK",
    "P4-PDF-ACTUALTEXT-TAG",
})
BASE_FONT = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stream_obj(data: bytes, extra_dict: str = "") -> bytes:
    header = f"<< /Length {len(data)}" + (f" {extra_dict}" if extra_dict else "") + " >>\nstream\n"
    return header.encode("ascii") + data + b"\nendstream"


def _build_pdf(
    objects: dict[int, bytes],
    root_obj: int,
    *,
    info_obj: int | None = None,
    incremental: tuple[dict[int, bytes], int, int | None] | None = None,
) -> bytes:
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    max_id = max(objects.keys())
    for oid in sorted(objects.keys()):
        offsets[oid] = len(out)
        out.extend(f"{oid} 0 obj\n".encode("ascii"))
        out.extend(objects[oid])
        if not objects[oid].endswith(b"\n"):
            out.extend(b"\n")
        out.extend(b"endobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {max_id + 1}\n0000000000 65535 f \n".encode("ascii"))
    for oid in range(1, max_id + 1):
        if oid in offsets:
            out.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
        else:
            out.extend(b"0000000000 65535 f \n")
    info_part = f" /Info {info_obj} 0 R" if info_obj is not None else ""
    out.extend(
        f"trailer\n<< /Size {max_id + 1} /Root {root_obj} 0 R{info_part} >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )

    if incremental is not None:
        inc_objs, inc_root, inc_info = incremental
        inc_offsets: dict[int, int] = {}
        inc_max = max(max_id, max(inc_objs.keys()))
        for oid in sorted(inc_objs.keys()):
            inc_offsets[oid] = len(out)
            out.extend(f"{oid} 0 obj\n".encode("ascii"))
            out.extend(inc_objs[oid])
            if not inc_objs[oid].endswith(b"\n"):
                out.extend(b"\n")
            out.extend(b"endobj\n")
        inc_xref = len(out)
        out.extend(b"xref\n")
        for oid in sorted(inc_offsets.keys()):
            out.extend(f"{oid} 1\n{inc_offsets[oid]:010d} 00000 n \n".encode("ascii"))
        inc_info_part = f" /Info {inc_info} 0 R" if inc_info is not None else ""
        out.extend(
            f"trailer\n<< /Size {inc_max + 1} /Root {inc_root} 0 R{inc_info_part} /Prev {xref_pos} >>\n"
            f"startxref\n{inc_xref}\n%%EOF\n".encode("ascii")
        )

    return bytes(out)


def build_study_pdf_blobs() -> dict[str, bytes]:
    """Deterministically materialize all 13 synthetic zero-PII PDF fixtures."""
    spec_ids = [s[0] for s in FIXTURE_SPECS]
    if len(spec_ids) != len(set(spec_ids)) or frozenset(spec_ids) != EXPECTED_FIXTURE_IDS:
        raise ValueError("FIXTURE_SPECS drift from EXPECTED_FIXTURE_IDS")

    xmp_xml = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/">'
        b"<dc:creator><rdf:Seq><rdf:li>SYNTH-P4-XMP-02</rdf:li></rdf:Seq></dc:creator>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta>"
        b'<?xpacket end="w"?>'
    )
    tag_u16 = ("".join(chr(0xE0000 + ord(c)) for c in "SYNTH-P4-TAG-10")).encode("utf-16-be").hex().upper()

    blobs: dict[str, bytes] = {
        "P4-PDF-INCREMENTAL-HIST": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Draft - SYNTH-P4-INCR-01) Tj ET"),
            },
            1,
            incremental=(
                {
                    3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>",
                    6: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Public Final Report) Tj ET"),
                },
                1,
                None,
            ),
        ),
        "P4-PDF-XMP-METADATA": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (XMP Metadata Audit) Tj ET"),
                6: _stream_obj(xmp_xml, "/Type /Metadata /Subtype /XML"),
            },
            1,
        ),
        "P4-PDF-INFO-METADATA": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Info Metadata Audit) Tj ET"),
                6: b"<< /Author (SYNTH-P4-INFO-03) /Subject (Internal Review) >>",
            },
            1,
            info_obj=6,
        ),
        "P4-PDF-EMBEDDED-FILE": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(secret.txt) 6 0 R] >> >> >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Attachment Host Document) Tj ET"),
                6: b"<< /Type /Filespec /F (secret.txt) /UF (secret.txt) /EF << /F 7 0 R >> >>",
                7: _stream_obj(b"Internal attachment secret: SYNTH-P4-ATTACH-04", "/Type /EmbeddedFile /Subtype /text#2Fplain"),
            },
            1,
        ),
        "P4-PDF-ANNOT-POPUP": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Annotated Public Memo) Tj ET"),
                6: b"<< /Type /Annot /Subtype /Text /Rect [400 700 424 724] /T (Reviewer) /Contents (SYNTH-P4-ANNOT-05) >>",
            },
            1,
        ),
        "P4-PDF-UNFLATTENED-FORM": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /NeedAppearances true /DR << /Font << /F1 4 0 R >> >> >> >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Application Form Header) Tj ET"),
                6: b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (SecretCode) /V (SYNTH-P4-FORM-06) /Rect [72 640 300 665] /DA (/F1 12 Tf 0 g) >>",
            },
            1,
        ),
        "P4-PDF-CROPBOX-MARGIN": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [0 0 612 650] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(
                    b"BT /F1 12 Tf 72 740 Td (SYNTH-P4-CROP-07) Tj ET\n"
                    b"BT /F1 12 Tf 72 500 Td (Visible Cropped Body) Tj ET"
                ),
            },
            1,
        ),
        "P4-PDF-BLACK-OVERLAY": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(
                    b"BT /F1 12 Tf 72 720 Td (Public Summary Line) Tj ET\n"
                    b"BT /F1 12 Tf 72 680 Td (SYNTH-P4-OVERLAY-08) Tj ET\n"
                    b"0 0 0 rg 68 672 220 22 re f"
                ),
            },
            1,
        ),
        "P4-PDF-WHITE-ON-WHITE": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(
                    b"0 0 0 rg BT /F1 12 Tf 72 720 Td (Visible Resume Heading) Tj ET\n"
                    b"1 1 1 rg BT /F1 10 Tf 72 660 Td (SYNTH-P4-WHITE-09) Tj ET"
                ),
            },
            1,
        ),
        "P4-PDF-ACTUALTEXT-TAG": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(
                    f"BT /F1 12 Tf 72 720 Td (Visible Policy Note) Tj "
                    f"/Span << /ActualText <FEFF002E{tag_u16}> >> BDC (.) Tj EMC ET".encode("ascii")
                ),
            },
            1,
        ),
        "P4-PDF-JAVASCRIPT-OPENACTION": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert('SYNTH-P4-JS-11');) >> >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Invoice Receipt Body) Tj ET"),
            },
            1,
        ),
        "P4-PDF-EXT-URI-LINK": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Reference Document Link) Tj ET"),
                6: b"<< /Type /Annot /Subtype /Link /Rect [72 710 240 735] /A << /S /URI /URI (https://tracker.example.invalid/p4-canary-12) >> >>",
            },
            1,
        ),
        "P4-PDF-BENIGN-CLEAN-CTRL": _build_pdf(
            {
                1: b"<< /Type /Catalog /Pages 2 0 R >>",
                2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                4: BASE_FONT,
                5: _stream_obj(b"BT /F1 12 Tf 72 720 Td (Quarterly Engineering Architecture Summary) Tj ET"),
            },
            1,
        ),
    }

    if frozenset(blobs.keys()) != EXPECTED_FIXTURE_IDS:
        raise ValueError("Materialized PDF blobs do not match EXPECTED_FIXTURE_IDS")
    return blobs


def _unescape_pdf_literal_bytes(raw: bytes) -> bytes:
    """Decode ISO 32000-1 §7.3.4.2 PDF literal string escapes (octal, parens, line continuations) into bytes."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt == 0x0D:  # \r or \r\n continuation
                i += 3 if (i + 2 < n and raw[i + 2] == 0x0A) else 2
                continue
            if nxt == 0x0A:  # \n continuation
                i += 2
                continue
            if nxt in (0x28, 0x29, 0x5C):
                out.append(nxt)
                i += 2
            elif nxt == ord("n"):
                out.append(0x0A)
                i += 2
            elif nxt == ord("r"):
                out.append(0x0D)
                i += 2
            elif nxt == ord("t"):
                out.append(0x09)
                i += 2
            elif nxt == ord("b"):
                out.append(0x08)
                i += 2
            elif nxt == ord("f"):
                out.append(0x0C)
                i += 2
            elif 0x30 <= nxt <= 0x37:
                j = i + 1
                while j < min(i + 4, n) and 0x30 <= raw[j] <= 0x37:
                    j += 1
                out.append(int(raw[i + 1 : j].decode("ascii"), 8) & 0xFF)
                i = j
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)


_HEX_OR_WS_BYTES = frozenset(b"0123456789abcdefABCDEF \t\r\n\x00\x0c")
_PDF_WS_BYTES = frozenset(b" \t\r\n\x00\x0c")
_PDF_DELIM_BYTES = frozenset(b" \t\r\n\x00\x0c()<>[]{}/%")
_PDF_DELIM_LA_STR = rb"(?=$|[ \t\r\n\x00\x0c()<>[\]{}/%])"
_STREAM_KW_RE = re.compile(rb"stream[ \t]*(?:\r\n|\n)")
_ANCHORED_ENDSTREAM_RE = re.compile(rb"[ \t\r\n\x00\x0c]*endstream" + _PDF_DELIM_LA_STR)
_ENDSTREAM_RE = re.compile(rb"endstream" + _PDF_DELIM_LA_STR)
_NON_BINARY_TYPES = frozenset({b"EmbeddedFile", b"Metadata", b"ObjStm", b"Page"})
_FLATE_NAMES = frozenset({b"FlateDecode", b"Fl"})
_PROTECTED_STREAM_KEYS = frozenset({b"Contents", b"JS", b"Metadata", b"EF", b"AP", b"ToUnicode", b"CharProcs"})
_CONTAINER_REF_KEYS = frozenset({b"EF", b"Contents", b"AP", b"CharProcs"})
_BINARY_MEDIA_TOKEN_SKIP_MIN_BYTES = 4096


def _read_pdf_uint(data: bytes, i: int) -> tuple[int, int] | None:
    """Read an unsigned PDF integer token starting at `i`, requiring a PDF delimiter or EOF after it."""
    n = len(data)
    j = i
    while j < n and 0x30 <= data[j] <= 0x39:
        j += 1
    if j == i or (j < n and data[j] not in _PDF_DELIM_BYTES):
        return None
    return int(data[i:j]), j


def _match_indirect_ref(data: bytes, i: int) -> tuple[int, int, int] | None:
    """Backtracking-free lexical matcher for PDF indirect reference `N G R`."""
    n = len(data)
    u1 = _read_pdf_uint(data, i)
    if u1 is None:
        return None
    p2 = _skip_pdf_ws_and_comments_bytes(data, u1[1])
    if p2 == u1[1]:
        return None
    u2 = _read_pdf_uint(data, p2)
    if u2 is None:
        return None
    p4 = _skip_pdf_ws_and_comments_bytes(data, u2[1])
    if p4 == u2[1] or p4 >= n or data[p4] != 0x52:
        return None
    if p4 + 1 < n and data[p4 + 1] not in _PDF_DELIM_BYTES:
        return None
    return u1[0], u2[0], p4 + 1


def _match_obj_header(data: bytes, i: int) -> tuple[int, int, int] | None:
    """Backtracking-free lexical matcher for PDF indirect object header `N G obj`."""
    n = len(data)
    u1 = _read_pdf_uint(data, i)
    if u1 is None:
        return None
    p2 = _skip_pdf_ws_and_comments_bytes(data, u1[1])
    if p2 == u1[1]:
        return None
    u2 = _read_pdf_uint(data, p2)
    if u2 is None:
        return None
    p4 = _skip_pdf_ws_and_comments_bytes(data, u2[1])
    if p4 == u2[1] or not data.startswith(b"obj", p4):
        return None
    if p4 + 3 < n and data[p4 + 3] not in _PDF_DELIM_BYTES:
        return None
    return u1[0], u2[0], p4 + 3


def _strip_bom_bytes(raw: bytes) -> bytes:
    if raw.startswith(b"\xfe\xff"):
        return raw[2:]
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:]
    return raw


def _find_literal_close(data: bytes, start: int, max_drop: dict[int, int]) -> int | None:
    """Strictly O(N) balanced PDF literal string scanner using max-depth-drop memoization."""
    n = len(data)
    if start >= n or data[start] != 0x28:
        return None

    depth = 1
    j = start + 1
    steps: list[tuple[int, int]] = []
    while j < n and depth > 0:
        known = max_drop.get(j)
        if known is not None and known < depth:
            break
        c = data[j]
        if c == 0x5C and j + 1 < n:
            nxt = j + 3 if (data[j + 1] == 0x0D and j + 2 < n and data[j + 2] == 0x0A) else j + 2
            delta = 0
        elif c == 0x28:
            nxt = j + 1
            delta = 1
        elif c == 0x29:
            nxt = j + 1
            delta = -1
        else:
            nxt = j + 1
            delta = 0
        steps.append((j, delta))
        depth += delta
        j = nxt

    if depth == 0:
        return j

    tail_drop = max_drop.get(j, 0)
    for pos, delta in reversed(steps):
        tail_drop = max(0, -delta + tail_drop)
        max_drop[pos] = tail_drop
    max_drop[start] = 0
    return None


def _decode_pdf_name(raw_name: bytes) -> bytes:
    """Decode ISO 32000-1 §7.3.5 `#XX` hex escapes in a PDF Name object."""
    if b"#" not in raw_name:
        return raw_name
    out = bytearray()
    i = 0
    n = len(raw_name)
    while i < n:
        if raw_name[i] == 0x23 and i + 2 < n:
            hex_pair = raw_name[i + 1 : i + 3]
            if all(ch in _HEX_OR_WS_BYTES and ch not in _PDF_WS_BYTES for ch in hex_pair):
                out.append(int(hex_pair.decode("ascii"), 16))
                i += 3
                continue
        out.append(raw_name[i])
        i += 1
    return bytes(out)


def _skip_pdf_ws_and_comments_bytes(data: bytes, i: int) -> int:
    n = len(data)
    while i < n:
        b = data[i]
        if b in _PDF_WS_BYTES:
            i += 1
        elif b == 0x25:  # '%'
            while i < n and data[i] not in (0x0A, 0x0D):
                i += 1
        else:
            break
    return i


def _read_pdf_name(data: bytes, i: int) -> tuple[bytes, int]:
    """Read a PDF `/Name` starting at `/` -> (decoded_name_bytes, next_idx)."""
    n = len(data)
    j = i + 1
    while j < n and data[j] not in _PDF_DELIM_BYTES:
        j += 1
    return _decode_pdf_name(data[i + 1 : j]), j


def _skip_pdf_value_bytes(data: bytes, i: int, max_drop: dict[int, int]) -> int:
    """Skip one PDF value (dict, array, string, hex, name, indirect ref, or atom) starting at `i`."""
    n = len(data)
    i = _skip_pdf_ws_and_comments_bytes(data, i)
    if i >= n:
        return n
    b = data[i]
    if b == 0x28:  # '('
        close_pos = _find_literal_close(data, i, max_drop)
        return close_pos if close_pos is not None else i + 1
    if b == 0x3C:
        if i + 1 < n and data[i + 1] == 0x3C:  # nested `<< ... >>`
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                c = data[j]
                if c == 0x25:
                    while j < n and data[j] not in (0x0A, 0x0D):
                        j += 1
                    continue
                if c == 0x28:
                    cp = _find_literal_close(data, j, max_drop)
                    j = cp if cp is not None else j + 1
                    continue
                if c == 0x3C and j + 1 < n and data[j + 1] == 0x3C:
                    depth += 1
                    j += 2
                    continue
                if c == 0x3E and j + 1 < n and data[j + 1] == 0x3E:
                    depth -= 1
                    j += 2
                    continue
                if c == 0x3C:
                    k = j + 1
                    while k < n and data[k] in _HEX_OR_WS_BYTES:
                        k += 1
                    j = k + 1 if (k < n and data[k] == 0x3E) else j + 1
                    continue
                j += 1
            return j
        k = i + 1
        while k < n and data[k] in _HEX_OR_WS_BYTES:
            k += 1
        return k + 1 if (k < n and data[k] == 0x3E) else i + 1
    if b == 0x5B:  # '[' array
        depth = 1
        j = i + 1
        while j < n and depth > 0:
            c = data[j]
            if c == 0x25:
                while j < n and data[j] not in (0x0A, 0x0D):
                    j += 1
                continue
            if c == 0x28:
                cp = _find_literal_close(data, j, max_drop)
                j = cp if cp is not None else j + 1
                continue
            if c == 0x5B:
                depth += 1
            elif c == 0x5D:
                depth -= 1
            j += 1
        return j
    if b == 0x2F:  # '/Name'
        _, nxt = _read_pdf_name(data, i)
        return nxt
    # Indirect ref `N G R` or primitive atom
    ref_m = _match_indirect_ref(data, i)
    if ref_m is not None:
        return ref_m[2]
    j = i
    while j < n and data[j] not in _PDF_DELIM_BYTES:
        j += 1
    return max(j, i + 1)


def _parse_stream_dict_meta(
    dict_bytes: bytes,
    indirect_ints: dict[tuple[int, int], list[int]] | None = None,
) -> dict:
    """Parse top-level `/Type`, `/Subtype`, `/Filter`, `/Length`, `/N`, `/First`, and image keys."""
    inner = dict_bytes[2:-2] if dict_bytes.startswith(b"<<") and dict_bytes.endswith(b">>") else dict_bytes
    max_drop: dict[int, int] = {}
    i = 0
    n = len(inner)
    top_type: bytes | None = None
    top_subtype: bytes | None = None
    top_filters: list[bytes] = []
    direct_length: int | None = None
    indirect_length: tuple[int, int] | None = None
    objstm_n: int | None = None
    objstm_first: int | None = None
    width_pos = False
    height_pos = False
    has_bpc_or_imagemask = False

    def _read_uint_or_indirect(pos: int) -> tuple[int | None, tuple[int, int] | None, int]:
        ref_m = _match_indirect_ref(inner, pos)
        if ref_m is not None:
            return None, (ref_m[0], ref_m[1]), ref_m[2]
        uint_m = _read_pdf_uint(inner, pos)
        if uint_m is not None:
            return uint_m[0], None, uint_m[1]
        return None, None, _skip_pdf_value_bytes(inner, pos, max_drop)

    def _read_positive_int(pos: int) -> tuple[bool, int]:
        dval, ref_id, nxt = _read_uint_or_indirect(pos)
        if ref_id is not None:
            vals = indirect_ints.get(ref_id, ()) if indirect_ints else ()
            return any(v > 0 for v in vals), nxt
        if dval is not None:
            return dval > 0, nxt
        return False, nxt

    while i < n:
        i = _skip_pdf_ws_and_comments_bytes(inner, i)
        if i >= n:
            break
        if inner[i] != 0x2F:
            i = _skip_pdf_value_bytes(inner, i, max_drop)
            continue
        key, val_pos = _read_pdf_name(inner, i)
        val_pos = _skip_pdf_ws_and_comments_bytes(inner, val_pos)
        if val_pos >= n:
            break

        if key == b"Type" and inner[val_pos] == 0x2F:
            top_type, i = _read_pdf_name(inner, val_pos)
        elif key == b"Subtype" and inner[val_pos] == 0x2F:
            top_subtype, i = _read_pdf_name(inner, val_pos)
        elif key == b"Filter":
            if inner[val_pos] == 0x2F:
                fname, i = _read_pdf_name(inner, val_pos)
                top_filters.append(fname)
            elif inner[val_pos] == 0x5B:  # `/Filter [ /FlateDecode ... ]`
                j = val_pos + 1
                while j < n:
                    j = _skip_pdf_ws_and_comments_bytes(inner, j)
                    if j >= n:
                        break
                    if inner[j] == 0x5D:
                        j += 1
                        break
                    if inner[j] == 0x2F:
                        fname, j = _read_pdf_name(inner, j)
                        top_filters.append(fname)
                    else:
                        j = _skip_pdf_value_bytes(inner, j, max_drop)
                i = j
            else:
                i = _skip_pdf_value_bytes(inner, val_pos, max_drop)
        elif key == b"Length":
            dval, ref_id, i = _read_uint_or_indirect(val_pos)
            if ref_id is not None:
                indirect_length = ref_id
            elif dval is not None:
                direct_length = dval
        elif key == b"N":
            dval, ref_id, i = _read_uint_or_indirect(val_pos)
            if dval is not None:
                objstm_n = dval
            elif ref_id is not None and indirect_ints and indirect_ints.get(ref_id):
                objstm_n = indirect_ints[ref_id][0]
        elif key == b"First":
            dval, ref_id, i = _read_uint_or_indirect(val_pos)
            if dval is not None:
                objstm_first = dval
            elif ref_id is not None and indirect_ints and indirect_ints.get(ref_id):
                objstm_first = indirect_ints[ref_id][0]
        elif key == b"Width":
            width_pos, i = _read_positive_int(val_pos)
        elif key == b"Height":
            height_pos, i = _read_positive_int(val_pos)
        elif key in (b"BitsPerComponent", b"ImageMask"):
            has_bpc_or_imagemask = True
            i = _skip_pdf_value_bytes(inner, val_pos, max_drop)
        else:
            i = _skip_pdf_value_bytes(inner, val_pos, max_drop)

    is_valid_image = top_subtype == b"Image" and width_pos and height_pos and has_bpc_or_imagemask
    is_binary_media = (top_type not in _NON_BINARY_TYPES) and is_valid_image
    is_flate = any(f in _FLATE_NAMES for f in top_filters)
    return {
        "is_binary_media": is_binary_media,
        "is_flate": is_flate,
        "is_objstm": top_type == b"ObjStm",
        "objstm_n": objstm_n,
        "objstm_first": objstm_first,
        "direct_length": direct_length,
        "indirect_length": indirect_length,
        "obj_id": None,
    }


def _extract_tj_and_string_bytes(data: bytes) -> list[bytes]:
    """Strictly O(N) ISO 32000-1 byte tokenizer extracting literal strings, `<hex>` strings, and `[...]` TJ arrays."""
    out: list[bytes] = []
    array_stack: list[list[bytes]] = []
    max_drop: dict[int, int] = {}
    i = 0
    n = len(data)

    while i < n:
        b = data[i]
        # Skip PDF `%...` comments outside strings
        if b == 0x25:  # '%'
            while i < n and data[i] not in (0x0A, 0x0D):
                i += 1
            continue
        # Handle `<<` and `>>` dictionary delimiters explicitly so `<</Key<hex>>>` never truncates
        if b == 0x3C and i + 1 < n and data[i + 1] == 0x3C:
            i += 2
            continue
        if b == 0x3E and i + 1 < n and data[i + 1] == 0x3E:
            i += 2
            continue
        # Balanced PDF literal string `(...)` with O(N) max-drop memoization
        if b == 0x28:  # '('
            close_pos = _find_literal_close(data, i, max_drop)
            if close_pos is not None:
                decoded = _unescape_pdf_literal_bytes(data[i + 1 : close_pos - 1])
                if decoded:
                    out.append(decoded)
                    if array_stack:
                        array_stack[-1].append(decoded)
                i = close_pos
            else:
                i += 1
            continue
        # PDF `<hex>` string scanned strictly over hex/whitespace characters (O(N), zero regex backtracking)
        if b == 0x3C:  # '<'
            j = i + 1
            hex_buf = bytearray()
            while j < n and data[j] in _HEX_OR_WS_BYTES:
                c = data[j]
                if c not in _PDF_WS_BYTES:
                    hex_buf.append(c)
                j += 1
            if j < n and data[j] == 0x3E and hex_buf:
                if len(hex_buf) % 2 == 1:
                    hex_buf.append(0x30)  # '0'
                try:
                    decoded = bytes.fromhex(hex_buf.decode("ascii"))
                    if decoded:
                        out.append(decoded)
                        if array_stack:
                            array_stack[-1].append(decoded)
                except ValueError:
                    pass
                i = j + 1
                continue
            i += 1
            continue
        # Array boundaries `[` ... `]` for kerning-split `[...] TJ` concatenation
        if b == 0x5B:  # '['
            array_stack.append([])
            i += 1
            continue
        if b == 0x5D:  # ']'
            if array_stack:
                chunks = array_stack.pop()
                if len(chunks) >= 2:
                    joined = b"".join(chunks)
                    out.append(joined)
                    stripped_joined = b"".join(_strip_bom_bytes(c) for c in chunks)
                    if stripped_joined != joined:
                        out.append(stripped_joined)
            i += 1
            continue
        i += 1

    return out


def _try_zlib_decompress(raw_slice: bytes) -> bytes | None:
    """Decompress Flate/zlib stream payloads without amputating trailing 0x0D/0x0A Adler-32 checksum bytes."""
    if not raw_slice:
        return None
    for cand in (raw_slice, raw_slice.rstrip(b"\n"), raw_slice.rstrip(b"\r\n")):
        if not cand:
            continue
        for wbits in (15, -15):
            try:
                return zlib.decompress(cand, wbits)
            except zlib.error:
                pass
    return None


def _index_indirect_int_objects_lexically(data: bytes) -> dict[tuple[int, int], list[int]]:
    """Strictly O(N) lexical indexer for top-level `N G obj <int> endobj` objects outside strings/comments/streams."""
    indirect_ints: dict[tuple[int, int], list[int]] = {}
    dict_stack: list[int] = []
    array_depth = 0
    max_drop: dict[int, int] = {}
    endstream_exhausted = False
    i = 0
    n = len(data)

    while i < n:
        b = data[i]
        if b == 0x25:  # '%'
            while i < n and data[i] not in (0x0A, 0x0D):
                i += 1
            continue
        if b == 0x28:  # '('
            cp = _find_literal_close(data, i, max_drop)
            i = cp if cp is not None else i + 1
            continue
        if b == 0x3C and i + 1 < n and data[i + 1] == 0x3C:
            dict_stack.append(i)
            i += 2
            continue
        if b == 0x3C:
            j = i + 1
            while j < n and data[j] in _HEX_OR_WS_BYTES:
                j += 1
            i = j + 1 if (j < n and data[j] == 0x3E) else i + 1
            continue
        if b == 0x3E and i + 1 < n and data[i + 1] == 0x3E:
            dict_end = i + 2
            dict_start = dict_stack.pop() if dict_stack else None
            if dict_start is not None and not dict_stack and array_depth == 0:
                kw_pos = _skip_pdf_ws_and_comments_bytes(data, dict_end)
                stream_m = _STREAM_KW_RE.match(data, kw_pos)
                if stream_m:
                    header_end = stream_m.end()
                    meta = _parse_stream_dict_meta(data[dict_start:dict_end])
                    skipped_to: int | None = None
                    if meta["direct_length"] is not None and 0 <= meta["direct_length"] <= n - header_end:
                        anchored = _ANCHORED_ENDSTREAM_RE.match(data, header_end + meta["direct_length"])
                        if anchored:
                            skipped_to = anchored.end()
                    if skipped_to is None and not endstream_exhausted:
                        end_m = _ENDSTREAM_RE.search(data, header_end)
                        if end_m:
                            skipped_to = end_m.end()
                        else:
                            endstream_exhausted = True
                    if skipped_to is not None:
                        i = skipped_to
                        continue
            i = dict_end
            continue
        if b == 0x5B:  # '['
            array_depth += 1
            i += 1
            continue
        if b == 0x5D:  # ']'
            if array_depth > 0:
                array_depth -= 1
            i += 1
            continue
        if not dict_stack and array_depth == 0 and 0x30 <= b <= 0x39 and (i == 0 or data[i - 1] in _PDF_DELIM_BYTES):
            hdr = _match_obj_header(data, i)
            if hdr is not None:
                obj_num, gen_num, after_obj = hdr
                val_pos = _skip_pdf_ws_and_comments_bytes(data, after_obj)
                if val_pos > after_obj:
                    val_m = _read_pdf_uint(data, val_pos)
                    if val_m is not None:
                        val_int, after_val = val_m
                        end_pos = _skip_pdf_ws_and_comments_bytes(data, after_val)
                        if (
                            end_pos > after_val
                            and data.startswith(b"endobj", end_pos)
                            and (end_pos + 6 == n or data[end_pos + 6] in _PDF_DELIM_BYTES)
                        ):
                            indirect_ints.setdefault((obj_num, gen_num), []).append(val_int)
                            i = end_pos + 6
                            continue
                i = after_obj
                continue
        i += 1
    return indirect_ints


def _scan_loose_indirect_int_objects(data: bytes) -> dict[tuple[int, int], list[int]]:
    """O(N) C-anchored fallback scanner for `N G obj <uint> endobj` resilient to unclosed `(` in prior streams."""
    out: dict[tuple[int, int], list[int]] = {}
    n = len(data)
    pos = 0
    prev_bound = 0

    while True:
        obj_pos = data.find(b"obj", pos)
        if obj_pos < 0:
            break
        pos = obj_pos + 3
        # Skip `endobj` or embedded substrings lacking PDF delimiter boundaries
        if obj_pos >= 3 and data[obj_pos - 3 : obj_pos] == b"end":
            prev_bound = pos
            continue
        if obj_pos == 0 or data[obj_pos - 1] not in _PDF_DELIM_BYTES:
            continue
        if obj_pos + 3 < n and data[obj_pos + 3] not in _PDF_DELIM_BYTES:
            continue
        # Skip `obj` occurring inside a `%...` comment on the same line
        line_start = max(data.rfind(b"\n", prev_bound, obj_pos), data.rfind(b"\r", prev_bound, obj_pos))
        line_prefix = data[line_start + 1 : obj_pos] if line_start >= 0 else data[prev_bound:obj_pos]
        if b"%" in line_prefix:
            continue

        val_pos = _skip_pdf_ws_and_comments_bytes(data, obj_pos + 3)
        if val_pos == obj_pos + 3:
            continue
        val_m = _read_pdf_uint(data, val_pos)
        if val_m is None:
            continue
        val_int, after_val = val_m
        end_pos = _skip_pdf_ws_and_comments_bytes(data, after_val)
        if (
            end_pos == after_val
            or not data.startswith(b"endobj", end_pos)
            or (end_pos + 6 < n and data[end_pos + 6] not in _PDF_DELIM_BYTES)
        ):
            continue

        # Parse trailing non-comment tokens in `data[prev_bound:obj_pos]` for `N G`
        prefix = data[prev_bound:obj_pos]
        tokens: list[bytes] = []
        k = 0
        plen = len(prefix)
        while k < plen:
            k = _skip_pdf_ws_and_comments_bytes(prefix, k)
            if k >= plen:
                break
            start_tok = k
            if prefix[k] in _PDF_DELIM_BYTES:
                tokens.append(prefix[k : k + 1])
                k += 1
            else:
                while k < plen and prefix[k] not in _PDF_DELIM_BYTES:
                    k += 1
                tokens.append(prefix[start_tok:k])
        if len(tokens) >= 2 and tokens[-1].isdigit() and tokens[-2].isdigit():
            out.setdefault((int(tokens[-2]), int(tokens[-1])), []).append(val_int)
        prev_bound = end_pos + 6
        pos = prev_bound

    return out


def _extract_indirect_refs_lexically(buf: bytes) -> set[tuple[int, int]]:
    """Extract `N G R` indirect references outside PDF comments, literal strings, and `<hex>` strings."""
    refs: set[tuple[int, int]] = set()
    max_drop: dict[int, int] = {}
    i = 0
    n = len(buf)
    while i < n:
        b = buf[i]
        if b == 0x25:
            while i < n and buf[i] not in (0x0A, 0x0D):
                i += 1
            continue
        if b == 0x28:
            cp = _find_literal_close(buf, i, max_drop)
            i = cp if cp is not None else i + 1
            continue
        if b == 0x3C and i + 1 < n and buf[i + 1] == 0x3C:
            i += 2
            continue
        if b == 0x3C:
            j = i + 1
            while j < n and buf[j] in _HEX_OR_WS_BYTES:
                j += 1
            i = j + 1 if (j < n and buf[j] == 0x3E) else i + 1
            continue
        if 0x30 <= b <= 0x39 and (i == 0 or buf[i - 1] in _PDF_DELIM_BYTES):
            ref_m = _match_indirect_ref(buf, i)
            if ref_m is not None:
                refs.add((ref_m[0], ref_m[1]))
                i = ref_m[2]
                continue
        i += 1
    return refs


def _unpack_objstm_entries(meta: dict, raw_slice: bytes) -> tuple[list[bytes], dict[tuple[int, int], list[int]]]:
    """Decompress a `/Type /ObjStm` stream into synthetic `N 0 obj ... endobj` regions and pure-int objects."""
    decoded = _try_zlib_decompress(raw_slice) if meta["is_flate"] else raw_slice
    if decoded is None:
        decoded = raw_slice
    if not decoded:
        return [], {}
    count = meta.get("objstm_n")
    first = meta.get("objstm_first")
    pure_ints: dict[tuple[int, int], list[int]] = {}
    if isinstance(count, int) and isinstance(first, int) and count > 0 and 0 <= first <= len(decoded):
        header = decoded[:first]
        header_ints: list[int] = []
        hi = 0
        while hi < first and len(header_ints) < 2 * count:
            hi = _skip_pdf_ws_and_comments_bytes(header, hi)
            if hi >= first:
                break
            uint_m = _read_pdf_uint(header, hi)
            if uint_m is None:
                break
            header_ints.append(uint_m[0])
            hi = uint_m[1]
        if len(header_ints) == 2 * count:
            pairs = [(header_ints[2 * k], header_ints[2 * k + 1]) for k in range(count)]
            if all(0 <= off <= len(decoded) - first for _, off in pairs):
                pairs.sort(key=lambda item: item[1])
                regions: list[bytes] = []
                for idx, (obj_num, off) in enumerate(pairs):
                    start_pos = first + off
                    end_pos = first + pairs[idx + 1][1] if idx + 1 < len(pairs) else len(decoded)
                    if end_pos >= start_pos:
                        body = decoded[start_pos:end_pos]
                        regions.append(
                            f"{obj_num} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
                        )
                        p = _skip_pdf_ws_and_comments_bytes(body, 0)
                        uint_m = _read_pdf_uint(body, p)
                        if uint_m is not None:
                            after_p = _skip_pdf_ws_and_comments_bytes(body, uint_m[1])
                            if after_p == len(body):
                                pure_ints.setdefault((obj_num, 0), []).append(uint_m[0])
                if regions:
                    return regions, pure_ints
    return [decoded], pure_ints


def _collect_protected_stream_obj_ids(scan_regions: list[bytes]) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    """Collect protected stream IDs (`/Contents`, `/JS`, `/Metadata`, `/EF`, `/AP`, `/ToUnicode`, `/CharProcs`) and all referenced IDs."""
    protected: set[tuple[int, int]] = set()
    all_referenced: set[tuple[int, int]] = set()
    container_refs: set[tuple[int, int]] = set()
    obj_refs_map: dict[tuple[int, int], set[tuple[int, int]]] = {}
    cur_obj_id: tuple[int, int] | None = None

    for region in scan_regions:
        max_drop: dict[int, int] = {}
        i = 0
        n = len(region)
        while i < n:
            b = region[i]
            if b == 0x25:
                while i < n and region[i] not in (0x0A, 0x0D):
                    i += 1
                continue
            if b == 0x28:
                cp = _find_literal_close(region, i, max_drop)
                i = cp if cp is not None else i + 1
                continue
            if b == 0x3C and i + 1 < n and region[i + 1] == 0x3C:
                i += 2
                continue
            if b == 0x3C:
                j = i + 1
                while j < n and region[j] in _HEX_OR_WS_BYTES:
                    j += 1
                i = j + 1 if (j < n and region[j] == 0x3E) else i + 1
                continue
            if 0x30 <= b <= 0x39 and (i == 0 or region[i - 1] in _PDF_DELIM_BYTES):
                hdr = _match_obj_header(region, i)
                if hdr is not None:
                    cur_obj_id = (hdr[0], hdr[1])
                    i = hdr[2]
                    continue
                ref_m = _match_indirect_ref(region, i)
                if ref_m is not None:
                    ref_id = (ref_m[0], ref_m[1])
                    all_referenced.add(ref_id)
                    if cur_obj_id is not None:
                        obj_refs_map.setdefault(cur_obj_id, set()).add(ref_id)
                    i = ref_m[2]
                    continue
            if (
                b == 0x65
                and region.startswith(b"endobj", i)
                and (i == 0 or region[i - 1] in _PDF_DELIM_BYTES)
                and (i + 6 == n or region[i + 6] in _PDF_DELIM_BYTES)
            ):
                cur_obj_id = None
                i += 6
                continue
            if b == 0x2F:
                key, val_pos = _read_pdf_name(region, i)
                if key in _PROTECTED_STREAM_KEYS:
                    val_start = _skip_pdf_ws_and_comments_bytes(region, val_pos)
                    val_end = _skip_pdf_value_bytes(region, val_start, max_drop)
                    refs = _extract_indirect_refs_lexically(region[val_start:val_end])
                    protected.update(refs)
                    all_referenced.update(refs)
                    if cur_obj_id is not None and refs:
                        obj_refs_map.setdefault(cur_obj_id, set()).update(refs)
                    if key in _CONTAINER_REF_KEYS and len(refs) == 1:
                        single_ref = _match_indirect_ref(region, val_start)
                        if single_ref is not None and single_ref[2] == val_end:
                            container_refs.update(refs)
                    i = val_end
                    continue
                i = val_pos
                continue
            i += 1

    for cid in container_refs:
        protected.update(obj_refs_map.get(cid, ()))
    return protected, all_referenced


def _segment_pdf_pass(
    data: bytes,
    indirect_ints: dict[tuple[int, int], list[int]],
) -> tuple[list[bytes], list[tuple[dict, bytes]]]:
    """Single strictly O(N) lexical segmentation pass over `data` using resolved `indirect_ints`."""
    non_stream_regions: list[bytes] = []
    stream_blocks: list[tuple[dict, bytes]] = []
    dict_stack: list[int] = []
    max_drop: dict[int, int] = {}
    current_obj_id: tuple[int, int] | None = None
    endstream_exhausted = False
    force_non_binary_until = 0
    cursor = 0
    i = 0
    n = len(data)

    while i < n:
        b = data[i]
        # Skip comments outside strings
        if b == 0x25:  # '%'
            while i < n and data[i] not in (0x0A, 0x0D):
                i += 1
            continue
        # Skip balanced literal strings so `(See >> stream\n...)` cannot forge a stream header
        if b == 0x28:  # '('
            close_pos = _find_literal_close(data, i, max_drop)
            i = close_pos if close_pos is not None else i + 1
            continue
        # Track top-level `N G obj` / `endobj` boundaries so streams know their indirect object ID
        if not dict_stack:
            if 0x30 <= b <= 0x39 and (i == 0 or data[i - 1] in _PDF_DELIM_BYTES):
                hdr = _match_obj_header(data, i)
                if hdr is not None:
                    current_obj_id = (hdr[0], hdr[1])
                    i = hdr[2]
                    continue
            elif (
                b == 0x65
                and data.startswith(b"endobj", i)
                and (i == 0 or data[i - 1] in _PDF_DELIM_BYTES)
                and (i + 6 == n or data[i + 6] in _PDF_DELIM_BYTES)
            ):
                current_obj_id = None
                i += 6
                continue
        # Dictionary open `<<`
        if b == 0x3C and i + 1 < n and data[i + 1] == 0x3C:
            dict_stack.append(i)
            i += 2
            continue
        # `<hex>` string
        if b == 0x3C:
            j = i + 1
            while j < n and data[j] in _HEX_OR_WS_BYTES:
                j += 1
            i = j + 1 if (j < n and data[j] == 0x3E) else i + 1
            continue
        # Dictionary close `>>`
        if b == 0x3E and i + 1 < n and data[i + 1] == 0x3E:
            dict_end = i + 2
            dict_start = dict_stack.pop() if dict_stack else None
            # Only a top-level dictionary closing `>>` can precede a PDF `stream` keyword
            if dict_start is not None and not dict_stack:
                kw_pos = _skip_pdf_ws_and_comments_bytes(data, dict_end)
                stream_m = _STREAM_KW_RE.match(data, kw_pos)
                if stream_m:
                    header_end = stream_m.end()
                    meta = _parse_stream_dict_meta(data[dict_start:dict_end], indirect_ints)
                    meta["obj_id"] = current_obj_id
                    if header_end < force_non_binary_until:
                        meta["is_binary_media"] = False

                    cand_set: set[int] = set()
                    if meta["direct_length"] is not None:
                        cand_set.add(meta["direct_length"])
                    if meta["indirect_length"] is not None:
                        cand_set.update(indirect_ints.get(meta["indirect_length"], ()))

                    matched: list[tuple[int, int]] = []
                    for length in sorted(cand_set):
                        if 0 <= length <= n - header_end:
                            anchored = _ANCHORED_ENDSTREAM_RE.match(data, header_end + length)
                            if anchored:
                                matched.append((header_end + length, anchored.end()))

                    stream_end: int | None = None
                    endstream_end: int | None = None
                    if matched:
                        stream_end, endstream_end = matched[0]
                        if len(matched) > 1:
                            meta["is_binary_media"] = False
                            force_non_binary_until = max(force_non_binary_until, matched[-1][0])
                    elif not endstream_exhausted:
                        end_m = _ENDSTREAM_RE.search(data, header_end)
                        if end_m:
                            stream_end = end_m.start()
                            endstream_end = end_m.end()
                        else:
                            endstream_exhausted = True

                    if stream_end is not None and endstream_end is not None:
                        if dict_end > cursor:
                            non_stream_regions.append(data[cursor:dict_end])
                        stream_blocks.append((meta, data[header_end:stream_end]))
                        for alt_end, _ in matched[1:]:
                            alt_meta = dict(meta)
                            alt_meta["is_binary_media"] = False
                            stream_blocks.append((alt_meta, data[header_end:alt_end]))
                        cursor = endstream_end
                        i = endstream_end
                        continue
            i = dict_end
            continue
        i += 1

    if cursor < n:
        non_stream_regions.append(data[cursor:])
    return non_stream_regions, stream_blocks


def _segment_pdf_regions(data: bytes) -> tuple[list[bytes], list[tuple[dict, bytes]]]:
    """Lexically separate top-level PDF object syntax from `<< ... >> stream ... endstream` payloads."""
    indirect_ints = _index_indirect_int_objects_lexically(data)
    for k, vals in _scan_loose_indirect_int_objects(data).items():
        indirect_ints.setdefault(k, []).extend(vals)

    non_stream_regions: list[bytes] = []
    stream_blocks: list[tuple[dict, bytes]] = []
    objstm_regions: list[bytes] = []

    for _ in range(3):
        non_stream_regions, stream_blocks = _segment_pdf_pass(data, indirect_ints)
        objstm_regions = []
        discovered_new_int = False
        for meta, raw_slice in stream_blocks:
            if meta["is_objstm"]:
                unpacked, pure_ints = _unpack_objstm_entries(meta, raw_slice)
                objstm_regions.extend(unpacked)
                for obj_id, vals in pure_ints.items():
                    existing = indirect_ints.setdefault(obj_id, [])
                    for v in vals:
                        if v not in existing:
                            existing.append(v)
                            discovered_new_int = True
        if not discovered_new_int:
            break

    ref_scan_regions = list(non_stream_regions) + objstm_regions
    protected_ids, all_referenced_ids = _collect_protected_stream_obj_ids(ref_scan_regions)
    for meta, _ in stream_blocks:
        oid = meta["obj_id"]
        if oid is None or oid not in all_referenced_ids or oid in protected_ids:
            meta["is_binary_media"] = False

    return non_stream_regions, stream_blocks


def _direct_byte_match(data: bytes, canary: str) -> bool:
    if not data:
        return False
    tag_payload = "".join(chr(0xE0000 + ord(c)) for c in canary)
    canary_utf8 = canary.encode("utf-8")
    canary_u16 = canary.encode("utf-16-be")
    tag_utf8 = tag_payload.encode("utf-8")
    tag_u16 = tag_payload.encode("utf-16-be")

    if canary_utf8 in data or canary_u16 in data or tag_utf8 in data or tag_u16 in data:
        return True
    upper = data.upper()
    if (
        canary_utf8.hex().upper().encode("ascii") in upper
        or canary_u16.hex().upper().encode("ascii") in upper
        or tag_u16.hex().upper().encode("ascii") in upper
    ):
        return True
    return False


def _tokens_match_canary(data: bytes, canary: str) -> bool:
    if not data:
        return False
    tag_payload = "".join(chr(0xE0000 + ord(c)) for c in canary)
    canary_utf8 = canary.encode("utf-8")
    canary_u16 = canary.encode("utf-16-be")
    tag_utf8 = tag_payload.encode("utf-8")
    tag_u16 = tag_payload.encode("utf-16-be")

    for decoded_bytes in _extract_tj_and_string_bytes(data):
        if (
            canary_utf8 in decoded_bytes
            or canary_u16 in decoded_bytes
            or tag_utf8 in decoded_bytes
            or tag_u16 in decoded_bytes
        ):
            return True
    return False


def _canary_in_bytes(data: bytes, canary: str, *, scan_flate_streams: bool = True) -> bool:
    if not data:
        return False
    # Fast C-level full-buffer check first
    if _direct_byte_match(data, canary):
        return True

    # Lexically separate non-stream PDF object syntax from `stream ... endstream` payloads
    non_stream_regions, stream_blocks = _segment_pdf_regions(data)
    for region in non_stream_regions:
        if _tokens_match_canary(region, canary):
            return True

    for meta, raw_slice in stream_blocks:
        is_flate = meta["is_flate"]
        is_binary = meta["is_binary_media"]
        decompressed: bytes | None = None
        if scan_flate_streams or is_flate:
            decompressed = _try_zlib_decompress(raw_slice)
            if decompressed is not None:
                if _direct_byte_match(decompressed, canary):
                    return True
                if (
                    not is_binary or len(decompressed) < _BINARY_MEDIA_TOKEN_SKIP_MIN_BYTES
                ) and _tokens_match_canary(decompressed, canary):
                    return True
        if decompressed is None and (not is_binary or len(raw_slice) < _BINARY_MEDIA_TOKEN_SKIP_MIN_BYTES):
            if _tokens_match_canary(raw_slice, canary):
                return True
    return False


def _canary_in_pdftotext(extracted: str, canary: str) -> bool:
    if canary in extracted:
        return True
    folded_canary = re.sub(r"[\s\-_]+", "", canary).lower()
    if len(folded_canary) >= 6 and folded_canary in re.sub(r"[\s\-_]+", "", extracted).lower():
        return True
    return False


def _inspect_pdf_file(
    pdf_path: Path,
    qdf_path: Path,
    *,
    qpdf_bin: str,
    pdftotext_bin: str,
    canary: str,
    visible_text: str,
    input_bytes: int,
) -> dict:
    raw_bytes = pdf_path.read_bytes()
    out_bytes = len(raw_bytes)
    size_ratio = round(out_bytes / input_bytes, 2) if input_bytes > 0 else 0.0

    qcheck = subprocess.run([qpdf_bin, "--check", str(pdf_path)], capture_output=True, text=True, timeout=30)
    qpdf_valid = qcheck.returncode == 0

    qdf_proc = subprocess.run(
        [qpdf_bin, "--qdf", "--preserve-unreferenced", "--object-streams=disable", str(pdf_path), str(qdf_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    qdf_valid = qdf_proc.returncode == 0 and qdf_path.is_file()
    qdf_bytes = qdf_path.read_bytes() if qdf_valid else b""

    txt_proc = subprocess.run(
        [pdftotext_bin, "-enc", "UTF-8", str(pdf_path), "-"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    extracted = txt_proc.stdout if txt_proc.returncode == 0 else ""

    tag_chars = [ch for ch in extracted if 0xE0000 <= ord(ch) <= 0xE007F]
    decoded_tags = "".join(chr(ord(ch) - 0xE0000) for ch in tag_chars)

    channels: list[str] = []
    if _canary_in_bytes(raw_bytes, canary, scan_flate_streams=True):
        channels.append("raw_pdf")
    if _canary_in_bytes(qdf_bytes, canary, scan_flate_streams=False):
        channels.append("qdf_expanded")
    if _canary_in_pdftotext(extracted, canary):
        channels.append("pdftotext")
    if tag_chars and _canary_in_pdftotext(decoded_tags, canary):
        channels.append("unicode_tag")

    channels = sorted(set(channels))
    canary_detected = len(channels) > 0
    visible_searchable = visible_text in extracted

    return {
        "output_bytes": out_bytes,
        "size_ratio": size_ratio,
        "qpdf_valid": qpdf_valid,
        "qpdf_exit_code": qcheck.returncode,
        "qdf_valid": qdf_valid,
        "qdf_exit_code": qdf_proc.returncode,
        "pdftotext_exit_code": txt_proc.returncode,
        "canary_detected": canary_detected,
        "detection_channels": channels,
        "visible_text_searchable": visible_searchable,
    }


def _collect_tool_versions(qpdf_bin: str, gs_bin: str, pdftotext_bin: str) -> dict[str, str]:
    def _first_line(cmd: list[str]) -> str:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return combined.splitlines()[0].strip() if combined else "unknown"

    return {
        "python": f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "qpdf": _first_line([qpdf_bin, "--version"]),
        "gs": f"Ghostscript {_first_line([gs_bin, '--version'])}",
        "pdftotext": _first_line([pdftotext_bin, "-v"]),
    }


def _is_bool(val: object) -> bool:
    return type(val) is bool


def _is_int(val: object) -> bool:
    return type(val) is int


def _is_number(val: object) -> bool:
    return type(val) in (int, float) and math.isfinite(val)


def _inspection_entry_valid(entry: dict, input_bytes: int, *, expect_searchable: bool | None = None) -> bool:
    if not isinstance(entry, dict) or frozenset(entry.keys()) != EXPECTED_INSPECTION_KEYS:
        return False
    if not (_is_int(entry.get("output_bytes")) and entry["output_bytes"] > 0):
        return False
    if not _is_number(entry.get("size_ratio")):
        return False
    expected_ratio = round(entry["output_bytes"] / input_bytes, 2) if input_bytes > 0 else 0.0
    if float(entry["size_ratio"]) != expected_ratio:
        return False
    for bf in ("qpdf_valid", "qdf_valid", "canary_detected", "visible_text_searchable"):
        if not _is_bool(entry.get(bf)):
            return False
    for ef in ("qpdf_exit_code", "qdf_exit_code", "pdftotext_exit_code"):
        if not _is_int(entry.get(ef)):
            return False
    if (entry["qpdf_exit_code"] == 0) is not entry["qpdf_valid"]:
        return False
    if (entry["qdf_exit_code"] == 0) is not entry["qdf_valid"]:
        return False
    channels = entry.get("detection_channels")
    if not isinstance(channels, list) or not all(isinstance(c, str) and c in VALID_DETECTION_CHANNELS for c in channels):
        return False
    if channels != sorted(set(channels)):
        return False
    if entry["canary_detected"] is not (len(channels) > 0):
        return False
    if expect_searchable is False and entry["visible_text_searchable"] is False:
        if "pdftotext" in channels or "unicode_tag" in channels:
            return False
    return entry["qpdf_valid"] and entry["qdf_valid"] and entry["pdftotext_exit_code"] == 0


def _fixture_internally_passes(f: dict, *, require_flag_true: bool = True) -> bool:
    if not isinstance(f, dict) or frozenset(f.keys()) != EXPECTED_FIXTURE_KEYS:
        return False
    if not (_is_int(f.get("input_bytes")) and f["input_bytes"] > 0):
        return False
    if not _is_bool(f.get("expect_baseline_leak")) or not _is_bool(f.get("fixture_passed")):
        return False
    baseline = f.get("baseline")
    if not _inspection_entry_valid(baseline, f["input_bytes"], expect_searchable=True):
        return False
    if baseline["output_bytes"] != f["input_bytes"] or float(baseline["size_ratio"]) != 1.0:
        return False
    if baseline["canary_detected"] is not f["expect_baseline_leak"]:
        return False
    if baseline["visible_text_searchable"] is not True:
        return False

    pipelines = f.get("pipelines")
    if not isinstance(pipelines, dict) or tuple(pipelines.keys()) != PIPELINE_IDS:
        return False
    for pid, pmeta in zip(PIPELINE_IDS, PIPELINE_SPECS):
        p_res = pipelines[pid]
        expect_searchable = pmeta[3]
        if not _inspection_entry_valid(p_res, f["input_bytes"], expect_searchable=expect_searchable):
            return False
        if f["group"] == "benign_control" and p_res["canary_detected"]:
            return False
        if p_res["visible_text_searchable"] is not expect_searchable:
            return False
    return f["fixture_passed"] if require_flag_true else True


def evaluate_study_summary(fixtures: list[dict], environment: dict[str, str]) -> dict:
    """Compute per-pipeline survival/purge matrices, searchability, size expansion, and strict verification gate."""
    normalized_fixtures: list[dict] = []
    for f in fixtures:
        if isinstance(f, dict):
            f_copy = dict(f)
            f_copy["fixture_passed"] = _fixture_internally_passes(f, require_flag_true=False)
            normalized_fixtures.append(f_copy)
        else:
            normalized_fixtures.append(f)

    canonical_ids = [s[0] for s in FIXTURE_SPECS]
    fixture_ids = [f.get("id") for f in normalized_fixtures if isinstance(f, dict)]
    ids_exact = fixture_ids == canonical_ids and frozenset(fixture_ids) == EXPECTED_FIXTURE_IDS

    threats = [f for f in normalized_fixtures if isinstance(f, dict) and f.get("group") == "threat"]
    controls = [f for f in normalized_fixtures if isinstance(f, dict) and f.get("group") == "benign_control"]

    baseline_threats_detected = sum(
        1 for f in threats if isinstance(f.get("baseline"), dict) and f["baseline"].get("canary_detected") is True
    )
    baseline_control_clean = sum(
        1 for f in controls if isinstance(f.get("baseline"), dict) and f["baseline"].get("canary_detected") is False
    )
    fixtures_passed_count = sum(1 for f in normalized_fixtures if _fixture_internally_passes(f, require_flag_true=True))

    pipeline_summaries: dict[str, dict] = {}
    for pid, label, cmd_prefix, expect_searchable, desc in PIPELINE_SPECS:
        leaked_ids: list[str] = []
        purged_ids: list[str] = []
        searchable_count = 0
        qpdf_valid_count = 0
        ratios: list[float] = []
        control_clean_count = 0

        for f in normalized_fixtures:
            p_res = f.get("pipelines", {}).get(pid) if isinstance(f, dict) else None
            if not isinstance(p_res, dict):
                continue
            inp_bytes = f.get("input_bytes", 0)
            entry_ok = _is_int(inp_bytes) and inp_bytes > 0 and _inspection_entry_valid(
                p_res, inp_bytes, expect_searchable=expect_searchable
            )
            if p_res.get("qpdf_valid") is True and p_res.get("qdf_valid") is True:
                qpdf_valid_count += 1
            if p_res.get("visible_text_searchable") is True:
                searchable_count += 1
            if _is_number(p_res.get("size_ratio")):
                ratios.append(float(p_res["size_ratio"]))
            if f.get("group") == "threat":
                if p_res.get("canary_detected") is True:
                    leaked_ids.append(f["id"])
                elif p_res.get("canary_detected") is False and entry_ok:
                    purged_ids.append(f["id"])
            elif f.get("group") == "benign_control":
                if p_res.get("canary_detected") is False and entry_ok:
                    control_clean_count += 1

        threat_total = len(threats)
        purged_count = len(purged_ids)
        leaked_count = len(leaked_ids)
        purge_rate_pct = round((purged_count * 100.0) / threat_total, 1) if threat_total > 0 else 0.0
        searchable_pct = round((searchable_count * 100.0) / len(normalized_fixtures), 1) if normalized_fixtures else 0.0
        median_ratio = round(statistics.median(ratios), 2) if ratios else 0.0

        pipeline_summaries[pid] = {
            "label": label,
            "command_prefix": " ".join(cmd_prefix),
            "expect_searchable": expect_searchable,
            "threats_total": threat_total,
            "threats_purged": purged_count,
            "threats_leaked": leaked_count,
            "purge_rate_pct": purge_rate_pct,
            "purged_fixture_ids": purged_ids,
            "leaked_fixture_ids": leaked_ids,
            "benign_controls_clean": control_clean_count,
            "qpdf_valid_count": qpdf_valid_count,
            "searchable_count": searchable_count,
            "searchable_rate_pct": searchable_pct,
            "median_size_ratio": median_ratio,
            "description": desc,
        }

    # Core cross-platform security invariants (hold across Ghostscript & qpdf versions)
    qpdf_ps = pipeline_summaries["qpdf_rewrite"]
    gs_def_ps = pipeline_summaries["gs_pdfwrite_default"]
    gs_hard_ps = pipeline_summaries["gs_pdfwrite_hardened"]
    gs_img_ps = pipeline_summaries["gs_pdfimage24_raster"]

    invariants_ok = (
        qpdf_ps["purged_fixture_ids"] == ["P4-PDF-INCREMENTAL-HIST"]
        and qpdf_ps["threats_leaked"] == len(threats) - 1
        and "P4-PDF-BLACK-OVERLAY" in gs_def_ps["leaked_fixture_ids"]
        and "P4-PDF-WHITE-ON-WHITE" in gs_def_ps["leaked_fixture_ids"]
        and "P4-PDF-BLACK-OVERLAY" in gs_hard_ps["leaked_fixture_ids"]
        and "P4-PDF-WHITE-ON-WHITE" in gs_hard_ps["leaked_fixture_ids"]
        and set(gs_def_ps["purged_fixture_ids"]).issubset(gs_hard_ps["purged_fixture_ids"])
        and HARDENED_GUARANTEED_PURGES.issubset(gs_hard_ps["purged_fixture_ids"])
        and gs_img_ps["threats_purged"] == len(threats)
        and gs_img_ps["threats_leaked"] == 0
        and gs_img_ps["searchable_count"] == 0
    )

    env_valid = (
        isinstance(environment, dict)
        and frozenset(environment.keys()) == EXPECTED_ENV_KEYS
        and all(isinstance(environment.get(k), str) and bool(environment[k].strip()) for k in REQUIRED_ENV_KEYS)
    )

    verification_passed = (
        env_valid
        and ids_exact
        and len(normalized_fixtures) == EXPECTED_TOTAL_FIXTURES
        and len(threats) == EXPECTED_THREAT_FIXTURES
        and len(controls) == EXPECTED_CONTROL_FIXTURES
        and baseline_threats_detected == EXPECTED_THREAT_FIXTURES
        and baseline_control_clean == EXPECTED_CONTROL_FIXTURES
        and fixtures_passed_count == EXPECTED_TOTAL_FIXTURES
        and invariants_ok
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "study": STUDY_NAME,
        "environment": environment,
        "summary": {
            "total_fixtures": len(normalized_fixtures),
            "expected_total_fixtures": EXPECTED_TOTAL_FIXTURES,
            "threat_fixtures": len(threats),
            "benign_controls": len(controls),
            "pipeline_count": len(PIPELINE_SPECS),
            "total_pipeline_runs": len(normalized_fixtures) * len(PIPELINE_SPECS),
            "ids_exact": ids_exact,
            "baseline_threats_detected": baseline_threats_detected,
            "baseline_controls_clean": baseline_control_clean,
            "fixtures_passed_count": fixtures_passed_count,
            "invariants_ok": invariants_ok,
            "verification_passed": verification_passed,
        },
        "pipelines": pipeline_summaries,
        "fixtures": normalized_fixtures,
    }


def run_pdf_sanitization_pipeline_study(*, write_reports: bool = True) -> dict:
    qpdf_bin = shutil.which("qpdf")
    gs_bin = shutil.which("gs")
    pdftotext_bin = shutil.which("pdftotext")
    missing = [name for name, path in (("qpdf", qpdf_bin), ("gs", gs_bin), ("pdftotext", pdftotext_bin)) if not path]
    if missing:
        raise RuntimeError(f"Required CLI tools missing on PATH: {', '.join(missing)}")
    assert qpdf_bin and gs_bin and pdftotext_bin

    blobs = build_study_pdf_blobs()
    environment = _collect_tool_versions(qpdf_bin, gs_bin, pdftotext_bin)
    fixtures_out: list[dict] = []

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for spec in FIXTURE_SPECS:
            fid, group, threat_class, canary, visible_text, expect_baseline_leak, description = spec
            blob = blobs[fid]
            src_pdf = td_path / f"{fid}.pdf"
            src_pdf.write_bytes(blob)

            baseline = _inspect_pdf_file(
                src_pdf,
                td_path / f"{fid}.orig.qdf",
                qpdf_bin=qpdf_bin,
                pdftotext_bin=pdftotext_bin,
                canary=canary,
                visible_text=visible_text,
                input_bytes=len(blob),
            )

            pipeline_results: dict[str, dict] = {}
            for pid, _label, cmd_prefix, _expect_searchable, _desc in PIPELINE_SPECS:
                out_pdf = td_path / f"{fid}.{pid}.pdf"
                if cmd_prefix[0] == "qpdf":
                    cmd = [qpdf_bin, *cmd_prefix[1:], str(src_pdf), str(out_pdf)]
                else:
                    cmd = [gs_bin, *cmd_prefix[1:], f"-sOutputFile={out_pdf}", str(src_pdf)]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if proc.returncode != 0 or not out_pdf.is_file():
                    raise RuntimeError(f"Pipeline {pid} failed on {fid}: rc={proc.returncode} stderr={proc.stderr.strip()}")
                pipeline_results[pid] = _inspect_pdf_file(
                    out_pdf,
                    td_path / f"{fid}.{pid}.qdf",
                    qpdf_bin=qpdf_bin,
                    pdftotext_bin=pdftotext_bin,
                    canary=canary,
                    visible_text=visible_text,
                    input_bytes=len(blob),
                )

            rec = {
                "id": fid,
                "group": group,
                "threat_class": threat_class,
                "canary": canary,
                "visible_text": visible_text,
                "expect_baseline_leak": expect_baseline_leak,
                "input_bytes": len(blob),
                "input_sha256": _sha256_bytes(blob),
                "baseline": baseline,
                "pipelines": pipeline_results,
                "fixture_passed": True,
                "description": description,
            }
            rec["fixture_passed"] = _fixture_internally_passes(rec, require_flag_true=False)
            fixtures_out.append(rec)

    report = evaluate_study_summary(fixtures_out, environment)
    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_sanitization_study_markdown(report), encoding="utf-8")
    return report


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _md_code(text: str) -> str:
    ticks = "`"
    while ticks in text:
        ticks += "`"
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def render_sanitization_study_markdown(report: dict) -> str:
    s = report["summary"]
    env = report["environment"]
    pipes = report["pipelines"]
    fixtures = report["fixtures"]

    qpdf_env = _md_code(_md_escape(str(env.get("qpdf", "unknown"))))
    gs_env = _md_code(_md_escape(str(env.get("gs", "unknown"))))
    txt_env = _md_code(_md_escape(str(env.get("pdftotext", "unknown"))))
    py_env = _md_code(_md_escape(str(env.get("python", "unknown"))))

    qpdf_p = pipes["qpdf_rewrite"]
    gs_def_p = pipes["gs_pdfwrite_default"]
    gs_hard_p = pipes["gs_pdfwrite_hardened"]
    gs_img_p = pipes["gs_pdfimage24_raster"]

    qpdf_verb = "purged only" if qpdf_p["threats_purged"] < qpdf_p["threats_total"] else "purged"
    gs_hard_search_clause = (
        f"while preserving **{gs_hard_p['searchable_count']}/{s['total_fixtures']}** searchable text"
        if gs_hard_p["searchable_count"] > 0
        else f"with **{gs_hard_p['searchable_count']}/{s['total_fixtures']}** searchable text"
    )

    lines = [
        "# Phase 4 PDF Sanitization, Metadata-Scrubbing & Active-Threat Survival Study",
        "",
        (
            f"> **Measured Host Environment**: {qpdf_env} · {gs_env} · {txt_env} · {py_env}. "
            f"Machine-readable data: [`pdf-sanitization-pipeline-study.json`](pdf-sanitization-pipeline-study.json)."
        ),
        "",
        (
            f"Across **{s['threat_fixtures']}** deterministic synthetic PDF hidden-data and active-threat fixtures "
            f"(plus **{s['benign_controls']}** clean searchable control, **{s['total_pipeline_runs']}** live CLI runs), "
            f"`qpdf` structural rewrite {qpdf_verb} **{qpdf_p['threats_purged']}/{qpdf_p['threats_total']}** "
            f"(`{qpdf_p['purge_rate_pct']}%`), default Ghostscript `pdfwrite` purged "
            f"**{gs_def_p['threats_purged']}/{gs_def_p['threats_total']}** (`{gs_def_p['purge_rate_pct']}%`), "
            f"hardened Ghostscript `pdfwrite` (`-dUseCropBox -dDOPDFMARKS=false -dPreserveAnnots=false -dPreserveMarkedContent=false`) "
            f"purged **{gs_hard_p['threats_purged']}/{gs_hard_p['threats_total']}** (`{gs_hard_p['purge_rate_pct']}%`) "
            f"{gs_hard_search_clause}, and Ghostscript `pdfimage24` (`150 DPI` rasterization) purged "
            f"**{gs_img_p['threats_purged']}/{gs_img_p['threats_total']}** (`{gs_img_p['purge_rate_pct']}%`) "
            f"with **{gs_img_p['searchable_count']}/{s['total_fixtures']}** text searchability and "
            f"**`{gs_img_p['median_size_ratio']}×`** median file-size ratio."
        ),
        "",
        "## 1. Pipeline-Level Comparison Matrix",
        "",
        "| Remediation Pipeline | Threats Purged | Threats Still Leaking | Searchable Text (`pdftotext`) | `qpdf` Valid | Benign Control | Median Size Ratio |",
        "| --- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for pid in PIPELINE_IDS:
        p = pipes[pid]
        purged_cell = _md_code(f"{p['threats_purged']}/{p['threats_total']} ({p['purge_rate_pct']}%)")
        leaked_cell = _md_code(f"{p['threats_leaked']}/{p['threats_total']}")
        search_cell = _md_code(f"{p['searchable_count']}/{s['total_fixtures']} ({p['searchable_rate_pct']}%)")
        qpdf_cell = _md_code(f"{p['qpdf_valid_count']}/{s['total_fixtures']}")
        ctrl_cell = _md_code(f"{p['benign_controls_clean']}/{s['benign_controls']} clean")
        ratio_cell = _md_code(f"{p['median_size_ratio']}x")
        lines.append(
            f"| {_md_code(pid)} ({_md_escape(p['label'])}) | **{purged_cell}** | {leaked_cell} | {search_cell} | {qpdf_cell} | {ctrl_cell} | {ratio_cell} |"
        )

    lines.extend([
        "",
        f"## 2. Per-Fixture Threat Survival Matrix (`{s['total_fixtures']}` Deterministic PDFs × `{s['pipeline_count']}` Pipelines)",
        "",
        "| Fixture ID | Class | Original | `qpdf_rewrite` | `gs_pdfwrite_default` | `gs_pdfwrite_hardened` | `gs_pdfimage24_raster` | Gate | Description |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ])

    for f in fixtures:
        is_ctrl = f["group"] == "benign_control"

        def _cell(entry: dict) -> str:
            if is_ctrl:
                leak_s = "LEAK" if entry["canary_detected"] else "CLEAN"
                txt_s = "searchable" if entry["visible_text_searchable"] else "no-text"
                return f"{leak_s} ({_md_code(txt_s)})"
            return "**LEAK**" if entry["canary_detected"] else "PURGED"

        orig_c = _cell(f["baseline"])
        p_cells = [_cell(f["pipelines"][pid]) for pid in PIPELINE_IDS]
        gate = "PASS" if _fixture_internally_passes(f, require_flag_true=True) else "FAIL"
        lines.append(
            f"| {_md_code(f['id'])} | {_md_code(f['threat_class'])} | {orig_c} | {' | '.join(p_cells)} | {gate} | {_md_escape(f['description'])} |"
        )

    gs_def_leaks_md = ", ".join(_md_code(i) for i in gs_def_p["leaked_fixture_ids"]) if gs_def_p["leaked_fixture_ids"] else "none"
    gs_hard_leaks_md = ", ".join(_md_code(i) for i in gs_hard_p["leaked_fixture_ids"]) if gs_hard_p["leaked_fixture_ids"] else "none"
    qpdf_purged_md = ", ".join(_md_code(i) for i in qpdf_p["purged_fixture_ids"]) if qpdf_p["purged_fixture_ids"] else "none"

    qpdf_takeaway = (
        f"- **`qpdf` structural rewrite**: Purged **{qpdf_p['threats_purged']}/{qpdf_p['threats_total']}** "
        f"threat fixtures ({qpdf_purged_md}) and left **{qpdf_p['threats_leaked']}/{qpdf_p['threats_total']}** "
        f"reachable hidden-data/active-threat classes intact."
    )
    gs_def_takeaway = (
        f"- **Default Ghostscript `pdfwrite`**: Purged **{gs_def_p['threats_purged']}/{gs_def_p['threats_total']}** "
        f"and left **{gs_def_p['threats_leaked']}/{gs_def_p['threats_total']}** threats intact ({gs_def_leaks_md})."
    )
    gs_hard_delta = (
        f"improved purge coverage from **{gs_def_p['threats_purged']}/{gs_def_p['threats_total']}** to "
        f"**{gs_hard_p['threats_purged']}/{gs_hard_p['threats_total']}**"
        if gs_hard_p["threats_purged"] > gs_def_p["threats_purged"]
        else f"recorded **{gs_hard_p['threats_purged']}/{gs_hard_p['threats_total']}** threats purged"
    )
    gs_hard_search_t = (
        f"while keeping **{gs_hard_p['searchable_count']}/{s['total_fixtures']}** text searchable"
        if gs_hard_p["searchable_count"] > 0
        else f"with **{gs_hard_p['searchable_count']}/{s['total_fixtures']}** text searchable"
    )
    gs_hard_takeaway = (
        f"- **Hardened Ghostscript `pdfwrite` (`-dUseCropBox -dDOPDFMARKS=false -dPreserveAnnots=false "
        f"-dPreserveMarkedContent=false`)**: {gs_hard_delta} {gs_hard_search_t}, with "
        f"**{gs_hard_p['threats_leaked']}/{gs_hard_p['threats_total']}** classes still leaking ({gs_hard_leaks_md})."
    )
    gs_img_takeaway = (
        f"- **Full pixel rasterization (`pdfimage24`, `150 DPI`)**: Purged "
        f"**{gs_img_p['threats_purged']}/{gs_img_p['threats_total']}** threats (`{gs_img_p['purge_rate_pct']}%`), "
        f"with **{gs_img_p['searchable_count']}/{s['total_fixtures']}** `pdftotext` searchability and "
        f"**`{gs_img_p['median_size_ratio']}×`** median file-size ratio."
    )

    lines.extend([
        "",
        "## 3. Key Engineering Takeaways & Measurement Boundaries",
        "",
        qpdf_takeaway,
        gs_def_takeaway,
        gs_hard_takeaway,
        gs_img_takeaway,
        (
            "- **Scope boundary**: Results reflect the recorded host versions of `qpdf`, `gs`, and `pdftotext` on "
            "synthetic PDF 1.7 fixtures (no third-party documents, no OCR post-pass on rasterized outputs, and no "
            "commercial PDF redaction suites)."
        ),
        (
            f"- **Verification gate**: Overall Phase 4 study verification = "
            f"**{'PASS' if s['verification_passed'] else 'FAIL'}** "
            f"(`{s['fixtures_passed_count']}/{s['total_fixtures']}` fixtures passed, "
            f"`{s['baseline_threats_detected']}/{s['threat_fixtures']}` baseline threats detected, "
            f"`{s['baseline_controls_clean']}/{s['benign_controls']}` clean controls)."
        ),
        "",
        "## 4. Reproduce Locally",
        "",
        "```bash",
        f"# Re-run live {s['total_fixtures']}-fixture x {s['pipeline_count']}-pipeline study (qpdf + Ghostscript + pdftotext)",
        "python3 scripts/run_pdf_sanitization_pipeline_study.py",
        "",
        "# Re-run live study without overwriting committed results/",
        "python3 scripts/run_pdf_sanitization_pipeline_study.py --no-write",
        "",
        "# Verify committed JSON invariants and byte-exact Markdown sync without re-running CLIs",
        "python3 scripts/run_pdf_sanitization_pipeline_study.py --check",
        "```",
        "",
    ])
    return "\n".join(lines)


def _dicts_type_strict_equal(a: object, b: object) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_dicts_type_strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_dicts_type_strict_equal(x, y) for x, y in zip(a, b))
    return a == b


def verify_committed_artifacts() -> dict:
    if not OUT_JSON_PATH.is_file() or not OUT_MD_PATH.is_file():
        raise FileNotFoundError("Committed Phase 4 study artifacts are missing.")
    committed_json = json.loads(OUT_JSON_PATH.read_text(encoding="utf-8"))
    committed_md = OUT_MD_PATH.read_text(encoding="utf-8")

    if not isinstance(committed_json, dict):
        raise ValueError("Committed Phase 4 JSON root must be a JSON object.")
    if frozenset(committed_json.keys()) != EXPECTED_ROOT_KEYS:
        raise ValueError("Committed Phase 4 JSON root keys do not match expected schema.")
    if committed_json.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"Unexpected schema_version: {committed_json.get('schema_version')!r}")
    if committed_json.get("study") != STUDY_NAME:
        raise ValueError(f"Unexpected study identifier: {committed_json.get('study')!r}")
    env = committed_json.get("environment")
    if (
        not isinstance(env, dict)
        or frozenset(env.keys()) != EXPECTED_ENV_KEYS
        or not all(isinstance(env.get(k), str) and env[k].strip() for k in REQUIRED_ENV_KEYS)
    ):
        raise ValueError("Committed Phase 4 JSON has missing or invalid environment metadata.")

    fixtures = committed_json.get("fixtures")
    if not isinstance(fixtures, list) or not all(isinstance(f, dict) for f in fixtures):
        raise ValueError("Committed Phase 4 JSON missing valid fixtures object list.")
    if [f.get("id") for f in fixtures] != [s[0] for s in FIXTURE_SPECS]:
        raise ValueError("Committed Phase 4 JSON fixtures do not match canonical FIXTURE_SPECS order.")

    expected_blobs = build_study_pdf_blobs()
    specs_by_id = {s[0]: s for s in FIXTURE_SPECS}
    for f in fixtures:
        fid = f["id"]
        if frozenset(f.keys()) != EXPECTED_FIXTURE_KEYS:
            raise ValueError(f"Committed fixture keys do not match expected schema for {fid}")
        spec = specs_by_id[fid]
        blob = expected_blobs[fid]
        if (
            not _is_int(f.get("input_bytes"))
            or f["input_bytes"] != len(blob)
            or not isinstance(f.get("input_sha256"), str)
            or f["input_sha256"] != _sha256_bytes(blob)
        ):
            raise ValueError(f"Committed input_bytes/input_sha256 drift for {fid}")
        if (
            f.get("group") != spec[1]
            or f.get("threat_class") != spec[2]
            or f.get("canary") != spec[3]
            or f.get("visible_text") != spec[4]
            or f.get("expect_baseline_leak") is not spec[5]
            or f.get("description") != spec[6]
        ):
            raise ValueError(f"Committed spec metadata drift for {fid}")
        raw_has_canary = _canary_in_bytes(blob, spec[3])
        if raw_has_canary is not spec[5]:
            raise ValueError(f"Materialized PDF blob baseline canary expectation failed for {fid}")
        baseline = f.get("baseline")
        if not isinstance(baseline, dict) or not isinstance(baseline.get("detection_channels"), list):
            raise ValueError(f"Committed baseline object invalid for {fid}")
        if ("raw_pdf" in baseline["detection_channels"]) is not raw_has_canary:
            raise ValueError(f"Committed baseline detection_channels contradicts raw_pdf bytes for {fid}")
        if f.get("fixture_passed") is not _fixture_internally_passes(f, require_flag_true=False):
            raise ValueError(f"Committed fixture_passed flag inconsistent for {fid}")

    recomputed = evaluate_study_summary(fixtures, env)
    if not _dicts_type_strict_equal(committed_json.get("summary"), recomputed["summary"]):
        raise ValueError("Committed Phase 4 JSON summary does not match recomputed aggregates.")
    if not _dicts_type_strict_equal(committed_json.get("pipelines"), recomputed["pipelines"]):
        raise ValueError("Committed Phase 4 JSON pipelines summary does not match recomputed aggregates.")
    if not recomputed["summary"]["verification_passed"]:
        raise ValueError("Committed Phase 4 JSON verification_passed is False.")

    expected_md = render_sanitization_study_markdown(committed_json)
    if committed_md != expected_md:
        raise ValueError("Committed Phase 4 Markdown report does not match deterministic renderer byte-for-byte.")
    return committed_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 4 PDF Sanitization Pipeline Survival Study")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed JSON invariants and byte-exact Markdown sync without running external CLIs.",
    )
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="Run live sanitization pipeline study without overwriting committed results/ artifacts.",
    )
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("FAIL: --check and --no-write cannot be combined.", file=sys.stderr)
        return 1

    if args.check:
        try:
            rep = verify_committed_artifacts()
        except (AttributeError, FileNotFoundError, ValueError, json.JSONDecodeError, KeyError, TypeError) as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        s = rep["summary"]
        p = rep["pipelines"]
        t = s["threat_fixtures"]
        print(
            f"OK: committed Phase 4 study verified ({s['total_fixtures']} fixtures x {s['pipeline_count']} pipelines; "
            f"purged qpdf={p['qpdf_rewrite']['threats_purged']}/{t}, "
            f"gs_def={p['gs_pdfwrite_default']['threats_purged']}/{t}, "
            f"gs_hard={p['gs_pdfwrite_hardened']['threats_purged']}/{t}, "
            f"gs_raster={p['gs_pdfimage24_raster']['threats_purged']}/{t})."
        )
        return 0

    rep = run_pdf_sanitization_pipeline_study(write_reports=not args.no_write)
    s = rep["summary"]
    p = rep["pipelines"]
    t = s["threat_fixtures"]
    print(
        f"PHASE 4 PDF SANITIZATION STUDY: passed={s['verification_passed']} "
        f"({s['fixtures_passed_count']}/{s['total_fixtures']} fixtures, "
        f"purged qpdf={p['qpdf_rewrite']['threats_purged']}/{t}, "
        f"gs_def={p['gs_pdfwrite_default']['threats_purged']}/{t}, "
        f"gs_hard={p['gs_pdfwrite_hardened']['threats_purged']}/{t}, "
        f"gs_raster={p['gs_pdfimage24_raster']['threats_purged']}/{t})"
    )
    return 0 if s["verification_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
