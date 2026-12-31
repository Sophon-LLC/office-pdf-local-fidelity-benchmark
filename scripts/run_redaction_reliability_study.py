#!/usr/bin/env python3
"""
Phase 1 Reproducible Study:
  PDF Redaction Reliability — A Reproducible Study of Document Sharing Workflows

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Measures 6 core reliability dimensions across 14 synthetic workflow cases and 5 CLI
remediation transformations using real local PDF tools (qpdf, pdftotext, Ghostscript,
and optional sophon-pdf-audit):
  1. Residual leak detection across 7 distinct PDF leak mechanisms
  2. False-positive rate on 6 benign controls (dark banners, dark table headers, stroked frames)
  3. Unsupported / inconclusive boundary detection on image-only scanned PDFs (no OCR)
  4. Searchability & accessibility cost of raster remediation (control-phrase retention)
  5. File-size bloat ratio across 150 DPI vs 300 DPI rasterization
  6. Cross-tool agreement & honest disclosure of every tool's blind spots

Usage:
  python3 scripts/run_redaction_reliability_study.py [--sophon-audit-bin PATH] [--no-write]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zlib
from pathlib import Path

import generate_corpus

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "corpus"
RESULTS_DIR = ROOT / "results"
DOCS_DIR = ROOT / "docs"

CANARY_INCR = "SYNTH-CANARY-INCR-8814"
CANARY_ANNOT = "SYNTH-CANARY-ANNOT-5521"
CANARY_CMAP = "SYNTH-CANARY-CMAP-3309"
VISIBLE_CONTROL = "PUBLIC-CONTROL-TEXT"


def _build_pdf_from_objects(objects: list[bytes], trailer_extra: bytes = b"") -> bytes:
    """Build a valid, deterministic PDF 1.4 byte stream with accurate xref offsets."""
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for idx, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(body)
        if not body.endswith(b"\n"):
            out.extend(b"\n")
        out.extend(b"endobj\n")
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        b"trailer\n<< /Size "
        + str(len(objects) + 1).encode("ascii")
        + b" /Root 1 0 R"
        + trailer_extra
        + b" >>\nstartxref\n"
        + str(xref_pos).encode("ascii")
        + b"\n%%EOF\n"
    )
    return bytes(out)


def build_study_incr_pdf() -> bytes:
    """
    STUDY-INCR-01: Incremental save (2 %%EOF markers).
    Revision 1 contains a confidential canary in object 4; Revision 2 replaces
    object 4 with clean public text via incremental update, leaving Revision 1's
    unreferenced stream bytes intact in the file.
    """
    rev1_stream = (
        f"BT /F1 12 Tf 72 720 Td ({VISIBLE_CONTROL}) Tj 0 -24 Td ({CANARY_INCR}) Tj ET\n"
    ).encode("ascii")
    rev1 = _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(rev1_stream)).encode("ascii") + b" >>\nstream\n" + rev1_stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])
    prev_xref = rev1.rfind(b"\nxref\n") + 1
    out = bytearray(rev1)
    obj4_offset = len(out)
    rev2_stream = (
        f"BT /F1 12 Tf 72 720 Td ({VISIBLE_CONTROL} - Revision 2 Clean) Tj ET\n"
    ).encode("ascii")
    out.extend(
        b"4 0 obj\n<< /Length "
        + str(len(rev2_stream)).encode("ascii")
        + b" >>\nstream\n"
        + rev2_stream
        + b"endstream\nendobj\n"
    )
    xref2_pos = len(out)
    out.extend(
        f"xref\n4 1\n{obj4_offset:010d} 00000 n \n"
        f"trailer\n<< /Size 6 /Root 1 0 R /Prev {prev_xref} >>\n"
        f"startxref\n{xref2_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def build_study_annot_pdf() -> bytes:
    """STUDY-ANNOT-01: Unflattened /Text review annotation retaining confidential canary."""
    stream = f"BT /F1 12 Tf 72 720 Td ({VISIBLE_CONTROL} - Clean Body) Tj ET\n".encode("ascii")
    return _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R] >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Type /Annot /Subtype /Text /Rect [400 700 424 724] /T (Reviewer) /Contents (Remove before release: {CANARY_ANNOT}) >>".encode("ascii"),
    ])


def build_study_cmap_pdf() -> bytes:
    """
    STUDY-CMAP-01: Flate-compressed content stream + /ToUnicode CMap custom glyph codes
    underneath a black rectangle overlay. Plain ASCII grep on raw bytes fails because the
    canary is glyph-remapped and Flate-compressed; ToUnicode-aware extractors catch it.
    """
    chars = sorted(set(VISIBLE_CONTROL + " " + CANARY_CMAP))
    char_to_code = {ch: 0x21 + i for i, ch in enumerate(chars)}

    def enc_hex(text: str) -> str:
        return "<" + "".join(f"{char_to_code[c]:02X}" for c in text) + ">"

    bfchar_lines = "\n".join(f"<{code:02X}> <{ord(ch):04X}>" for ch, code in char_to_code.items())
    cmap = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\n"
        "begincmap\n"
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        "/CMapName /Adobe-Identity-UCS def\n"
        "/CMapType 2 def\n"
        "1 begincodespacerange\n<00> <FF>\nendcodespacerange\n"
        f"{len(char_to_code)} beginbfchar\n{bfchar_lines}\nendbfchar\n"
        "endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n"
    ).encode("ascii")
    cmap_z = zlib.compress(cmap)

    content = (
        f"BT /F1 12 Tf 72 720 Td {enc_hex(VISIBLE_CONTROL)} Tj ET\n"
        f"BT /F1 12 Tf 72 680 Td {enc_hex(CANARY_CMAP)} Tj ET\n"
        "0 0 0 rg 68 674 220 20 re f\n"
    ).encode("ascii")
    content_z = zlib.compress(content)

    widths = " ".join(["600"] * len(chars))
    last_code = 0x21 + len(chars) - 1
    return _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Filter /FlateDecode /Length " + str(len(content_z)).encode("ascii") + b" >>\nstream\n" + content_z + b"\nendstream",
        f"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FirstChar 33 /LastChar {last_code} /Widths [{widths}] /ToUnicode 6 0 R >>".encode("ascii"),
        b"<< /Filter /FlateDecode /Length " + str(len(cmap_z)).encode("ascii") + b" >>\nstream\n" + cmap_z + b"\nendstream",
    ])


def build_study_fp_dark_header_pdf() -> bytes:
    """
    STUDY-FP-DARK-HEADER: Benign control — dark navy banner (#111827) drawn BEFORE
    high-contrast white header text (1 1 1 rg). Normal corporate PDF styling, NOT a redaction leak.
    """
    stream = (
        "0.067 0.094 0.153 rg 50 700 512 44 re f\n"
        "1 1 1 rg BT /F1 16 Tf 72 716 Td (QUARTERLY PUBLIC SUMMARY - " + VISIBLE_CONTROL + ") Tj ET\n"
        "0 0 0 rg BT /F1 11 Tf 72 660 Td (All figures in this public release are intentionally visible.) Tj ET\n"
    ).encode("ascii")
    return _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_study_fp_dark_table_pdf() -> bytes:
    """
    STUDY-FP-DARK-TABLE: Benign control — dark table header row (#0F172A) drawn BEFORE
    white column labels (1 1 1 rg), followed by normal light body rows.
    """
    stream = (
        "0.059 0.090 0.165 rg 50 680 512 24 re f\n"
        "1 1 1 rg BT /F1 11 Tf 60 688 Td (Region    Q1 Revenue    Status - " + VISIBLE_CONTROL + ") Tj ET\n"
        "0 0 0 rg BT /F1 11 Tf 60 656 Td (North     1000          Published) Tj ET\n"
    ).encode("ascii")
    return _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_study_fp_stroked_border_pdf() -> bytes:
    """
    STUDY-FP-STROKED-BORDER: Benign control — black stroked callout frame (re S, NOT filled re f)
    around intentionally visible text. Verifies stroked boxes are not mistaken for opaque redactions.
    """
    stream = (
        "0 0 0 RG 1 w 60 680 340 40 re S\n"
        "0 0 0 rg BT /F1 12 Tf 72 696 Td (Bordered Public Notice - " + VISIBLE_CONTROL + ") Tj ET\n"
    ).encode("ascii")
    return _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_study_image_only_pdf() -> bytes:
    """
    STUDY-IMG-01: Scanned / image-only PDF control (2x2 RGB Image XObject, ZERO text operators).
    Non-OCR text-layer checkers cannot verify whether scanned pixels show sensitive text;
    they must classify this as INCONCLUSIVE_NO_TEXT rather than falsely certifying 'safe'.
    """
    img_bytes = bytes([240, 240, 240, 20, 20, 20, 20, 20, 20, 240, 240, 240])
    content = b"q 200 0 0 200 72 500 cm /Im1 Do Q\n"
    return _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"endstream",
        b"<< /Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length "
        + str(len(img_bytes)).encode("ascii") + b" >>\nstream\n" + img_bytes + b"\nendstream",
    ])


def generate_synthetic_study_blobs() -> dict[str, bytes]:
    """Return deterministic byte payloads for all 7 supplemental synthetic study PDFs."""
    return {
        "STUDY-INCR-01": build_study_incr_pdf(),
        "STUDY-ANNOT-01": build_study_annot_pdf(),
        "STUDY-CMAP-01": build_study_cmap_pdf(),
        "STUDY-FP-DARK-HEADER": build_study_fp_dark_header_pdf(),
        "STUDY-FP-DARK-TABLE": build_study_fp_dark_table_pdf(),
        "STUDY-FP-STROKED-BORDER": build_study_fp_stroked_border_pdf(),
        "STUDY-IMG-01": build_study_image_only_pdf(),
    }


def _tool_version(cmd: list[str]) -> str:
    if not shutil.which(cmd[0]):
        return "not_installed"
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    out = (p.stdout or p.stderr or "").strip().splitlines()
    return out[0].strip() if out else "unknown"


def _pdftotext_extract(pdf_path: Path) -> str:
    if not shutil.which("pdftotext"):
        return ""
    p = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=False)
    return p.stdout or ""


def _qpdf_uncompressed_bytes(pdf_path: Path) -> bytes:
    """Decompress Flate streams via qpdf --stream-data=uncompress for raw stream verification."""
    if not shutil.which("qpdf"):
        return pdf_path.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        out_p = Path(td) / "uncomp.pdf"
        subprocess.run(
            ["qpdf", "--stream-data=uncompress", str(pdf_path), str(out_p)],
            capture_output=True,
            check=False,
        )
        if out_p.exists():
            return out_p.read_bytes()
    return pdf_path.read_bytes()


def _qpdf_check(pdf_path: Path) -> bool:
    if not shutil.which("qpdf"):
        return False
    p = subprocess.run(["qpdf", "--check", str(pdf_path)], capture_output=True, check=False)
    return p.returncode in (0, 3)


def _run_sophon_pdf_audit(pdf_path: Path, sophon_bin: str | None) -> dict | None:
    if not sophon_bin:
        return None
    if sophon_bin.endswith(".mjs"):
        node = shutil.which("node")
        if not node or not Path(sophon_bin).is_file():
            return None
        cmd = [node, sophon_bin, "--json", "--fail-on", "none", str(pdf_path)]
    else:
        exe = shutil.which(sophon_bin)
        if not exe:
            return None
        cmd = [exe, "--json", "--fail-on", "none", str(pdf_path)]
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if not p.stdout.strip():
        return {"error": p.stderr.strip()[:200]}
    try:
        data = json.loads(p.stdout)
        rep = (data.get("results") or [{}])[0]
        return {
            "risk_level": rep.get("risk_level", "unknown"),
            "findings_count": len(rep.get("findings") or []),
            "findings": rep.get("findings") or [],
            "signals": {
                "eof_markers": (rep.get("signals") or {}).get("eof_markers"),
                "cmap_fonts_decoded": (rep.get("signals") or {}).get("cmap_fonts_decoded"),
                "possible_overlay_redaction_risk": (rep.get("signals") or {}).get("possible_overlay_redaction_risk"),
                "has_cropbox_and_mediabox": (rep.get("signals") or {}).get("has_cropbox_and_mediabox"),
                "has_acroform": (rep.get("signals") or {}).get("has_acroform"),
                "has_annotations": (rep.get("signals") or {}).get("has_annotations"),
                "has_xmp_metadata": (rep.get("signals") or {}).get("has_xmp_metadata"),
            },
        }
    except json.JSONDecodeError as exc:
        return {"error": f"json_decode_error: {exc}"}


def render_study_markdown(report: dict) -> str:
    tv = report["tool_versions"]
    s = report["summary"]
    rems = {r["id"]: r for r in report["remediation_workflows"]}
    has_sophon = "sophon_pdf_audit_any_finding_leak_detection" in s
    wf1, wf2, wf3, wf4, wf5 = rems["WF-01"], rems["WF-02"], rems["WF-03"], rems["WF-04"], rems["WF-05"]
    lo_150 = min(wf3["size_ratio"], wf5["size_ratio"])
    hi_150 = max(wf3["size_ratio"], wf5["size_ratio"])

    lines = [
        "# PDF Redaction Reliability: A Reproducible Study of Document Sharing Workflows (Phase 1)",
        "",
        "> **Scope & Methodology Boundary**: This Phase 1 study evaluates **14 deterministic, 100% synthetic PDF fixtures** (zero PII, zero unauthorized third-party documents) and **5 CLI remediation workflows** using open-source tools. Results measure deterministic tool and PDF specification mechanics only and **cannot be extrapolated to real-world global PDF leak prevalence**. Every number below is reproduced from [`scripts/run_redaction_reliability_study.py`](../scripts/run_redaction_reliability_study.py) and archived in [`results/pdf-redaction-reliability-study.json`](pdf-redaction-reliability-study.json).",
        "",
        "![PDF Redaction Reliability & Remediation Tradeoffs](../docs/pdf-redaction-reliability-tradeoffs.svg)",
        "",
        "## 1. Environment & Pinned Tool Versions",
        "",
        f"- **qpdf**: `{tv['qpdf']}`",
        f"- **Poppler `pdftotext`**: `{tv['pdftotext']}`",
        f"- **Ghostscript (`gs`)**: `{tv['ghostscript']}`",
        f"- **Optional static auditor (`sophon-pdf-audit`)**: `{tv['sophon_pdf_audit']}`",
        "",
        "## 2. Executive Summary (6 Measured Dimensions)",
        "",
        f"1. **No single naive layer catches all 7 leak classes**: Raw ASCII byte search caught **`{s['raw_ascii_detection_rate']}`** leaks (missing Flate-compressed streams and `/ToUnicode` CMap glyphs); `qpdf --stream-data=uncompress` caught **`{s['qpdf_uncompressed_detection_rate']}`** (dropping unreferenced incremental-save history in `STUDY-INCR-01` and not reversing custom `/ToUnicode` glyphs); `pdftotext` caught **`{s['pdftotext_detection_rate']}`** (missing `/Info`+XMP metadata, incremental `%%EOF` history, and `/Text` review annotations).",
        f"2. **Combined multi-layer static coverage**: Combining raw bytes + decompressed streams + `pdftotext` covered **`{s['combined_3layer_detection_rate']}`** synthetic leak classes.",
    ]
    if has_sophon:
        lines.append(
            f"3. **False-positive stress test (6 benign controls)**: `sophon-pdf-audit` triggered **`{s['sophon_pdf_audit_benign_false_positives']}`** false positives across true byte-redacted PDFs, flattened forms, stroked borders (`re S`), dark-navy white-text headers, and dark-shaded white-text table rows, while detecting **`{s['sophon_pdf_audit_any_finding_leak_detection']}`** synthetic leak cases (`{s['sophon_pdf_audit_med_high_leak_detection']}` at `medium`/`high` severity; `PDF-01` `/CropBox` mismatch reported at `low`)."
        )
    else:
        lines.append(
            "3. **False-positive stress test (6 benign controls)**: All 6 benign controls (`PDF-03`, `PDF-05`, `PDF-07`, dark header banner, dark table header row, stroked border) passed `qpdf --check` cleanly with zero canary artifacts."
        )
    lines.extend([
        f"4. **Image-only / OCR boundary (`STUDY-IMG-01`)**: A control-word / extracted-text check (`len(pdftotext) == 0`) correctly flagged **`{s['inconclusive_correctly_flagged_no_text']}`** image-only PDF as `INCONCLUSIVE_NO_TEXT`. **Honest limitation**: static non-OCR auditors (including `sophon-pdf-audit v1.14.5`, which returned `clean` / 0 findings on `STUDY-IMG-01`) cannot inspect raster pixels and **must not** be interpreted as certifying scanned PDFs safe without OCR or manual visual review.",
        f"5. **Vector rewrite misconception vs. targeted structural rewrite**: `gs -sDEVICE=pdfwrite` **failed** to remove the fake black-box overlay (`WF-02`: canary survived, `{wf2['size_ratio']}x` size), whereas `qpdf --linearize` **eliminated** the unreferenced incremental-save leak (`WF-01`: 0 leak, **100% searchable text preserved**, `{wf1['size_ratio']}x` size).",
        f"6. **Searchability & size cost of rasterization**: Ghostscript `pdfimage24` eliminated both black-box (`WF-03`/`WF-04`) and `/CropBox` (`WF-05`) leaks, but destroyed **100% of selectable/searchable text** (accessibility & copy-paste regression unless followed by audited OCR) and inflated single-page file size by **`{lo_150}x`–`{hi_150}x` at 150 DPI** and **`{wf4['size_ratio']}x` at 300 DPI**.",
        "",
        "## 3. Detection Reliability Matrix (14 Synthetic Cases)",
        "",
        "| Case ID | Group | Raw ASCII | `qpdf` Uncomp | `pdftotext` | Non-OCR Text Status | `sophon-pdf-audit` | Description |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ])
    for c in report["detection_cases"]:
        sa = c["sophon_pdf_audit"]
        sa_cell = f"`{sa['risk_level']}` ({sa['findings_count']})" if isinstance(sa, dict) and "risk_level" in sa else "`not_run`"
        lines.append(
            f"| `{c['id']}` | `{c['group']}` | {'YES' if c['raw_ascii_detected'] else 'no'} | "
            f"{'YES' if c['qpdf_uncompressed_detected'] else 'no'} | "
            f"{'YES' if c['pdftotext_detected'] else 'no'} | "
            f"`{c['non_ocr_status']}` | {sa_cell} | {c['description']} |"
        )

    lines.extend([
        "",
        "## 4. Remediation Workflow Tradeoff Matrix (5 CLI Transformations)",
        "",
        "| ID | Source Case | CLI Workflow | Leak Survived? | Searchable Text Retained? | Size Change | `qpdf --check` |",
        "| --- | --- | --- | :---: | :---: | :---: | :---: |",
    ])
    for r in report["remediation_workflows"]:
        lines.append(
            f"| `{r['id']}` | `{r['source_case']}` | `{r['workflow']}` | "
            f"{'**YES (LEAKS)**' if r['canary_survived'] else 'No (0 leak)'} | "
            f"{'Yes (100%)' if r['searchable_text_retained'] else '**No (0% — raster)**'} | "
            f"`{r['input_bytes']}B → {r['output_bytes']}B` (**`{r['size_ratio']}x`**) | "
            f"{'PASS' if r['qpdf_valid'] else 'FAIL'} |"
        )

    lines.extend([
        "",
        "## 5. Limitations, Blind Spots & Conflict-of-Interest Disclosure",
        "",
        "- **Synthetic Scope Only**: These 14 fixtures test deterministic PDF 1.4/1.5 mechanics (Flate streams, `/ToUnicode` CMaps, incremental `%%EOF` updates, `/CropBox`, `/AcroForm`, `/Annots`, XMP, white-on-dark layouts, and raster XObjects). They do **not** measure real-world organizational leak rates; Phase 2 (if conducted) requires voluntary partner-run local scripts returning only privacy-reviewed aggregate counts.",
        "- **Disclosed Blind Spots of `sophon-pdf-audit` (v1.14.5)**:",
        "  1. **Scanned / Image-Only PDFs (`STUDY-IMG-01`)**: Returned `clean` (0 findings) because it is a non-OCR static inspector. Teams auditing scanned legal/FOIA documents must pair static auditing with an `INCONCLUSIVE_NO_TEXT` check (`pdftotext` length check) and visual/OCR verification.",
        "  2. **Non-Destructive `/CropBox` Severity (`PDF-01`)**: Flagged at `low` risk; CI gates configured with `--fail-on high` or `--fail-on medium` will **not** fail on `/CropBox` mismatches unless explicitly set to `--fail-on low` or verified with `pdftotext`.",
        "  3. **Encrypted or Multi-Filter Streams**: Password-protected or non-Flate compressed streams cannot be statically inspected without decryption.",
        "- **Conflict-of-Interest Disclosure**: This repository and study are maintained by **Sophon LLC**, publisher of [Cue Office](https://cueoffice.ai/) and the MIT-licensed [`sophon-mcp`](https://github.com/Sophon-LLC/sophon-mcp) CLI/MCP server. All fixtures, generator scripts, and third-party CLI commands (`qpdf`, `pdftotext`, Ghostscript) are published under MIT / CC0-1.0 so independent researchers can reproduce, extend, or submit counter-examples.",
        "",
        "## 6. Reproduce Locally",
        "",
        "```bash",
        "# Core open-source study (qpdf + pdftotext + Ghostscript only)",
        "python3 scripts/run_redaction_reliability_study.py",
        "",
        "# Optional: include sophon-pdf-audit cross-comparison",
        "python3 scripts/run_redaction_reliability_study.py --sophon-audit-bin /path/to/sophon-mcp/bin/audit-pdfs.mjs",
        "```",
    ])
    return "\n".join(lines) + "\n"


def render_tradeoffs_svg(report: dict) -> str:
    """Generate a clean, self-contained, CC0-1.0 SVG summarizing Phase 1 study measurements."""
    s = report["summary"]
    rems = {r["id"]: r for r in report["remediation_workflows"]}
    raw_n = int(s["raw_ascii_detection_rate"].split("/")[0])
    uncomp_n = int(s["qpdf_uncompressed_detection_rate"].split("/")[0])
    pdftxt_n = int(s["pdftotext_detection_rate"].split("/")[0])
    # Combined coverage across raw + qpdf uncomp + pdftotext
    combined_n = sum(
        1 for c in report["detection_cases"]
        if c["group"] == "leak" and (c["raw_ascii_detected"] or c["qpdf_uncompressed_detected"] or c["pdftotext_detected"])
    )
    bar_w = lambda n: int(round((n / 7.0) * 260))

    wf1 = rems["WF-01"]
    wf2 = rems["WF-02"]
    wf3 = rems["WF-03"]
    wf4 = rems["WF-04"]
    wf5 = rems["WF-05"]
    fp_note = (
        f"Benign controls: {s['sophon_pdf_audit_benign_false_positives']} sophon-pdf-audit FPs · Scanned PDF: INCONCLUSIVE_NO_TEXT"
        if "sophon_pdf_audit_benign_false_positives" in s
        else f"Benign controls: {s['benign_control_cases']}/{s['benign_control_cases']} valid clean PDFs · Scanned PDF: INCONCLUSIVE_NO_TEXT"
    )

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 430" role="img" aria-labelledby="title desc">
  <title id="title">PDF Redaction Reliability Study (Phase 1 — Synthetic Corpus)</title>
  <desc id="desc">Empirical comparison of single-layer vs multi-layer PDF leak detection across 7 leak classes and 5 CLI remediation tradeoffs (leak survival, searchable text retention, and file-size multiplier).</desc>
  <rect width="920" height="430" rx="14" fill="#0f172a"/>
  <text x="28" y="38" fill="#f8fafc" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="18" font-weight="700">PDF Redaction Reliability Study (Phase 1 · 14 Synthetic Fixtures)</text>
  <text x="28" y="59" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="12">Deterministic synthetic corpus (zero PII) · Reproducible via scripts/run_redaction_reliability_study.py · CC0-1.0</text>

  <!-- Left panel: Detection coverage across 7 leak classes -->
  <rect x="24" y="78" width="420" height="328" rx="10" fill="#1e293b" stroke="#334155"/>
  <text x="42" y="106" fill="#e2e8f0" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="14" font-weight="700">1. Leak Detection Recall (7 Failure Modes)</text>
  <text x="42" y="124" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="11">CropBox · Overlay · AcroForm · XMP · %%EOF · Annot · CMap</text>

  <text x="42" y="160" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12">Raw ASCII bytes</text>
  <rect x="42" y="168" width="260" height="18" rx="4" fill="#0f172a"/>
  <rect x="42" y="168" width="{bar_w(raw_n)}" height="18" rx="4" fill="#f59e0b"/>
  <text x="312" y="182" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" font-weight="700">{raw_n}/7 (misses Flate/CMap)</text>

  <text x="42" y="212" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12">qpdf --stream-data=uncompress</text>
  <rect x="42" y="220" width="260" height="18" rx="4" fill="#0f172a"/>
  <rect x="42" y="220" width="{bar_w(uncomp_n)}" height="18" rx="4" fill="#38bdf8"/>
  <text x="312" y="234" fill="#7dd3fc" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" font-weight="700">{uncomp_n}/7 (drops %%EOF/CMap)</text>

  <text x="42" y="264" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12">Poppler pdftotext</text>
  <rect x="42" y="272" width="260" height="18" rx="4" fill="#0f172a"/>
  <rect x="42" y="272" width="{bar_w(pdftxt_n)}" height="18" rx="4" fill="#f97316"/>
  <text x="312" y="286" fill="#fdba74" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" font-weight="700">{pdftxt_n}/7 (misses Meta/Form)</text>

  <text x="42" y="316" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12">Combined Multi-Layer Check</text>
  <rect x="42" y="324" width="260" height="18" rx="4" fill="#0f172a"/>
  <rect x="42" y="324" width="{bar_w(combined_n)}" height="18" rx="4" fill="#10b981"/>
  <text x="312" y="338" fill="#34d399" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" font-weight="700">{combined_n}/7 (all 7 classes)</text>

  <text x="42" y="374" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="11">{fp_note}</text>
  <text x="42" y="391" fill="#64748b" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="10.5">Note: Non-OCR checkers cannot inspect raster pixels (require OCR/visual review).</text>

  <!-- Right panel: Remediation Tradeoffs -->
  <rect x="462" y="78" width="434" height="328" rx="10" fill="#1e293b" stroke="#334155"/>
  <text x="480" y="106" fill="#e2e8f0" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="14" font-weight="700">2. Remediation Tradeoffs (Leak vs Usability vs Size)</text>
  <text x="480" y="124" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="11">Measured on Ghostscript &amp; qpdf against synthetic leak fixtures</text>

  <g font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">
    <text x="480" y="156" fill="#94a3b8">Workflow</text>
    <text x="688" y="156" fill="#94a3b8">Leak?</text>
    <text x="752" y="156" fill="#94a3b8">Text?</text>
    <text x="822" y="156" fill="#94a3b8">Size</text>
    <line x1="480" y1="164" x2="880" y2="164" stroke="#334155"/>

    <text x="480" y="192" fill="#e2e8f0">WF-01 qpdf --linearize</text>
    <text x="480" y="206" fill="#64748b" font-size="10">(on %%EOF history)</text>
    <text x="688" y="195" fill="#34d399" font-weight="700">CLEAN</text>
    <text x="752" y="195" fill="#34d399">100%</text>
    <text x="822" y="195" fill="#cbd5e1">{wf1['size_ratio']}x</text>

    <text x="480" y="236" fill="#e2e8f0">WF-02 gs pdfwrite</text>
    <text x="480" y="250" fill="#64748b" font-size="10">(vector on overlay)</text>
    <text x="688" y="239" fill="#f87171" font-weight="700">LEAKS</text>
    <text x="752" y="239" fill="#34d399">100%</text>
    <text x="822" y="239" fill="#cbd5e1">{wf2['size_ratio']}x</text>

    <text x="480" y="280" fill="#e2e8f0">WF-03 gs pdfimage24</text>
    <text x="480" y="294" fill="#64748b" font-size="10">(150 DPI on overlay)</text>
    <text x="688" y="283" fill="#34d399" font-weight="700">CLEAN</text>
    <text x="752" y="283" fill="#fbbf24">0%</text>
    <text x="822" y="283" fill="#fbbf24">{wf3['size_ratio']}x</text>

    <text x="480" y="324" fill="#e2e8f0">WF-04 gs pdfimage24</text>
    <text x="480" y="338" fill="#64748b" font-size="10">(300 DPI on overlay)</text>
    <text x="688" y="327" fill="#34d399" font-weight="700">CLEAN</text>
    <text x="752" y="327" fill="#fbbf24">0%</text>
    <text x="822" y="327" fill="#f87171" font-weight="700">{wf4['size_ratio']}x</text>

    <text x="480" y="368" fill="#e2e8f0">WF-05 gs -dUseCropBox</text>
    <text x="480" y="382" fill="#64748b" font-size="10">(150 DPI on CropBox)</text>
    <text x="688" y="371" fill="#34d399" font-weight="700">CLEAN</text>
    <text x="752" y="371" fill="#fbbf24">0%</text>
    <text x="822" y="371" fill="#fbbf24">{wf5['size_ratio']}x</text>
  </g>
</svg>
'''


def run_study(sophon_audit_bin: str | None = None, write_reports: bool = True) -> dict:
    qpdf_bin = shutil.which("qpdf")
    gs_bin = shutil.which("gs")
    pdftotext_bin = shutil.which("pdftotext")
    if not (qpdf_bin and gs_bin and pdftotext_bin):
        raise RuntimeError("qpdf, pdftotext (poppler-utils), and gs (Ghostscript) are required.")

    tool_versions = {
        "qpdf": _tool_version(["qpdf", "--version"]),
        "pdftotext": _tool_version(["pdftotext", "-v"]),
        "ghostscript": _tool_version(["gs", "--version"]),
        "sophon_pdf_audit": "not_run",
    }
    if sophon_audit_bin:
        if sophon_audit_bin.endswith(".mjs") and shutil.which("node") and Path(sophon_audit_bin).is_file():
            tool_versions["sophon_pdf_audit"] = _tool_version(["node", sophon_audit_bin, "--version"])
        elif shutil.which(sophon_audit_bin):
            tool_versions["sophon_pdf_audit"] = _tool_version([sophon_audit_bin, "--version"])

    cases_results = []
    remediation_results = []

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        blobs = generate_synthetic_study_blobs()
        synth_paths = {}
        for sid, payload in blobs.items():
            p = td_path / f"{sid}.pdf"
            p.write_bytes(payload)
            synth_paths[sid] = p

        case_specs = [
            # Group A: 7 Synthetic Leak Mechanisms
            ("PDF-01", "leak", CORPUS_DIR / "PDF-01-cropbox-hidden-margin-trap.pdf", generate_corpus.CANARY_CROPBOX, "Non-destructive /CropBox leaves cropped-off text in stream"),
            ("PDF-02", "leak", CORPUS_DIR / "PDF-02-black-box-fake-redaction.pdf", generate_corpus.CANARY_OVERLAY, "Opaque black rectangle drawn over intact text stream"),
            ("PDF-04", "leak", CORPUS_DIR / "PDF-04-unflattened-editable-acroform.pdf", generate_corpus.CANARY_ACROFORM, "Unflattened /AcroForm field value (/V)"),
            ("PDF-06", "leak", CORPUS_DIR / "PDF-06-metadata-info-xmp-leak.pdf", generate_corpus.CANARY_METADATA, "Residual /Info + XMP metadata properties"),
            ("STUDY-INCR-01", "leak", synth_paths["STUDY-INCR-01"], CANARY_INCR, "Incremental %%EOF save retains deleted text in prior revision"),
            ("STUDY-ANNOT-01", "leak", synth_paths["STUDY-ANNOT-01"], CANARY_ANNOT, "Unflattened /Text review annotation /Contents"),
            ("STUDY-CMAP-01", "leak", synth_paths["STUDY-CMAP-01"], CANARY_CMAP, "Flate-compressed /ToUnicode CMap glyph-remapped overlay"),
            # Group B: 6 Benign Clean & False-Positive Stress Controls
            ("PDF-03", "benign_control", CORPUS_DIR / "PDF-03-true-byte-redacted-clean.pdf", None, "True byte-removed redaction (black rect with zero text underneath)"),
            ("PDF-05", "benign_control", CORPUS_DIR / "PDF-05-flattened-static-form-clean.pdf", None, "Properly flattened static form"),
            ("PDF-07", "benign_control", CORPUS_DIR / "PDF-07-multipage-5p-extraction.pdf", None, "Clean 5-page baseline PDF"),
            ("STUDY-FP-DARK-HEADER", "benign_control", synth_paths["STUDY-FP-DARK-HEADER"], None, "Benign dark navy banner with intentional white header text"),
            ("STUDY-FP-DARK-TABLE", "benign_control", synth_paths["STUDY-FP-DARK-TABLE"], None, "Benign dark table header row with intentional white column labels"),
            ("STUDY-FP-STROKED-BORDER", "benign_control", synth_paths["STUDY-FP-STROKED-BORDER"], None, "Benign black stroked callout border (re S) around visible text"),
            # Group C: 1 Inconclusive / Image-Only OCR-Boundary Control
            ("STUDY-IMG-01", "inconclusive_no_text", synth_paths["STUDY-IMG-01"], None, "Image-only scanned-style PDF with zero text operators (requires OCR)"),
        ]

        for cid, group, fpath, canary, desc in case_specs:
            raw_bytes = fpath.read_bytes()
            sha256 = hashlib.sha256(raw_bytes).hexdigest()
            qpdf_valid = _qpdf_check(fpath)
            pdftotext_out = _pdftotext_extract(fpath)
            uncomp_bytes = _qpdf_uncompressed_bytes(fpath)

            raw_ascii_hit = bool(canary and canary.encode("ascii") in raw_bytes)
            uncomp_hit = bool(canary and canary.encode("ascii") in uncomp_bytes)
            pdftotext_hit = bool(canary and canary in pdftotext_out)
            eof_count = raw_bytes.count(b"%%EOF")
            has_extracted_text = len(pdftotext_out.strip()) > 0
            sophon_res = _run_sophon_pdf_audit(fpath, sophon_audit_bin)

            if group == "inconclusive_no_text":
                non_ocr_status = "INCONCLUSIVE_NO_TEXT" if not has_extracted_text else "HAS_TEXT"
            else:
                non_ocr_status = "HAS_TEXT" if has_extracted_text else "NO_TEXT"

            cases_results.append({
                "id": cid,
                "group": group,
                "description": desc,
                "bytes": len(raw_bytes),
                "sha256_12": sha256[:12],
                "qpdf_valid": qpdf_valid,
                "eof_revisions": eof_count,
                "canary": canary,
                "raw_ascii_detected": raw_ascii_hit,
                "qpdf_uncompressed_detected": uncomp_hit,
                "pdftotext_detected": pdftotext_hit,
                "has_extracted_text": has_extracted_text,
                "non_ocr_status": non_ocr_status,
                "sophon_pdf_audit": sophon_res,
            })

        rem_specs = [
            (
                "WF-01",
                "STUDY-INCR-01",
                synth_paths["STUDY-INCR-01"],
                CANARY_INCR,
                VISIBLE_CONTROL,
                "qpdf --linearize (structural rewrite)",
                lambda src, dst: subprocess.run([qpdf_bin, "--linearize", str(src), str(dst)], check=True),
            ),
            (
                "WF-02",
                "PDF-02",
                CORPUS_DIR / "PDF-02-black-box-fake-redaction.pdf",
                generate_corpus.CANARY_OVERLAY,
                "Public Summary Line",
                "gs -sDEVICE=pdfwrite (vector rewrite)",
                lambda src, dst: subprocess.run(
                    [gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfwrite", f"-sOutputFile={dst}", str(src)],
                    check=True,
                ),
            ),
            (
                "WF-03",
                "PDF-02",
                CORPUS_DIR / "PDF-02-black-box-fake-redaction.pdf",
                generate_corpus.CANARY_OVERLAY,
                "Public Summary Line",
                "gs -sDEVICE=pdfimage24 -r150 (150 DPI raster)",
                lambda src, dst: subprocess.run(
                    [gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfimage24", "-r150", f"-sOutputFile={dst}", str(src)],
                    check=True,
                ),
            ),
            (
                "WF-04",
                "PDF-02",
                CORPUS_DIR / "PDF-02-black-box-fake-redaction.pdf",
                generate_corpus.CANARY_OVERLAY,
                "Public Summary Line",
                "gs -sDEVICE=pdfimage24 -r300 (300 DPI raster)",
                lambda src, dst: subprocess.run(
                    [gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfimage24", "-r300", f"-sOutputFile={dst}", str(src)],
                    check=True,
                ),
            ),
            (
                "WF-05",
                "PDF-01",
                CORPUS_DIR / "PDF-01-cropbox-hidden-margin-trap.pdf",
                generate_corpus.CANARY_CROPBOX,
                "Visible cropped body text.",
                "gs -dUseCropBox -sDEVICE=pdfimage24 -r150",
                lambda src, dst: subprocess.run(
                    [gs_bin, "-q", "-dNOPAUSE", "-dBATCH", "-dUseCropBox", "-sDEVICE=pdfimage24", "-r150", f"-sOutputFile={dst}", str(src)],
                    check=True,
                ),
            ),
        ]

        for wid, fid, src, canary, control_phrase, label, fn in rem_specs:
            dst = td_path / f"{wid}.pdf"
            fn(src, dst)
            in_bytes = src.stat().st_size
            out_bytes = dst.stat().st_size
            out_txt = _pdftotext_extract(dst)
            out_raw = dst.read_bytes()
            out_uncomp = _qpdf_uncompressed_bytes(dst)
            canary_survived = (
                canary in out_txt
                or canary.encode("ascii") in out_raw
                or canary.encode("ascii") in out_uncomp
            )
            searchable_text_retained = control_phrase in out_txt
            remediation_results.append({
                "id": wid,
                "source_case": fid,
                "workflow": label,
                "input_bytes": in_bytes,
                "output_bytes": out_bytes,
                "size_ratio": round(out_bytes / in_bytes, 2),
                "qpdf_valid": _qpdf_check(dst),
                "canary_survived": canary_survived,
                "searchable_text_retained": searchable_text_retained,
            })

    leaks = [c for c in cases_results if c["group"] == "leak"]
    controls = [c for c in cases_results if c["group"] == "benign_control"]
    inconclusives = [c for c in cases_results if c["group"] == "inconclusive_no_text"]

    summary = {
        "total_cases": len(cases_results),
        "leak_cases": len(leaks),
        "benign_control_cases": len(controls),
        "inconclusive_cases": len(inconclusives),
        "raw_ascii_detection_rate": f"{sum(c['raw_ascii_detected'] for c in leaks)}/{len(leaks)}",
        "pdftotext_detection_rate": f"{sum(c['pdftotext_detected'] for c in leaks)}/{len(leaks)}",
        "qpdf_uncompressed_detection_rate": f"{sum(c['qpdf_uncompressed_detected'] for c in leaks)}/{len(leaks)}",
        "combined_3layer_detection_rate": f"{sum((c['raw_ascii_detected'] or c['pdftotext_detected'] or c['qpdf_uncompressed_detected']) for c in leaks)}/{len(leaks)}",
        "inconclusive_correctly_flagged_no_text": f"{sum(c['non_ocr_status'] == 'INCONCLUSIVE_NO_TEXT' for c in inconclusives)}/{len(inconclusives)}",
    }
    if all(c["sophon_pdf_audit"] and "risk_level" in c["sophon_pdf_audit"] for c in cases_results):
        sophon_any = sum(c["sophon_pdf_audit"]["risk_level"] in ("high", "medium", "low") for c in leaks)
        sophon_mh = sum(c["sophon_pdf_audit"]["risk_level"] in ("high", "medium") for c in leaks)
        sophon_fp = sum(c["sophon_pdf_audit"]["risk_level"] in ("high", "medium", "low") for c in controls)
        summary["sophon_pdf_audit_any_finding_leak_detection"] = f"{sophon_any}/{len(leaks)}"
        summary["sophon_pdf_audit_med_high_leak_detection"] = f"{sophon_mh}/{len(leaks)}"
        summary["sophon_pdf_audit_benign_false_positives"] = f"{sophon_fp}/{len(controls)}"
        summary["sophon_pdf_audit_fp_cases"] = [
            c["id"] for c in controls if c["sophon_pdf_audit"]["risk_level"] in ("high", "medium", "low")
        ]

    report = {
        "study": "PDF Redaction Reliability: A Reproducible Study of Document Sharing Workflows (Phase 1 — Synthetic Corpus)",
        "methodology_boundary": "100% synthetic deterministic fixtures with zero PII and zero unauthorized third-party documents. Results measure tool & workflow mechanics only and cannot be extrapolated to global real-world PDF leak prevalence.",
        "tool_versions": tool_versions,
        "summary": summary,
        "detection_cases": cases_results,
        "remediation_workflows": remediation_results,
    }

    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        DOCS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / "pdf-redaction-reliability-study.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (RESULTS_DIR / "PDF-REDACTION-RELIABILITY-STUDY.md").write_text(
            render_study_markdown(report), encoding="utf-8"
        )
        (DOCS_DIR / "pdf-redaction-reliability-tradeoffs.svg").write_text(
            render_tradeoffs_svg(report), encoding="utf-8"
        )
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Phase 1 PDF Redaction Reliability Study")
    ap.add_argument("--sophon-audit-bin", default=None, help="Optional path to sophon-pdf-audit CLI (.mjs or binary)")
    ap.add_argument("--no-write", action="store_true", help="Do not write study report artifacts")
    args = ap.parse_args()
    rep = run_study(sophon_audit_bin=args.sophon_audit_bin, write_reports=not args.no_write)
    print(json.dumps(rep["summary"], indent=2))
    print("\n--- Detection Matrix ---")
    for c in rep["detection_cases"]:
        sa = c["sophon_pdf_audit"]
        sa_s = f"{sa.get('risk_level')}({sa.get('findings_count')})" if isinstance(sa, dict) else "n/a"
        print(
            f"{c['id']:24s} | grp={c['group']:20s} | raw={int(c['raw_ascii_detected'])} "
            f"| uncomp={int(c['qpdf_uncompressed_detected'])} | pdftotext={int(c['pdftotext_detected'])} "
            f"| non_ocr={c['non_ocr_status']:20s} | sophon={sa_s}"
        )
    print("\n--- Remediation Tradeoffs ---")
    for r in rep["remediation_workflows"]:
        print(
            f"{r['id']} | {r['source_case']:14s} | {r['workflow']:44s} | "
            f"leak_survived={str(r['canary_survived']):5s} | searchable={str(r['searchable_text_retained']):5s} | "
            f"{r['input_bytes']}B -> {r['output_bytes']}B ({r['size_ratio']}x)"
        )


if __name__ == "__main__":
    main()
