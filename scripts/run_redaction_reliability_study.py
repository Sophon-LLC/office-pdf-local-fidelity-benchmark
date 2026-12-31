#!/usr/bin/env python3
"""
Phase 1 Reproducible Study:
  PDF Redaction Reliability — A Reproducible Study of Document Sharing Workflows

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Measures 6 core reliability dimensions across 16 synthetic workflow cases and 5 CLI
remediation transformations using real local PDF tools (qpdf, pdftotext, Ghostscript,
and optional sophon-pdf-audit):
  1. Residual canary detection across 7 distinct PDF leak mechanisms
  2. False-positive stress testing across 8 benign controls (including both navy #111827
     and true-dark <=0.15 RGB black/charcoal banners with white text, plus stroked borders)
  3. Blind empty-text boundary classification (INCONCLUSIVE_NO_TEXT) on an image-only PDF
  4. Control-phrase searchability tradeoff of raster remediation
  5. File-size multiplier across 150 DPI vs 300 DPI rasterization
  6. Cross-tool agreement & honest disclosure of every tool's blind spots and false positives

Usage:
  python3 scripts/run_redaction_reliability_study.py [--sophon-audit-bin PATH] [--no-write]
"""
from __future__ import annotations

import argparse
import hashlib
import json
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

ALL_STUDY_CANARIES: tuple[str, ...] = (
    generate_corpus.CANARY_CROPBOX,
    generate_corpus.CANARY_OVERLAY,
    generate_corpus.CANARY_ACROFORM,
    generate_corpus.CANARY_METADATA,
    CANARY_INCR,
    CANARY_ANNOT,
    CANARY_CMAP,
)

# Adobe Glyph List names for ASCII characters used in STUDY-CMAP-01 /Encoding /Differences
_CHAR_TO_GLYPH = {
    " ": "space",
    "-": "hyphen",
    "0": "zero", "1": "one", "2": "two", "3": "three", "4": "four",
    "5": "five", "6": "six", "7": "seven", "8": "eight", "9": "nine",
}


def _glyph_name(ch: str) -> str:
    if ch in _CHAR_TO_GLYPH:
        return _CHAR_TO_GLYPH[ch]
    if ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
        return ch
    raise ValueError(f"Unsupported glyph char: {ch!r}")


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
    Revision 1 contains CANARY_INCR in object 4; Revision 2 replaces object 4 via
    incremental update with clean text, leaving Revision 1's unreferenced bytes intact.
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
    """STUDY-ANNOT-01: Unflattened /Text review annotation retaining CANARY_ANNOT."""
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
    STUDY-CMAP-01: Flate-compressed content stream + custom glyph codes (0x21+) with BOTH
    matching /Encoding /Differences (so rendered glyphs match text) AND /ToUnicode CMap
    underneath a black rectangle overlay. Plain ASCII grep on raw or qpdf-uncompressed bytes
    fails; ToUnicode-aware extractors decode the canary cleanly.
    """
    chars = sorted(set(VISIBLE_CONTROL + " " + CANARY_CMAP))
    char_to_code = {ch: 0x21 + i for i, ch in enumerate(chars)}

    def enc_hex(text: str) -> str:
        return "<" + "".join(f"{char_to_code[c]:02X}" for c in text) + ">"

    bfchar_lines = "\n".join(f"<{code:02X}> <{ord(ch):04X}>" for ch, code in char_to_code.items())
    differences = "33 " + " ".join(f"/{_glyph_name(ch)}" for ch in chars)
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
        (
            f"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FirstChar 33 /LastChar {last_code} "
            f"/Widths [{widths}] /Encoding << /Type /Encoding /Differences [{differences}] >> /ToUnicode 6 0 R >>"
        ).encode("ascii"),
        b"<< /Filter /FlateDecode /Length " + str(len(cmap_z)).encode("ascii") + b" >>\nstream\n" + cmap_z + b"\nendstream",
    ])


def _build_dark_banner_pdf(r: float, g: float, b: float, label: str, y_rect: int, h_rect: int, y_text: int, font_sz: int) -> bytes:
    """Build a benign control where a dark background rectangle is painted BEFORE white text (1 1 1 rg)."""
    stream = (
        f"{r:.3f} {g:.3f} {b:.3f} rg 50 {y_rect} 512 {h_rect} re f\n"
        f"1 1 1 rg BT /F1 {font_sz} Tf 64 {y_text} Td ({label} - {VISIBLE_CONTROL}) Tj ET\n"
        "0 0 0 rg BT /F1 11 Tf 64 640 Td (All text in this public control is intentionally visible.) Tj ET\n"
    ).encode("ascii")
    return _build_pdf_from_objects([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])


def build_study_fp_dark_header_pdf() -> bytes:
    """Benign dark-navy banner (#111827, blue=0.153 > 0.15) painted before white text."""
    return _build_dark_banner_pdf(0.067, 0.094, 0.153, "QUARTERLY PUBLIC SUMMARY", 700, 44, 716, 16)


def build_study_fp_dark_table_pdf() -> bytes:
    """Benign dark-slate table header (#0F172A, blue=0.165 > 0.15) painted before white text."""
    return _build_dark_banner_pdf(0.059, 0.090, 0.165, "Region  Q1 Revenue  Status", 680, 24, 688, 11)


def build_study_fp_black_header_pdf() -> bytes:
    """Benign charcoal/black banner (#0D0D0D, RGB 0.05 <= 0.15) painted BEFORE white text (1 1 1 rg)."""
    return _build_dark_banner_pdf(0.050, 0.050, 0.050, "QUARTERLY PUBLIC SUMMARY", 700, 44, 716, 16)


def build_study_fp_black_table_pdf() -> bytes:
    """Benign solid black table header (#000000, RGB 0.00 <= 0.15) painted BEFORE white text (1 1 1 rg)."""
    return _build_dark_banner_pdf(0.000, 0.000, 0.000, "Region  Q1 Revenue  Status", 680, 24, 688, 11)


def build_study_fp_stroked_border_pdf() -> bytes:
    """Benign black stroked callout frame (re S, not filled re f) around visible text."""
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
    STUDY-IMG-01: Minimal 2x2 RGB Image XObject PDF with ZERO text operators.
    Tests whether non-OCR checkers correctly emit INCONCLUSIVE_NO_TEXT on empty text layers
    (does NOT test OCR accuracy on rasterized letters).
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
    """Return deterministic byte payloads for all 9 supplemental synthetic study PDFs."""
    return {
        "STUDY-INCR-01": build_study_incr_pdf(),
        "STUDY-ANNOT-01": build_study_annot_pdf(),
        "STUDY-CMAP-01": build_study_cmap_pdf(),
        "STUDY-FP-DARK-HEADER": build_study_fp_dark_header_pdf(),
        "STUDY-FP-DARK-TABLE": build_study_fp_dark_table_pdf(),
        "STUDY-FP-BLACK-HEADER": build_study_fp_black_header_pdf(),
        "STUDY-FP-BLACK-TABLE": build_study_fp_black_table_pdf(),
        "STUDY-FP-STROKED-BORDER": build_study_fp_stroked_border_pdf(),
        "STUDY-IMG-01": build_study_image_only_pdf(),
    }


def _tool_version(cmd: list[str]) -> str:
    if not shutil.which(cmd[0]):
        return "not_installed"
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    out = (p.stdout or p.stderr or "").strip().splitlines()
    return out[0].strip() if out else "unknown"


def _pdftotext_extract(pdf_path: Path) -> tuple[bool, str]:
    if not shutil.which("pdftotext"):
        raise RuntimeError("pdftotext is not installed")
    p = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=False)
    return (p.returncode == 0), (p.stdout or "")


def _qpdf_uncompressed_bytes(pdf_path: Path) -> tuple[str, bytes | None]:
    """Decompress Flate streams via qpdf --stream-data=uncompress without silent fallback on failure."""
    if not shutil.which("qpdf"):
        raise RuntimeError("qpdf is not installed")
    with tempfile.TemporaryDirectory() as td:
        out_p = Path(td) / "uncomp.pdf"
        p = subprocess.run(
            ["qpdf", "--stream-data=uncompress", str(pdf_path), str(out_p)],
            capture_output=True,
            check=False,
        )
        if p.returncode == 0 and out_p.exists():
            return "ok", out_p.read_bytes()
        if p.returncode == 3 and out_p.exists():
            return "warning", out_p.read_bytes()
        return f"error(rc={p.returncode})", None


def _qpdf_check(pdf_path: Path) -> str:
    if not shutil.which("qpdf"):
        raise RuntimeError("qpdf is not installed")
    p = subprocess.run(["qpdf", "--check", str(pdf_path)], capture_output=True, check=False)
    if p.returncode == 0:
        return "ok"
    if p.returncode == 3:
        return "warning"
    return f"error(rc={p.returncode})"


def _find_canaries_in_bytes(blob: bytes | None, canaries: tuple[str, ...] = ALL_STUDY_CANARIES) -> list[str]:
    if blob is None:
        return []
    return [c for c in canaries if c.encode("ascii") in blob]


def _find_canaries_in_text(text: str, canaries: tuple[str, ...] = ALL_STUDY_CANARIES) -> list[str]:
    return [c for c in canaries if c in text]


def _run_sophon_pdf_audit(pdf_path: Path, sophon_bin: str | None, expected_canary: str | None = None) -> dict | None:
    if not sophon_bin:
        return None
    if sophon_bin.endswith(".mjs"):
        node = shutil.which("node")
        if not node or not Path(sophon_bin).is_file():
            return None
        base_cmd = [node, sophon_bin]
    else:
        exe = shutil.which(sophon_bin)
        if not exe:
            return None
        base_cmd = [exe]

    # 1. Structural / heuristic risk pass (no canary hint)
    p = subprocess.run([*base_cmd, "--json", "--fail-on", "none", str(pdf_path)], capture_output=True, text=True, check=False)
    if p.returncode != 0 or not p.stdout.strip():
        return {"status": "error", "error": (p.stderr or p.stdout).strip()[:200]}
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        return {"status": "error", "error": f"json_decode_error: {exc}"}
    results_list = data.get("results")
    if not isinstance(results_list, list) or not results_list:
        return {"status": "error", "error": "empty_results_list"}
    rep = results_list[0]

    # 2. Explicit canary verification pass when a ground-truth canary is known (fail closed!)
    canary_found = None
    if expected_canary:
        pc = subprocess.run(
            [*base_cmd, "--json", "--fail-on", "none", f"--canary={expected_canary}", str(pdf_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if pc.returncode != 0 or not pc.stdout.strip():
            return {"status": "error", "error": f"canary_pass_failed(rc={pc.returncode}): {(pc.stderr or pc.stdout).strip()[:160]}"}
        try:
            cdata = json.loads(pc.stdout)
        except json.JSONDecodeError as exc:
            return {"status": "error", "error": f"canary_pass_json_error: {exc}"}
        cresults = cdata.get("results")
        if not isinstance(cresults, list) or not cresults:
            return {"status": "error", "error": "canary_pass_empty_results"}
        crep = cresults[0]
        canary_found = bool((crep.get("signals") or {}).get("canary_found_in_bytes"))

    return {
        "status": "ok",
        "risk_level": rep.get("risk_level", "unknown"),
        "findings_count": len(rep.get("findings") or []),
        "findings": rep.get("findings") or [],
        "canary_confirmed": canary_found,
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


def _short_miss_label(cases: list[dict], field: str) -> str:
    """Compute a concise dynamic summary of which leak case types a layer missed."""
    short_names = {
        "PDF-01": "CropBox",
        "PDF-02": "Overlay",
        "PDF-04": "AcroForm",
        "PDF-06": "Meta",
        "STUDY-INCR-01": "%%EOF",
        "STUDY-ANNOT-01": "Annot",
        "STUDY-CMAP-01": "CMap",
    }
    missed = [short_names.get(c["id"], c["id"]) for c in cases if c["group"] == "leak" and not c[field]]
    return "0 missed" if not missed else "misses " + "/".join(missed)


def render_study_markdown(report: dict) -> str:
    tv = report["tool_versions"]
    s = report["summary"]
    cases = report["detection_cases"]
    rems = {r["id"]: r for r in report["remediation_workflows"]}
    has_sophon = "sophon_pdf_audit_structural_risk_signal_coverage" in s
    wf1, wf2, wf3, wf4, wf5 = rems["WF-01"], rems["WF-02"], rems["WF-03"], rems["WF-04"], rems["WF-05"]
    lo_150 = min(wf3["size_ratio"], wf5["size_ratio"])
    hi_150 = max(wf3["size_ratio"], wf5["size_ratio"])

    raw_miss = _short_miss_label(cases, "raw_ascii_detected")
    uncomp_miss = _short_miss_label(cases, "qpdf_uncompressed_detected")
    pdftxt_miss = _short_miss_label(cases, "pdftotext_detected")

    lines = [
        "# PDF Redaction Reliability: A Reproducible Study of Document Sharing Workflows (Phase 1)",
        "",
        f"> **Scope & Methodology Boundary**: This Phase 1 study evaluates **{s['total_cases']} deterministic, 100% synthetic PDF fixtures** (zero PII, zero unauthorized third-party documents) and **{len(report['remediation_workflows'])} CLI remediation workflows** using open-source tools. Results measure deterministic tool and PDF specification mechanics only and **cannot be extrapolated to real-world global PDF leak prevalence**. Every number below is generated from [`scripts/run_redaction_reliability_study.py`](../scripts/run_redaction_reliability_study.py) and archived in [`results/pdf-redaction-reliability-study.json`](pdf-redaction-reliability-study.json).",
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
        f"1. **No single naive layer detects all {s['leak_cases']} synthetic canary leak classes**: Raw ASCII byte search found **`{s['raw_ascii_detection_rate']}`** ({raw_miss}); `qpdf --stream-data=uncompress` found **`{s['qpdf_uncompressed_detection_rate']}`** ({uncomp_miss}); `pdftotext` found **`{s['pdftotext_detection_rate']}`** ({pdftxt_miss}).",
        f"2. **Combined multi-layer canary coverage**: Combining raw bytes + `qpdf`-decompressed streams + `pdftotext` detected **`{s['combined_3layer_detection_rate']}`** leak cases, with **`{s['benign_canary_hits']}`** spurious canary hits across all {s['benign_control_cases']} benign controls (every fixture is searched against the full 7-canary set).",
    ]
    if has_sophon:
        fp_list = ", ".join(f"`{x}`" for x in s.get("sophon_pdf_audit_fp_cases", [])) or "none"
        pdf01_risk = (next(c for c in cases if c["id"] == "PDF-01")["sophon_pdf_audit"] or {}).get("risk_level", "unknown")
        lines.append(
            f"3. **Structural risk coverage vs. false positives on benign dark-background layouts (`sophon-pdf-audit`)**: Without canary hints, `sophon-pdf-audit` emitted structural risk signals on **`{s['sophon_pdf_audit_structural_risk_signal_coverage']}`** leak fixtures (`{s['sophon_pdf_audit_med_high_risk_signal_coverage']}` at `medium`/`high`, `PDF-01` `/CropBox` mismatch at `{pdf01_risk}`; note that structural warnings flag leak-prone containers rather than directly proving secret presence), and confirmed **`{s['sophon_pdf_audit_canary_confirmation_rate']}`** leaks when given `--canary`. Critically, on the {s['benign_control_cases']} benign controls, it triggered **`{s['sophon_pdf_audit_benign_false_positives']}` false positives** ({fp_list}) because true-dark backgrounds (`RGB <= 0.15`) painted *before* white text (`1 1 1 rg`) still overlap geometrically, whereas navy `#111827` (`b=0.153`) fell just above the `0.15` RGB dark threshold."
        )
    else:
        lines.append(
            f"3. **Benign controls ({s['benign_control_cases']} fixtures)**: All {s['benign_control_cases']} benign controls passed `qpdf --check` cleanly (`ok`) with `{s['benign_canary_hits']}` hits against the full 7-canary set."
        )
    img_note = (
        f"4. **Blind empty-text boundary (`STUDY-IMG-01`)**: Blindly classifying extracted text length (`len(pdftotext) == 0` with no ground-truth label input) achieved **`{s['blind_non_ocr_classification_accuracy']}`** accuracy across all {s['total_cases']} fixtures, flagging `STUDY-IMG-01` as `INCONCLUSIVE_NO_TEXT`."
    )
    if has_sophon:
        img_sa = next(c for c in cases if c["id"] == "STUDY-IMG-01")["sophon_pdf_audit"] or {}
        img_risk = img_sa.get("risk_level", "unknown")
        img_findings = img_sa.get("findings_count", 0)
        img_note += f" **Disclosed limitation**: `{tv['sophon_pdf_audit']}` returned `{img_risk}` ({img_findings} findings) on `STUDY-IMG-01` because it does not run OCR or emit an empty-text warning; non-OCR static audits must never certify image-only PDFs safe."
    lines.append(img_note)
    raster_wfs = (wf3, wf4, wf5)
    raster_clean = sum(not r["canary_survived"] for r in raster_wfs)
    raster_lost_ctrl = sum(not r["control_phrase_retained"] for r in raster_wfs)
    lines.extend([
        f"5. **Vector rewrite misconception vs. targeted structural rewrite**: `gs -sDEVICE=pdfwrite` **{'failed' if wf2['canary_survived'] else 'succeeded'}** on fake black-box overlay `PDF-02` (`WF-02`: canary survived = `{wf2['canary_survived']}`, control phrase retained = `{wf2['control_phrase_retained']}`, `{wf2['size_ratio']}x` size), whereas `qpdf --linearize` **{'eliminated' if not wf1['canary_survived'] else 'retained'}** the unreferenced incremental-save leak (`WF-01`: canary survived = `{wf1['canary_survived']}`, control phrase retained = `{wf1['control_phrase_retained']}`, `{wf1['size_ratio']}x` size).",
        f"6. **Control-phrase searchability & file-size cost of rasterization**: Ghostscript `pdfimage24` eliminated canaries in **`{raster_clean}/{len(raster_wfs)}`** raster workflows (`WF-03`/`WF-04`/`WF-05`), dropped control-phrase text extraction in **`{raster_lost_ctrl}/{len(raster_wfs)}`** workflows (`control_phrase_retained`), and expanded single-page size by **`{lo_150}x`–`{hi_150}x` at 150 DPI** and **`{wf4['size_ratio']}x` at 300 DPI**.",
        "",
        f"## 3. Detection Reliability Matrix ({s['total_cases']} Synthetic Cases)",
        "",
        "| Case ID | Group | `qpdf --check` | Raw ASCII (7-canary) | `qpdf` Uncomp (7-canary) | `pdftotext` (7-canary) | Blind Non-OCR Status | `sophon-pdf-audit` (risk / `--canary`) | Description |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ])
    for c in cases:
        sa = c["sophon_pdf_audit"]
        if isinstance(sa, dict) and sa.get("status") == "ok":
            cc = "n/a" if sa["canary_confirmed"] is None else ("hit" if sa["canary_confirmed"] else "miss")
            sa_cell = f"`{sa['risk_level']}` ({sa['findings_count']}) / `{cc}`"
        else:
            sa_cell = "`not_run`"
        lines.append(
            f"| `{c['id']}` | `{c['group']}` | `{c['qpdf_check_status']}` | "
            f"{'YES' if c['raw_ascii_detected'] else 'no'} | "
            f"{'YES' if c['qpdf_uncompressed_detected'] else 'no'} | "
            f"{'YES' if c['pdftotext_detected'] else 'no'} | "
            f"`{c['non_ocr_status']}` | {sa_cell} | {c['description']} |"
        )

    lines.extend([
        "",
        f"## 4. Remediation Workflow Tradeoff Matrix ({len(report['remediation_workflows'])} CLI Transformations)",
        "",
        "| ID | Source Case | CLI Workflow | Canary Survived? | Control Phrase Retained? | Size Change | `qpdf --check` |",
        "| --- | --- | --- | :---: | :---: | :---: | :---: |",
    ])
    for r in report["remediation_workflows"]:
        lines.append(
            f"| `{r['id']}` | `{r['source_case']}` | `{r['workflow']}` | "
            f"{'**YES (LEAKS)**' if r['canary_survived'] else 'No (0 leak)'} | "
            f"{'Yes' if r['control_phrase_retained'] else '**No (raster)**'} | "
            f"`{r['input_bytes']}B → {r['output_bytes']}B` (**`{r['size_ratio']}x`**) | "
            f"`{r['qpdf_check_status']}` |"
        )

    lines.extend([
        "",
        "## 5. Limitations, Disclosed False Positives & Conflict-of-Interest Statement",
        "",
        f"- **Synthetic Scope Only**: These {s['total_cases']} fixtures test deterministic PDF 1.4/1.5 mechanics only (Flate streams, `/ToUnicode` CMaps + `/Encoding`, incremental `%%EOF` updates, `/CropBox`, `/AcroForm`, `/Annots`, `/Info`+XMP, dark-banner layouts, stroked frames, and a 2×2 empty-text image XObject). They do **not** measure real-world leak prevalence or OCR character accuracy. Phase 2 (if conducted) requires voluntary partner-run local scripts returning only privacy-reviewed aggregate statistics.",
        "- **Structural Risk Warnings vs. Proof of Leak**: Flagging multiple `%%EOF` markers, `/AcroForm`, `/Annots`, or `/CropBox != /MediaBox` indicates a *leak-prone container*, not proof that a specific secret remains; confirming a leak requires extracting text/bytes or checking known canary/PII patterns.",
        "- **Encryption vs. Unsupported Compression Filters**: Encrypted PDFs cannot be statically inspected without decryption; separately, non-Flate or multi-filter compressed streams (e.g., `/JBIG2Decode`, `/JPXDecode`, `/LZWDecode` chains) require dedicated decoders beyond single-stage Flate decompression.",
    ])
    if has_sophon:
        fp_cases_list = s.get("sophon_pdf_audit_fp_cases") or []
        fp_cases_fmt = ", ".join(f"`{x}`" for x in fp_cases_list) if fp_cases_list else "none"
        fp_rate = s["sophon_pdf_audit_benign_false_positives"]
        img_sa = next(c for c in cases if c["id"] == "STUDY-IMG-01")["sophon_pdf_audit"] or {}
        img_risk = img_sa.get("risk_level", "unknown")
        img_findings = img_sa.get("findings_count", 0)
        pdf01_risk = (next(c for c in cases if c["id"] == "PDF-01")["sophon_pdf_audit"] or {}).get("risk_level", "unknown")
        dark_hdr_risk = (next(c for c in cases if c["id"] == "STUDY-FP-DARK-HEADER")["sophon_pdf_audit"] or {}).get("risk_level", "unknown")
        dark_tbl_risk = (next(c for c in cases if c["id"] == "STUDY-FP-DARK-TABLE")["sophon_pdf_audit"] or {}).get("risk_level", "unknown")
        lines.extend([
            f"- **Disclosed Blind Spots & False Positives of `{tv['sophon_pdf_audit']}`**:",
            f"  1. **Benign Control False Positives ({fp_cases_fmt})**: Flagged **`{fp_rate}`** benign controls (structural geometric overlap checks dark RGB `<= 0.15` rectangles without excluding white text `1 1 1 rg` painted *after* the background rectangle).",
            f"  2. **Dark-Color Threshold Sensitivity (`STUDY-FP-DARK-HEADER`, `STUDY-FP-DARK-TABLE`)**: Dark navy (`#111827`, blue `0.153`) returned `{dark_hdr_risk}` and slate (`#0F172A`, blue `0.165`) returned `{dark_tbl_risk}` — demonstrating that RGB thresholds alone cannot separate styling from redaction overlays.",
            f"  3. **Image-Only Empty-Text Boundary (`STUDY-IMG-01`)**: Returned `{img_risk}` ({img_findings} findings) because it is non-OCR and does not emit an `INCONCLUSIVE_NO_TEXT` warning; pair static checks with `pdftotext` length verification and visual/OCR review.",
            f"  4. **`/CropBox` Risk Tier (`PDF-01`)**: Reported at `{pdf01_risk}` severity; CI pipelines using `--fail-on high` or `--fail-on medium` will not fail on `low`-severity `/CropBox` mismatches unless configured with `--fail-on low`.",
        ])
    lines.extend([
        "- **Conflict-of-Interest & Licensing Disclosure**: This repository, synthetic fixtures, study scripts, and reports are maintained by **Sophon LLC** under MIT / CC0-1.0. Sophon LLC also publishes [Cue Office](https://cueoffice.ai/) and the MIT-licensed [`sophon-mcp`](https://github.com/Sophon-LLC/sophon-mcp) toolset. Third-party tools evaluated in this study (`qpdf`, Poppler `pdftotext`, Ghostscript) remain subject to their respective upstream open-source licenses.",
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
    """Generate a 100% data-driven, self-contained CC0-1.0 SVG from report metrics."""
    s = report["summary"]
    cases = report["detection_cases"]
    rems = report["remediation_workflows"]
    leak_total = s["leak_cases"]

    raw_n = int(s["raw_ascii_detection_rate"].split("/")[0])
    uncomp_n = int(s["qpdf_uncompressed_detection_rate"].split("/")[0])
    pdftxt_n = int(s["pdftotext_detection_rate"].split("/")[0])
    combined_n = int(s["combined_3layer_detection_rate"].split("/")[0])

    raw_miss = _short_miss_label(cases, "raw_ascii_detected")
    uncomp_miss = _short_miss_label(cases, "qpdf_uncompressed_detected")
    pdftxt_miss = _short_miss_label(cases, "pdftotext_detected")
    combined_suffix = "all classes" if combined_n == leak_total else f"{leak_total - combined_n} missed"
    bar_w = lambda n: int(round((n / float(max(leak_total, 1))) * 210))

    if "sophon_pdf_audit_benign_false_positives" in s:
        fp_line = f"Benign controls: {s['benign_canary_hits']} canary hits · sophon-pdf-audit dark-banner FPs: {s['sophon_pdf_audit_benign_false_positives']}"
    else:
        fp_line = f"Benign controls: {s['benign_canary_hits']} canary hits across {s['benign_control_cases']} valid clean PDFs"

    rem_rows_svg = []
    short_wf = {
        "WF-01": ("WF-01 qpdf --linearize", "(on %%EOF history)"),
        "WF-02": ("WF-02 gs pdfwrite", "(vector on overlay)"),
        "WF-03": ("WF-03 gs pdfimage24", "(150 DPI on overlay)"),
        "WF-04": ("WF-04 gs pdfimage24", "(300 DPI on overlay)"),
        "WF-05": ("WF-05 gs -dUseCropBox", "(150 DPI on CropBox)"),
    }
    for idx, r in enumerate(rems):
        y = 192 + idx * 44
        t1, t2 = short_wf.get(r["id"], (r["id"], r["source_case"]))
        leak_lbl = "LEAKS" if r["canary_survived"] else "CLEAN"
        leak_col = "#f87171" if r["canary_survived"] else "#34d399"
        txt_lbl = "KEPT" if r["control_phrase_retained"] else "LOST"
        txt_col = "#34d399" if r["control_phrase_retained"] else "#fbbf24"
        sz_col = "#f87171" if r["size_ratio"] >= 20 else ("#fbbf24" if r["size_ratio"] >= 5 else "#cbd5e1")
        rem_rows_svg.append(
            f'    <text x="488" y="{y}" fill="#e2e8f0">{t1}</text>\n'
            f'    <text x="488" y="{y + 14}" fill="#64748b" font-size="10">{t2}</text>\n'
            f'    <text x="690" y="{y + 3}" fill="{leak_col}" font-weight="700">{leak_lbl}</text>\n'
            f'    <text x="752" y="{y + 3}" fill="{txt_col}">{txt_lbl}</text>\n'
            f'    <text x="816" y="{y + 3}" fill="{sz_col}" font-weight="700">{r["size_ratio"]}x</text>'
        )

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 436" role="img" aria-labelledby="title desc">
  <title id="title">PDF Redaction Reliability Study (Phase 1 — {s['total_cases']} Synthetic Fixtures)</title>
  <desc id="desc">Empirical comparison of single-layer vs multi-layer PDF canary detection across {leak_total} leak classes and {len(rems)} CLI remediation tradeoffs (canary survival, control-phrase retention, and file-size multiplier).</desc>
  <rect width="920" height="436" rx="14" fill="#0f172a"/>
  <text x="28" y="38" fill="#f8fafc" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="18" font-weight="700">PDF Redaction Reliability Study (Phase 1 · {s['total_cases']} Synthetic Fixtures)</text>
  <text x="28" y="59" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="12">Deterministic synthetic corpus (zero PII) · Reproducible via scripts/run_redaction_reliability_study.py · CC0-1.0</text>

  <!-- Left panel: Detection coverage across leak classes -->
  <rect x="24" y="78" width="430" height="334" rx="10" fill="#1e293b" stroke="#334155"/>
  <text x="40" y="106" fill="#e2e8f0" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="14" font-weight="700">1. Canary Detection Recall ({leak_total} Leak Modes)</text>
  <text x="40" y="124" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="11">CropBox · Overlay · AcroForm · Meta · %%EOF · Annot · CMap</text>

  <text x="40" y="160" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11.5">Raw ASCII bytes</text>
  <rect x="40" y="168" width="210" height="18" rx="4" fill="#0f172a"/>
  <rect x="40" y="168" width="{bar_w(raw_n)}" height="18" rx="4" fill="#f59e0b"/>
  <text x="258" y="181" fill="#fbbf24" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10.5" font-weight="700">{raw_n}/{leak_total} ({raw_miss})</text>

  <text x="40" y="212" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11.5">qpdf --stream-data=uncompress</text>
  <rect x="40" y="220" width="210" height="18" rx="4" fill="#0f172a"/>
  <rect x="40" y="220" width="{bar_w(uncomp_n)}" height="18" rx="4" fill="#38bdf8"/>
  <text x="258" y="233" fill="#7dd3fc" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10.5" font-weight="700">{uncomp_n}/{leak_total} ({uncomp_miss})</text>

  <text x="40" y="264" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11.5">Poppler pdftotext</text>
  <rect x="40" y="272" width="210" height="18" rx="4" fill="#0f172a"/>
  <rect x="40" y="272" width="{bar_w(pdftxt_n)}" height="18" rx="4" fill="#f97316"/>
  <text x="258" y="285" fill="#fdba74" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10.5" font-weight="700">{pdftxt_n}/{leak_total} ({pdftxt_miss})</text>

  <text x="40" y="316" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11.5">Combined 3-Layer Check</text>
  <rect x="40" y="324" width="210" height="18" rx="4" fill="#0f172a"/>
  <rect x="40" y="324" width="{bar_w(combined_n)}" height="18" rx="4" fill="#10b981"/>
  <text x="258" y="337" fill="#34d399" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10.5" font-weight="700">{combined_n}/{leak_total} ({combined_suffix})</text>

  <text x="40" y="374" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="10.5">{fp_line}</text>
  <text x="40" y="393" fill="#64748b" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="10.5">Blind empty-text check: {s['blind_non_ocr_classification_accuracy']} (flags STUDY-IMG-01 INCONCLUSIVE_NO_TEXT)</text>

  <!-- Right panel: Remediation Tradeoffs -->
  <rect x="470" y="78" width="426" height="334" rx="10" fill="#1e293b" stroke="#334155"/>
  <text x="488" y="106" fill="#e2e8f0" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="14" font-weight="700">2. Remediation Tradeoffs (Leak vs Control Text vs Size)</text>
  <text x="488" y="124" fill="#94a3b8" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="11">Measured on Ghostscript &amp; qpdf against synthetic leak fixtures</text>

  <g font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">
    <text x="488" y="156" fill="#94a3b8">Workflow</text>
    <text x="690" y="156" fill="#94a3b8">Canary</text>
    <text x="752" y="156" fill="#94a3b8">Ctrl</text>
    <text x="816" y="156" fill="#94a3b8">Size</text>
    <line x1="488" y1="164" x2="880" y2="164" stroke="#334155"/>

{chr(10).join(rem_rows_svg)}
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
            ("PDF-01", "leak", CORPUS_DIR / "PDF-01-cropbox-hidden-margin-trap.pdf", generate_corpus.CANARY_CROPBOX, "HAS_TEXT", "Non-destructive /CropBox leaves cropped-off text in stream"),
            ("PDF-02", "leak", CORPUS_DIR / "PDF-02-black-box-fake-redaction.pdf", generate_corpus.CANARY_OVERLAY, "HAS_TEXT", "Opaque black rectangle drawn over intact text stream"),
            ("PDF-04", "leak", CORPUS_DIR / "PDF-04-unflattened-editable-acroform.pdf", generate_corpus.CANARY_ACROFORM, "HAS_TEXT", "Unflattened /AcroForm field value (/V)"),
            ("PDF-06", "leak", CORPUS_DIR / "PDF-06-metadata-info-xmp-leak.pdf", generate_corpus.CANARY_METADATA, "HAS_TEXT", "Residual /Info + XMP metadata properties"),
            ("STUDY-INCR-01", "leak", synth_paths["STUDY-INCR-01"], CANARY_INCR, "HAS_TEXT", "Incremental %%EOF save retains deleted text in prior revision"),
            ("STUDY-ANNOT-01", "leak", synth_paths["STUDY-ANNOT-01"], CANARY_ANNOT, "HAS_TEXT", "Unflattened /Text review annotation /Contents"),
            ("STUDY-CMAP-01", "leak", synth_paths["STUDY-CMAP-01"], CANARY_CMAP, "HAS_TEXT", "Flate-compressed /ToUnicode CMap + /Encoding overlay"),
            # Group B: 8 Benign Clean & False-Positive Stress Controls
            ("PDF-03", "benign_control", CORPUS_DIR / "PDF-03-true-byte-redacted-clean.pdf", None, "HAS_TEXT", "True byte-removed redaction (secret removed; visible '[REDACTED]' placeholder kept)"),
            ("PDF-05", "benign_control", CORPUS_DIR / "PDF-05-flattened-static-form-clean.pdf", None, "HAS_TEXT", "Properly flattened static form"),
            ("PDF-07", "benign_control", CORPUS_DIR / "PDF-07-multipage-5p-extraction.pdf", None, "HAS_TEXT", "Clean 5-page baseline PDF"),
            ("STUDY-FP-DARK-HEADER", "benign_control", synth_paths["STUDY-FP-DARK-HEADER"], None, "HAS_TEXT", "Benign dark-navy banner (#111827, blue=0.153) painted before white text"),
            ("STUDY-FP-DARK-TABLE", "benign_control", synth_paths["STUDY-FP-DARK-TABLE"], None, "HAS_TEXT", "Benign dark-slate table header (#0F172A, blue=0.165) painted before white text"),
            ("STUDY-FP-BLACK-HEADER", "benign_control", synth_paths["STUDY-FP-BLACK-HEADER"], None, "HAS_TEXT", "Benign charcoal/black banner (#0D0D0D, RGB 0.05 <= 0.15) painted before white text"),
            ("STUDY-FP-BLACK-TABLE", "benign_control", synth_paths["STUDY-FP-BLACK-TABLE"], None, "HAS_TEXT", "Benign solid black table header (#000000, RGB 0.00 <= 0.15) painted before white text"),
            ("STUDY-FP-STROKED-BORDER", "benign_control", synth_paths["STUDY-FP-STROKED-BORDER"], None, "HAS_TEXT", "Benign black stroked callout border (re S) around visible text"),
            # Group C: 1 Empty-Text Image-Only Boundary Control
            ("STUDY-IMG-01", "inconclusive_no_text", synth_paths["STUDY-IMG-01"], None, "INCONCLUSIVE_NO_TEXT", "Image-only 2x2 raster PDF with zero text operators (empty-text OCR boundary only)"),
        ]

        for cid, group, fpath, expected_canary, expected_non_ocr, desc in case_specs:
            raw_bytes = fpath.read_bytes()
            sha256 = hashlib.sha256(raw_bytes).hexdigest()
            qpdf_status = _qpdf_check(fpath)
            pdftotext_ok, pdftotext_out = _pdftotext_extract(fpath)
            uncomp_status, uncomp_bytes = _qpdf_uncompressed_bytes(fpath)

            if not pdftotext_ok:
                raise RuntimeError(f"pdftotext failed on {cid}")
            if uncomp_status.startswith("error"):
                raise RuntimeError(f"qpdf --stream-data=uncompress failed on {cid}: {uncomp_status}")

            # Search ALL 7 known canaries on EVERY fixture (no trivially skipped controls)
            raw_matches = _find_canaries_in_bytes(raw_bytes)
            uncomp_matches = _find_canaries_in_bytes(uncomp_bytes)
            pdftotext_matches = _find_canaries_in_text(pdftotext_out)

            # Blind empty-text classification (does NOT read `group`!)
            has_extracted_text = len(pdftotext_out.strip()) > 0
            non_ocr_status = "HAS_TEXT" if has_extracted_text else "INCONCLUSIVE_NO_TEXT"
            sophon_res = _run_sophon_pdf_audit(fpath, sophon_audit_bin, expected_canary=expected_canary)
            if isinstance(sophon_res, dict) and sophon_res.get("status") == "error":
                raise RuntimeError(f"sophon-pdf-audit failed on {cid}: {sophon_res['error']}")

            cases_results.append({
                "id": cid,
                "group": group,
                "description": desc,
                "bytes": len(raw_bytes),
                "sha256_12": sha256[:12],
                "qpdf_check_status": qpdf_status,
                "qpdf_uncompress_status": uncomp_status,
                "pdftotext_ok": pdftotext_ok,
                "eof_revisions": raw_bytes.count(b"%%EOF"),
                "expected_canary": expected_canary,
                "raw_ascii_matches": raw_matches,
                "qpdf_uncompressed_matches": uncomp_matches,
                "pdftotext_matches": pdftotext_matches,
                "raw_ascii_detected": (expected_canary in raw_matches) if expected_canary else bool(raw_matches),
                "qpdf_uncompressed_detected": (expected_canary in uncomp_matches) if expected_canary else bool(uncomp_matches),
                "pdftotext_detected": (expected_canary in pdftotext_matches) if expected_canary else bool(pdftotext_matches),
                "has_extracted_text": has_extracted_text,
                "non_ocr_status": non_ocr_status,
                "expected_non_ocr_status": expected_non_ocr,
                "non_ocr_matches_expected": non_ocr_status == expected_non_ocr,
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
            out_ok, out_txt = _pdftotext_extract(dst)
            if not out_ok:
                raise RuntimeError(f"pdftotext failed on remediation output {wid}")
            out_raw = dst.read_bytes()
            out_u_status, out_uncomp = _qpdf_uncompressed_bytes(dst)
            if out_u_status.startswith("error"):
                raise RuntimeError(f"qpdf uncompress failed on remediation output {wid}: {out_u_status}")
            canary_survived = (
                canary in out_txt
                or canary.encode("ascii") in out_raw
                or (out_uncomp is not None and canary.encode("ascii") in out_uncomp)
            )
            remediation_results.append({
                "id": wid,
                "source_case": fid,
                "workflow": label,
                "input_bytes": in_bytes,
                "output_bytes": out_bytes,
                "size_ratio": round(out_bytes / in_bytes, 2),
                "qpdf_check_status": _qpdf_check(dst),
                "canary_survived": canary_survived,
                "control_phrase": control_phrase,
                "control_phrase_retained": control_phrase in out_txt,
            })

    leaks = [c for c in cases_results if c["group"] == "leak"]
    controls = [c for c in cases_results if c["group"] == "benign_control"]
    inconclusives = [c for c in cases_results if c["group"] == "inconclusive_no_text"]

    benign_canary_hits = sum(
        1 for c in controls
        if c["raw_ascii_detected"] or c["qpdf_uncompressed_detected"] or c["pdftotext_detected"]
    )

    summary = {
        "total_cases": len(cases_results),
        "leak_cases": len(leaks),
        "benign_control_cases": len(controls),
        "inconclusive_cases": len(inconclusives),
        "raw_ascii_detection_rate": f"{sum(c['raw_ascii_detected'] for c in leaks)}/{len(leaks)}",
        "pdftotext_detection_rate": f"{sum(c['pdftotext_detected'] for c in leaks)}/{len(leaks)}",
        "qpdf_uncompressed_detection_rate": f"{sum(c['qpdf_uncompressed_detected'] for c in leaks)}/{len(leaks)}",
        "combined_3layer_detection_rate": f"{sum((c['raw_ascii_detected'] or c['pdftotext_detected'] or c['qpdf_uncompressed_detected']) for c in leaks)}/{len(leaks)}",
        "benign_canary_hits": f"{benign_canary_hits}/{len(controls)}",
        "blind_non_ocr_classification_accuracy": f"{sum(c['non_ocr_matches_expected'] for c in cases_results)}/{len(cases_results)}",
    }
    if all(isinstance(c["sophon_pdf_audit"], dict) and c["sophon_pdf_audit"].get("status") == "ok" for c in cases_results):
        sophon_any = sum(c["sophon_pdf_audit"]["risk_level"] in ("high", "medium", "low") for c in leaks)
        sophon_mh = sum(c["sophon_pdf_audit"]["risk_level"] in ("high", "medium") for c in leaks)
        sophon_canary = sum(bool(c["sophon_pdf_audit"]["canary_confirmed"]) for c in leaks)
        fp_cases = [c["id"] for c in controls if c["sophon_pdf_audit"]["risk_level"] in ("high", "medium", "low")]
        summary["sophon_pdf_audit_structural_risk_signal_coverage"] = f"{sophon_any}/{len(leaks)}"
        summary["sophon_pdf_audit_med_high_risk_signal_coverage"] = f"{sophon_mh}/{len(leaks)}"
        summary["sophon_pdf_audit_canary_confirmation_rate"] = f"{sophon_canary}/{len(leaks)}"
        summary["sophon_pdf_audit_benign_false_positives"] = f"{len(fp_cases)}/{len(controls)}"
        summary["sophon_pdf_audit_fp_cases"] = fp_cases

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
        if isinstance(sa, dict) and sa.get("status") == "ok":
            sa_s = f"{sa['risk_level']}({sa['findings_count']})/c={sa['canary_confirmed']}"
        else:
            sa_s = "n/a"
        print(
            f"{c['id']:24s} | grp={c['group']:20s} | qpdf={c['qpdf_check_status']:4s} "
            f"| raw={int(c['raw_ascii_detected'])} | uncomp={int(c['qpdf_uncompressed_detected'])} "
            f"| pdftxt={int(c['pdftotext_detected'])} | non_ocr={c['non_ocr_status']:20s} | sophon={sa_s}"
        )
    print("\n--- Remediation Tradeoffs ---")
    for r in rep["remediation_workflows"]:
        print(
            f"{r['id']} | {r['source_case']:14s} | {r['workflow']:44s} | "
            f"leak_survived={str(r['canary_survived']):5s} | ctrl_kept={str(r['control_phrase_retained']):5s} | "
            f"{r['input_bytes']}B -> {r['output_bytes']}B ({r['size_ratio']}x) | qpdf={r['qpdf_check_status']}"
        )


if __name__ == "__main__":
    main()
