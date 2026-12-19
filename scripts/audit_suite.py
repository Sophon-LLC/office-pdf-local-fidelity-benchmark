#!/usr/bin/env python3
"""
Auditor and verifier for the Office & PDF Local Fidelity and Redaction Hygiene Benchmark.
Runs deterministic Python stdlib byte/XML inspection plus optional host CLI cross-checks
(`qpdf --check`, `pdftotext`, and `soffice --headless`).
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS_DIR = os.path.join(ROOT, "corpus")
MANIFEST_PATH = os.path.join(ROOT, "data", "fixtures.jsonl")
RESULTS_DIR = os.path.join(ROOT, "results")


def extract_pdf_decoded_payloads(pdf_bytes: bytes) -> bytes:
    """Concatenate raw non-stream PDF bytes and decompressed Flate streams for byte-leak scanning."""
    parts = [pdf_bytes]
    for m in re.finditer(rb"<<(.*?)>>\s*stream\r?\n", pdf_bytes, re.S):
        dict_bytes = m.group(1)
        start = m.end()
        end = pdf_bytes.find(b"\nendstream", start)
        if end == -1:
            end = pdf_bytes.find(b"endstream", start)
        if end == -1:
            continue
        raw_stream = pdf_bytes[start:end]
        if b"/FlateDecode" in dict_bytes:
            try:
                parts.append(zlib.decompress(raw_stream))
            except zlib.error:
                pass
        else:
            parts.append(raw_stream)
    return b"\n".join(parts)


def audit_pdf_file(path: str) -> dict:
    with open(path, "rb") as f_in:
        raw = f_in.read()
    decoded = extract_pdf_decoded_payloads(raw)
    canaries = sorted({m.decode("ascii") for m in re.findall(rb"SYNTH-CANARY-[A-Z0-9-]+", decoded)})
    has_cropbox = b"/CropBox" in raw
    has_acroform = b"/AcroForm" in raw
    has_xmp_or_info = (b"/Info " in raw) or (b"/Subtype /XML" in raw)
    page_count_m = re.search(rb"/Type /Pages\b.*?/Count\s+(\d+)", raw, re.S)
    pages = int(page_count_m.group(1)) if page_count_m else 1

    qpdf_ok = None
    if shutil.which("qpdf"):
        p = subprocess.run(["qpdf", "--check", path], capture_output=True, text=True)
        # qpdf exit 0 = completely clean PDF with zero warnings/errors
        qpdf_ok = p.returncode == 0

    pdftotext_canaries = None
    if shutil.which("pdftotext"):
        p = subprocess.run(["pdftotext", path, "-"], capture_output=True, text=True)
        if p.returncode == 0:
            pdftotext_canaries = sorted(set(re.findall(r"SYNTH-CANARY-[A-Z0-9-]+", p.stdout)))

    return {
        "bytes": len(raw),
        "pages": pages,
        "canaries_detected": canaries,
        "leak_detected": len(canaries) > 0,
        "cropbox_present": has_cropbox,
        "acroform_present": has_acroform,
        "metadata_present": has_xmp_or_info,
        "qpdf_check_clean": qpdf_ok,
        "pdftotext_canaries": pdftotext_canaries,
    }


def audit_ooxml_file(path: str, fmt: str) -> dict:
    with zipfile.ZipFile(path, "r") as zf:
        bad_member = zf.testzip()
        assert bad_member is None, f"Corrupt ZIP member {bad_member} in {path}"
        names = set(zf.namelist())
        assert "[Content_Types].xml" in names and "_rels/.rels" in names, f"Missing OPC root parts in {path}"

        xml_texts: dict[str, str] = {}
        for name in names:
            if name.endswith(".xml") or name.endswith(".rels"):
                content = zf.read(name).decode("utf-8")
                ET.fromstring(content)  # Verify strict XML well-formedness
                xml_texts[name] = content

    info: dict = {"opc_valid": True, "xml_parts": len(xml_texts)}
    if fmt == "docx":
        doc = xml_texts.get("word/document.xml", "")
        info["has_tracked_changes"] = ("<w:ins " in doc) or ("<w:del " in doc)
        info["has_comments"] = "word/comments.xml" in xml_texts
        info["has_table_merge"] = "<w:gridSpan " in doc
        info["has_rtl"] = "<w:bidi" in doc or "<w:rtl" in doc
        info["has_cjk"] = bool(re.search(r"[\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af]", doc))
        info["has_header"] = "word/header1.xml" in xml_texts
        info["has_custom_props"] = "docProps/custom.xml" in xml_texts
    elif fmt == "xlsx":
        wb = xml_texts.get("xl/workbook.xml", "")
        sheet_xmls = [v for k, v in xml_texts.items() if k.startswith("xl/worksheets/sheet")]
        joined_sheets = "\n".join(sheet_xmls)
        info["sheet_count"] = len(re.findall(r"<sheet\b", wb))
        info["formula_count"] = len(re.findall(r"<f>", joined_sheets))
        info["merged_ranges"] = len(re.findall(r"<mergeCell\b", joined_sheets))
        info["row_count"] = len(re.findall(r"<row\b", joined_sheets))
        sst = xml_texts.get("xl/sharedStrings.xml", "")
        info["shared_strings"] = len(re.findall(r"<si>", sst)) if sst else 0
    elif fmt == "pptx":
        pres = xml_texts.get("ppt/presentation.xml", "")
        slide_xmls = [v for k, v in xml_texts.items() if re.match(r"ppt/slides/slide\d+\.xml$", k)]
        joined_slides = "\n".join(slide_xmls)
        info["slides"] = len(slide_xmls)
        info["widescreen_16x9"] = 'cx="12192000" cy="6858000"' in pres
        info["has_speaker_notes"] = "ppt/notesSlides/notesSlide1.xml" in xml_texts
        info["has_cjk"] = bool(re.search(r"[\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af]", joined_slides))
    return info


def run_benchmark(roundtrip_soffice: bool = False, write_reports: bool = True) -> dict:
    if write_reports:
        os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(MANIFEST_PATH, encoding="utf-8") as mf:
        rows = [json.loads(line) for line in mf if line.strip()]
    results = []
    soffice_bin = shutil.which("soffice")

    with tempfile.TemporaryDirectory() as tmpdir:
        for row in rows:
            fpath = os.path.join(CORPUS_DIR, row["filename"])
            fmt = row["format"]
            if fmt == "pdf":
                res = audit_pdf_file(fpath)
                exp = row["expected"]
                passed = res["leak_detected"] == exp["expect_leak"]
                if exp.get("canary"):
                    passed = passed and (exp["canary"] in res["canaries_detected"])
                if res["qpdf_check_clean"] is False:
                    passed = False
            else:
                res = audit_ooxml_file(fpath, fmt)
                passed = res["opc_valid"]
                for k, v in row["expected"].items():
                    if k in res and res[k] != v:
                        passed = False
                if roundtrip_soffice and soffice_bin:
                    t0 = time.perf_counter()
                    p = subprocess.run(
                        [
                            soffice_bin,
                            "--headless",
                            f"-env:UserInstallation=file://{tmpdir}/lo_profile",
                            "--convert-to",
                            "pdf",
                            "--outdir",
                            tmpdir,
                            fpath,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                    out_pdf = os.path.join(tmpdir, os.path.splitext(row["filename"])[0] + ".pdf")
                    res["soffice_pdf_export_ok"] = (p.returncode == 0) and os.path.isfile(out_pdf) and os.path.getsize(out_pdf) > 0
                    res["soffice_export_ms"] = elapsed_ms
                    if not res["soffice_pdf_export_ok"]:
                        passed = False

            results.append({
                "id": row["id"],
                "filename": row["filename"],
                "format": fmt,
                "category": row["category"],
                "sha256": row["sha256"],
                "passed": passed,
                "metrics": res,
            })

    summary = {
        "totalFixtures": len(results),
        "passedFixtures": sum(1 for r in results if r["passed"]),
        "failedFixtures": sum(1 for r in results if not r["passed"]),
        "toolsDetected": {
            "qpdf": bool(shutil.which("qpdf")),
            "pdftotext": bool(shutil.which("pdftotext")),
            "ghostscript": bool(shutil.which("gs")),
            "soffice": bool(soffice_bin) if roundtrip_soffice else "skipped",
        },
        "results": results,
    }

    if write_reports:
        with open(os.path.join(RESULTS_DIR, "baseline-verification.json"), "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
            f.write("\n")

        md_lines = [
            "# Baseline Verification Report — Office & PDF Local Fidelity Benchmark (`v1.0.0`)",
            "",
            f"- **Total Synthetic Fixtures**: `{summary['totalFixtures']}` (`8` PDF + `6` DOCX + `6` XLSX + `5` PPTX)",
            f"- **Verification Result**: **`{summary['passedFixtures']} / {summary['totalFixtures']}` PASS**",
            f"- **Host CLI Cross-Validators**: `qpdf={summary['toolsDetected']['qpdf']}`, `pdftotext={summary['toolsDetected']['pdftotext']}`, `gs={summary['toolsDetected']['ghostscript']}`, `soffice={summary['toolsDetected']['soffice']}`",
            "",
            "| ID | Format | Category | Bytes | Key Verification Outcome | Status |",
            "| --- | :---: | --- | ---: | --- | :---: |",
        ]
        for r in results:
            m = r["metrics"]
            if r["format"] == "pdf":
                detail = f"leak={m['leak_detected']}, canaries={m['canaries_detected'] or 'none'}, qpdf_clean={m['qpdf_check_clean']}"
            else:
                soff = f", soffice_pdf={m['soffice_export_ms']}ms" if "soffice_export_ms" in m else ""
                detail = f"opc_valid={m['opc_valid']}, xml_parts={m['xml_parts']}{soff}"
            md_lines.append(
                f"| `{r['id']}` | `{r['format'].upper()}` | `{r['category']}` | `{m.get('bytes', '-') if r['format']=='pdf' else '-'}` | {detail} | {'PASS' if r['passed'] else 'FAIL'} |"
            )

        with open(os.path.join(RESULTS_DIR, "BASELINE-REPORT.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(md_lines) + "\n")

    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--roundtrip-soffice", action="store_true", help="Also verify headless LibreOffice PDF conversion on all 17 OOXML files")
    args = ap.parse_args()
    out = run_benchmark(roundtrip_soffice=args.roundtrip_soffice)
    print(f"BENCHMARK COMPLETE: {out['passedFixtures']}/{out['totalFixtures']} fixtures passed.")
    if out["failedFixtures"] > 0:
        raise SystemExit(1)
