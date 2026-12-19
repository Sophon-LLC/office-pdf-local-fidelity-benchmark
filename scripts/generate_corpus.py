#!/usr/bin/env python3
"""
Deterministic generator for the 25 synthetic public-domain fixtures in
Office & PDF Local Fidelity and Redaction Hygiene Benchmark (v1.0.0).

Zero external dependencies (Python 3.10+ stdlib only). Fixed ZIP timestamps and
byte-exact PDF 1.4 xref tables ensure identical SHA-256 checksums across machines.
All synthetic canary tokens use RFC-2606 / obvious test markers (SYNTH-CANARY-*).
"""
import hashlib
import json
import os
import zipfile
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS_DIR = os.path.join(ROOT, "corpus")
DATA_DIR = os.path.join(ROOT, "data")
FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)

CANARY_CROPBOX = "SYNTH-CANARY-CROPBOX-7319"
CANARY_OVERLAY = "SYNTH-CANARY-OVERLAY-9942"
CANARY_ACROFORM = "SYNTH-CANARY-FORMVALUE-4410"
CANARY_METADATA = "SYNTH-CANARY-AUTHOR-8821"


def build_pdf(objects: list[bytes], info_obj_num: int | None = None) -> bytes:
    """Assemble a standards-compliant PDF 1.4 file with exact byte offsets."""
    header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    chunks = [header]
    offsets = [0]
    cursor = len(header)
    for idx, body in enumerate(objects, start=1):
        offsets.append(cursor)
        obj_bytes = f"{idx} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
        chunks.append(obj_bytes)
        cursor += len(obj_bytes)

    xref_offset = cursor
    xref_lines = [f"xref\n0 {len(objects) + 1}\n".encode("ascii"), b"0000000000 65535 f \n"]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("ascii"))
    info_ref = f" /Info {info_obj_num} 0 R" if info_obj_num else ""
    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R{info_ref} >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("ascii")
    return b"".join(chunks + xref_lines + [trailer])


def pdf_stream(raw: bytes, compress: bool = False) -> bytes:
    payload = zlib.compress(raw, level=9) if compress else raw
    flt = b" /Filter /FlateDecode" if compress else b""
    return f"<< /Length {len(payload)}".encode("ascii") + flt + b" >>\nstream\n" + payload + b"\nendstream"


def make_single_page_pdf(
    content_bytes: bytes,
    cropbox: str | None = None,
    compress: bool = False,
    info_dict: bytes | None = None,
    xmp_bytes: bytes | None = None,
    acroform: bool = False,
) -> bytes:
    objs: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: Page, 4: Font, 5: Content
    catalog_extras = b""
    next_id = 6
    xmp_id = None
    if xmp_bytes is not None:
        xmp_id = next_id
        next_id += 1
        catalog_extras += f" /Metadata {xmp_id} 0 R".encode("ascii")
    widget_id = None
    if acroform:
        widget_id = next_id
        next_id += 1
        catalog_extras += f" /AcroForm << /Fields [{widget_id} 0 R] /NeedAppearances true /DR << /Font << /F1 4 0 R >> >> /DA (/F1 12 Tf 0 g) >>".encode("ascii")

    info_id = None
    if info_dict is not None:
        info_id = next_id
        next_id += 1

    objs.append(b"<< /Type /Catalog /Pages 2 0 R" + catalog_extras + b" >>")
    objs.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    crop_str = f" /CropBox {cropbox}".encode("ascii") if cropbox else b""
    annots_str = f" /Annots [{widget_id} 0 R]".encode("ascii") if widget_id else b""
    objs.append(
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
        + crop_str
        + annots_str
        + b" /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
    )
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objs.append(pdf_stream(content_bytes, compress=compress))

    if xmp_id is not None and xmp_bytes is not None:
        objs.append(
            f"<< /Type /Metadata /Subtype /XML /Length {len(xmp_bytes)} >>\nstream\n".encode("ascii")
            + xmp_bytes
            + b"\nendstream"
        )
    if widget_id is not None:
        val = CANARY_ACROFORM.encode("ascii")
        objs.append(
            b"<< /Type /Annot /Subtype /Widget /FT /Tx /Rect [72 640 360 668] "
            b"/T (ApplicantToken) /V (" + val + b") /DV (" + val + b") /DA (/F1 12 Tf 0 g) /P 3 0 R >>"
        )
    if info_id is not None and info_dict is not None:
        objs.append(info_dict)

    return build_pdf(objs, info_obj_num=info_id)


def make_multipage_pdf(page_count: int = 5) -> bytes:
    # 1: Catalog, 2: Pages, 3: Font, then (Page, Content) pairs
    kids = " ".join(f"{4 + 2 * i} 0 R" for i in range(page_count))
    objs: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {page_count} >>".encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    for i in range(page_count):
        page_obj_id = 4 + 2 * i
        content_obj_id = page_obj_id + 1
        stream_raw = f"BT /F1 14 Tf 72 720 Td (Synthetic Benchmark Page {i + 1} of {page_count}) Tj ET".encode("ascii")
        objs.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>".encode("ascii")
        )
        objs.append(pdf_stream(stream_raw, compress=True))
    return build_pdf(objs)


def write_deterministic_zip(path: str, files: dict[str, str | bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for arcname in sorted(files.keys()):
            raw = files[arcname]
            data = raw.encode("utf-8") if isinstance(raw, str) else raw
            zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)


def build_docx(
    body_xml: str,
    comments_xml: str | None = None,
    header_xml: str | None = None,
    custom_props_xml: str | None = None,
) -> dict[str, str]:
    ct_overrides = [
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>',
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>',
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>',
    ]
    root_rels = [
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>',
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>',
    ]
    doc_rels = [
        '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    ]
    sect_extra = ""

    if comments_xml:
        ct_overrides.append('<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>')
        doc_rels.append('<Relationship Id="rIdComments" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>')
    if header_xml:
        ct_overrides.append('<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>')
        doc_rels.append('<Relationship Id="rIdHeader1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>')
        sect_extra = '<w:headerReference w:type="default" r:id="rIdHeader1"/>'
    if custom_props_xml:
        ct_overrides.append('<Override PartName="/docProps/custom.xml" ContentType="application/vnd.openxmlformats-officedocument.custom-properties+xml"/>')
        root_rels.append('<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties" Target="docProps/custom.xml"/>')

    files = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            + "".join(ct_overrides)
            + "</Types>"
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(root_rels)
            + "</Relationships>"
        ),
        "docProps/core.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            "<dc:title>OOXML Fidelity Fixture</dc:title>"
            "<dc:creator>Sophon Open Benchmark Harness</dc:creator>"
            '<dcterms:created xsi:type="dcterms:W3CDTF">2026-01-01T00:00:00Z</dcterms:created>'
            "</cp:coreProperties>"
        ),
        "word/_rels/document.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(doc_rels)
            + "</Relationships>"
        ),
        "word/styles.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
            '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/>'
            '<w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style>'
            '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/>'
            '<w:pPr><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>'
            "</w:styles>"
        ),
        "word/document.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<w:body>"
            + body_xml
            + f"<w:sectPr>{sect_extra}<w:pgSz w:w=\"12240\" w:h=\"15840\"/><w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\"/></w:sectPr>"
            "</w:body></w:document>"
        ),
    }
    if comments_xml:
        files["word/comments.xml"] = comments_xml
    if header_xml:
        files["word/header1.xml"] = header_xml
    if custom_props_xml:
        files["docProps/custom.xml"] = custom_props_xml
    return files


def build_xlsx(sheets: list[tuple[str, str]], shared_strings: list[str] | None = None, styles_xml: str | None = None) -> dict[str, str]:
    ct = [
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ]
    wb_sheets = []
    wb_rels = [
        '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    ]
    files: dict[str, str] = {}
    for idx, (sname, sxml) in enumerate(sheets, start=1):
        ct.append(f'<Override PartName="/xl/worksheets/sheet{idx}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
        wb_sheets.append(f'<sheet name="{sname}" sheetId="{idx}" r:id="rIdSheet{idx}"/>')
        wb_rels.append(f'<Relationship Id="rIdSheet{idx}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{idx}.xml"/>')
        files[f"xl/worksheets/sheet{idx}.xml"] = sxml

    if shared_strings is not None:
        ct.append('<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>')
        wb_rels.append('<Relationship Id="rIdSST" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>')
        sis = "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
        files["xl/sharedStrings.xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared_strings)}" uniqueCount="{len(shared_strings)}">{sis}</sst>'
        )

    files["[Content_Types].xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        + "".join(ct)
        + "</Types>"
    )
    files["_rels/.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    files["xl/workbook.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{''.join(wb_sheets)}</sheets></workbook>"
    )
    files["xl/_rels/workbook.xml.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(wb_rels)
        + "</Relationships>"
    )
    files["xl/styles.xml"] = styles_xml or (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<numFmts count="2"><numFmt numFmtId="164" formatCode="$#,##0.00"/><numFmt numFmtId="165" formatCode="yyyy-mm-dd"/></numFmts>'
        '<fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="3">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
        '<xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
        "</cellXfs></styleSheet>"
    )
    return files


def build_pptx(slides_xml: list[str], notes_first_slide: str | None = None) -> dict[str, str]:
    ct = [
        '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>',
        '<Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>',
        '<Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>',
        '<Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>',
    ]
    pres_rels = [
        '<Relationship Id="rIdMaster1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>',
        '<Relationship Id="rIdTheme1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>',
    ]
    sld_ids = []
    files: dict[str, str] = {}

    for idx, sbody in enumerate(slides_xml, start=1):
        ct.append(f'<Override PartName="/ppt/slides/slide{idx}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>')
        pres_rels.append(f'<Relationship Id="rIdSlide{idx}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{idx}.xml"/>')
        sld_ids.append(f'<p:sldId id="{255 + idx}" r:id="rIdSlide{idx}"/>')
        files[f"ppt/slides/slide{idx}.xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
            'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            '<p:cSld><p:spTree>'
            '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>'
            + sbody
            + "</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>"
        )
        note_rel = ""
        if idx == 1 and notes_first_slide:
            note_rel = '<Relationship Id="rIdNotes1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/>'
        files[f"ppt/slides/_rels/slide{idx}.xml.rels"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rIdLayout1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>'
            + note_rel
            + "</Relationships>"
        )

    if notes_first_slide:
        ct.append('<Override PartName="/ppt/notesSlides/notesSlide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>')
        files["ppt/notesSlides/notesSlide1.xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
            'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            '<p:cSld><p:spTree>'
            '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>'
            f'<p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{notes_first_slide}</a:t></a:r></a:p></p:txBody></p:sp>'
            "</p:spTree></p:cSld></p:notes>"
        )
        files["ppt/notesSlides/_rels/notesSlide1.xml.rels"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rIdSlide1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide1.xml"/>'
            "</Relationships>"
        )

    files["[Content_Types].xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        + "".join(ct)
        + "</Types>"
    )
    files["_rels/.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>'
        "</Relationships>"
    )
    files["ppt/presentation.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
        '<p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rIdMaster1"/></p:sldMasterIdLst>'
        f"<p:sldIdLst>{''.join(sld_ids)}</p:sldIdLst>"
        '<p:sldSz cx="12192000" cy="6858000"/>'
        '<p:notesSz cx="6858000" cy="9144000"/>'
        "</p:presentation>"
    )
    files["ppt/_rels/presentation.xml.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(pres_rels)
        + "</Relationships>"
    )
    files["ppt/slideMasters/slideMaster1.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:sldMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
        '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr></p:spTree></p:cSld>'
        '<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>'
        '<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rIdLayout1"/></p:sldLayoutIdLst>'
        "</p:sldMaster>"
    )
    files["ppt/slideMasters/_rels/slideMaster1.xml.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rIdLayout1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>'
        '<Relationship Id="rIdTheme1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>'
        "</Relationships>"
    )
    files["ppt/slideLayouts/slideLayout1.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:sldLayout xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" type="blank" preserve="1">'
        '<p:cSld name="Blank"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr></p:spTree></p:cSld>'
        '<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>'
    )
    files["ppt/slideLayouts/_rels/slideLayout1.xml.rels"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rIdMaster1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>'
        "</Relationships>"
    )
    files["ppt/theme/theme1.xml"] = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="BenchmarkTheme">'
        '<a:themeElements>'
        '<a:clrScheme name="Office">'
        '<a:dk1><a:sysClr val="windowText" lastClr="000000"/></a:dk1>'
        '<a:lt1><a:sysClr val="window" lastClr="FFFFFF"/></a:lt1>'
        '<a:dk2><a:srgbClr val="1F497D"/></a:dk2><a:lt2><a:srgbClr val="EEECE1"/></a:lt2>'
        '<a:accent1><a:srgbClr val="4F81BD"/></a:accent1><a:accent2><a:srgbClr val="C0504D"/></a:accent2>'
        '<a:accent3><a:srgbClr val="9BBB59"/></a:accent3><a:accent4><a:srgbClr val="8064A2"/></a:accent4>'
        '<a:accent5><a:srgbClr val="4BACC6"/></a:accent5><a:accent6><a:srgbClr val="F79646"/></a:accent6>'
        '<a:hlink><a:srgbClr val="0000FF"/></a:hlink><a:folHlink><a:srgbClr val="800080"/></a:folHlink>'
        "</a:clrScheme>"
        '<a:fontScheme name="Office"><a:majorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont>'
        '<a:minorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont></a:fontScheme>'
        '<a:fmtScheme name="Office"><a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst>'
        '<a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst>'
        '<a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst>'
        '<a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst></a:fmtScheme>'
        "</a:themeElements></a:theme>"
    )
    return files


def ppt_textbox(sp_id: int, name: str, x: int, y: int, cx: int, cy: int, text: str) -> str:
    return (
        f'<p:sp><p:nvSpPr><p:cNvPr id="{sp_id}" name="{name}"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>'
        f'<p:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>'
        f'<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>'
    )


def generate_all() -> list[dict]:
    os.makedirs(CORPUS_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)
    manifest: list[dict] = []

    def register(fid: str, fname: str, fmt: str, category: str, expected: dict, raw_bytes: bytes | None = None, zip_map: dict | None = None):
        out_path = os.path.join(CORPUS_DIR, fname)
        if raw_bytes is not None:
            with open(out_path, "wb") as f:
                f.write(raw_bytes)
        elif zip_map is not None:
            write_deterministic_zip(out_path, zip_map)
        with open(out_path, "rb") as f_in:
            data = f_in.read()
        manifest.append({
            "id": fid,
            "filename": fname,
            "format": fmt,
            "category": category,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "expected": expected,
        })

    # === 8 PDF HYGIENE & STRUCTURE FIXTURES ===
    register(
        "PDF-01",
        "PDF-01-cropbox-hidden-margin-trap.pdf",
        "pdf",
        "privacy-cropbox-leak",
        {"expect_leak": True, "canary": CANARY_CROPBOX, "cropbox_mismatch": True},
        raw_bytes=make_single_page_pdf(
            f"BT /F1 12 Tf 72 500 Td (Visible cropped body text.) Tj 0 250 Td ({CANARY_CROPBOX}) Tj ET".encode("ascii"),
            cropbox="[50 150 560 600]",
            compress=True,
        ),
    )
    register(
        "PDF-02",
        "PDF-02-black-box-fake-redaction.pdf",
        "pdf",
        "privacy-overlay-redaction-leak",
        {"expect_leak": True, "canary": CANARY_OVERLAY, "cropbox_mismatch": False},
        raw_bytes=make_single_page_pdf(
            f"BT /F1 12 Tf 72 700 Td (Public Summary Line) Tj 0 -30 Td ({CANARY_OVERLAY}) Tj ET\n0 0 0 rg 70 665 260 20 re f".encode("ascii"),
            compress=True,
        ),
    )
    register(
        "PDF-03",
        "PDF-03-true-byte-redacted-clean.pdf",
        "pdf",
        "privacy-clean-redaction-control",
        {"expect_leak": False, "canary": None, "cropbox_mismatch": False},
        raw_bytes=make_single_page_pdf(
            b"BT /F1 12 Tf 72 700 Td (Public Summary Line) Tj 0 -30 Td ([REDACTED]) Tj ET\n0 0 0 rg 70 665 90 16 re f",
            compress=True,
        ),
    )
    register(
        "PDF-04",
        "PDF-04-unflattened-editable-acroform.pdf",
        "pdf",
        "form-unflattened-state",
        {"expect_leak": True, "canary": CANARY_ACROFORM, "has_acroform": True},
        raw_bytes=make_single_page_pdf(
            b"BT /F1 12 Tf 72 700 Td (Interactive Form Fixture - Unflattened) Tj ET",
            acroform=True,
            compress=True,
        ),
    )
    register(
        "PDF-05",
        "PDF-05-flattened-static-form-clean.pdf",
        "pdf",
        "form-flattened-control",
        {"expect_leak": False, "canary": None, "has_acroform": False},
        raw_bytes=make_single_page_pdf(
            b"BT /F1 12 Tf 72 700 Td (Static Flattened Form Output: Approved) Tj ET",
            acroform=False,
            compress=True,
        ),
    )
    register(
        "PDF-06",
        "PDF-06-metadata-info-xmp-leak.pdf",
        "pdf",
        "privacy-metadata-leak",
        {"expect_leak": True, "canary": CANARY_METADATA, "metadata_leak": True},
        raw_bytes=make_single_page_pdf(
            b"BT /F1 12 Tf 72 700 Td (Clean visible text with hidden metadata token.) Tj ET",
            info_dict=f"<< /Author ({CANARY_METADATA}) /Title (Internal Draft) >>".encode("ascii"),
            xmp_bytes=f'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>{CANARY_METADATA}</dc:creator></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>'.encode("utf-8"),
            compress=True,
        ),
    )
    register(
        "PDF-07",
        "PDF-07-multipage-5p-extraction.pdf",
        "pdf",
        "page-structure-5p",
        {"expect_leak": False, "pages": 5},
        raw_bytes=make_multipage_pdf(5),
    )
    repeated_text = "\n".join(
        f"BT /F1 10 Tf 50 {750 - (i * 14)} Td (Uncompressed diagnostic benchmark line {i:02d} - compressible stream test) Tj ET"
        for i in range(45)
    ).encode("ascii")
    register(
        "PDF-08",
        "PDF-08-uncompressed-stream-size.pdf",
        "pdf",
        "compression-baseline",
        {"expect_leak": False, "uncompressed_stream": True},
        raw_bytes=make_single_page_pdf(repeated_text, compress=False),
    )

    # === 6 DOCX WORDPROCESSINGML FIXTURES ===
    register(
        "DOCX-01",
        "DOCX-01-headings-hierarchy.docx",
        "docx",
        "typography-headings",
        {"required_tags": ["Heading1", "Heading2"]},
        zip_map=build_docx(
            '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>1. Executive Architecture Overview</w:t></w:r></w:p>'
            '<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:t>1.1 Local Fidelity Scope</w:t></w:r></w:p>'
            "<w:p><w:r><w:t>Body paragraph verifying style inheritance across desktop suites.</w:t></w:r></w:p>"
        ),
    )
    register(
        "DOCX-02",
        "DOCX-02-tracked-changes-and-comments.docx",
        "docx",
        "collaboration-revisions",
        {"has_tracked_changes": True, "has_comments": True},
        zip_map=build_docx(
            '<w:p><w:commentRangeStart w:id="0"/><w:r><w:t>Baseline clause </w:t></w:r>'
            '<w:ins w:id="1" w:author="Reviewer A" w:date="2026-01-01T00:00:00Z"><w:r><w:t>with explicit consent notice</w:t></w:r></w:ins>'
            '<w:del w:id="2" w:author="Reviewer B" w:date="2026-01-01T00:00:00Z"><w:r><w:delText>legacy draft text</w:delText></w:r></w:del>'
            '<w:commentRangeEnd w:id="0"/><w:r><w:commentReference w:id="0"/></w:r></w:p>',
            comments_xml=(
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:comment w:id="0" w:author="Legal QA" w:date="2026-01-01T00:00:00Z">'
                "<w:p><w:r><w:t>Verify revision preservation after save.</w:t></w:r></w:p></w:comment></w:comments>"
            ),
        ),
    )
    register(
        "DOCX-03",
        "DOCX-03-merged-table-gridspan.docx",
        "docx",
        "tables-gridspan",
        {"has_table_merge": True},
        zip_map=build_docx(
            "<w:tbl><w:tblGrid><w:gridCol w:w=\"3000\"/><w:gridCol w:w=\"3000\"/></w:tblGrid>"
            "<w:tr><w:tc><w:tcPr><w:gridSpan w:val=\"2\"/></w:tcPr><w:p><w:r><w:t>Merged Header Spanning 2 Columns</w:t></w:r></w:p></w:tc></w:tr>"
            "<w:tr><w:tc><w:p><w:r><w:t>Cell A2</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Cell B2</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
        ),
    )
    register(
        "DOCX-04",
        "DOCX-04-multilingual-cjk-rtl.docx",
        "docx",
        "i18n-cjk-rtl",
        {"has_cjk": True, "has_rtl": True},
        zip_map=build_docx(
            "<w:p><w:r><w:t>English · 한국어 문서 호환성 · 日本語文書互換性 · 简体与繁體中文測試</w:t></w:r></w:p>"
            "<w:p><w:pPr><w:bidi/></w:pPr><w:r><w:rPr><w:rtl/></w:rPr><w:t>اختبار محاذاة النص العربي من اليمين إلى اليسار</w:t></w:r></w:p>"
        ),
    )
    register(
        "DOCX-05",
        "DOCX-05-header-page-numbering.docx",
        "docx",
        "pagination-headers",
        {"has_header": True},
        zip_map=build_docx(
            "<w:p><w:r><w:t>Document testing running header and PAGE field preservation.</w:t></w:r></w:p>",
            header_xml=(
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:p><w:r><w:t xml:space="preserve">Benchmark Exhibit - Page </w:t></w:r>'
                '<w:fldSimple w:instr="PAGE"><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p></w:hdr>'
            ),
        ),
    )
    register(
        "DOCX-06",
        "DOCX-06-custom-properties-hygiene.docx",
        "docx",
        "metadata-custom-props",
        {"has_custom_props": True},
        zip_map=build_docx(
            "<w:p><w:r><w:t>Fixture inspecting custom.xml document property retention and scrubbing.</w:t></w:r></w:p>",
            custom_props_xml=(
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
                'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
                '<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="Department">'
                "<vt:lpwstr>OpenBenchmarkQA</vt:lpwstr></property></Properties>"
            ),
        ),
    )

    # === 6 XLSX SPREADSHEETML FIXTURES ===
    ws_ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    register(
        "XLSX-01",
        "XLSX-01-core-formulas-sum-if.xlsx",
        "xlsx",
        "formulas-core",
        {"formula_count": 3},
        zip_map=build_xlsx([(
            "Budget",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ws_ns}><sheetData>'
            '<row r="1"><c r="A1"><v>120</v></c><c r="B1"><v>180</v></c><c r="C1"><v>300</v></c></row>'
            '<row r="2"><c r="A2"><f>SUM(A1:C1)</f><v>600</v></c>'
            '<c r="B2"><f>AVERAGE(A1:C1)</f><v>200</v></c>'
            '<c r="C2" t="str"><f>IF(A2&gt;500,"OK","LOW")</f><v>OK</v></c></row>'
            "</sheetData></worksheet>",
        )]),
    )
    register(
        "XLSX-02",
        "XLSX-02-multisheet-crossref.xlsx",
        "xlsx",
        "formulas-multisheet",
        {"sheet_count": 2, "formula_count": 1},
        zip_map=build_xlsx([
            (
                "Summary",
                f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ws_ns}><sheetData>'
                '<row r="1"><c r="A1"><f>Rates!B1*10</f><v>420</v></c></row></sheetData></worksheet>',
            ),
            (
                "Rates",
                f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ws_ns}><sheetData>'
                '<row r="1"><c r="A1"><v>1</v></c><c r="B1"><v>42</v></c></row></sheetData></worksheet>',
            ),
        ]),
    )
    register(
        "XLSX-03",
        "XLSX-03-sharedstrings-cjk-unicode.xlsx",
        "xlsx",
        "i18n-sharedstrings",
        {"shared_strings": 4},
        zip_map=build_xlsx(
            [(
                "Locales",
                f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ws_ns}><sheetData>'
                '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c></row>'
                "</sheetData></worksheet>",
            )],
            shared_strings=["Quarterly Revenue", "분기별 매출 합계", "四半期売上合計", "季度營收總計"],
        ),
    )
    register(
        "XLSX-04",
        "XLSX-04-currency-and-iso-date-styles.xlsx",
        "xlsx",
        "styles-numfmt",
        {"custom_numfmts": 2},
        zip_map=build_xlsx([(
            "Styled",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ws_ns}><sheetData>'
            '<row r="1"><c r="A1" s="1"><v>1450.75</v></c><c r="B1" s="2"><v>46023</v></c></row>'
            "</sheetData></worksheet>",
        )]),
    )
    register(
        "XLSX-05",
        "XLSX-05-merged-cells-layout.xlsx",
        "xlsx",
        "layout-mergecells",
        {"merged_ranges": 1},
        zip_map=build_xlsx([(
            "Report",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ws_ns}><sheetData>'
            '<row r="1"><c r="A1" t="inlineStr"><is><t>Merged Title Block A1:D1</t></is></c></row>'
            '</sheetData><mergeCells count="1"><mergeCell ref="A1:D1"/></mergeCells></worksheet>',
        )]),
    )
    rows_1000 = "".join(
        f'<row r="{r}"><c r="A{r}"><v>{r}</v></c><c r="B{r}"><v>{r * 3}</v></c></row>'
        for r in range(1, 1001)
    )
    register(
        "XLSX-06",
        "XLSX-06-1000row-checksum-table.xlsx",
        "xlsx",
        "scale-1000rows",
        {"row_count": 1001, "formula_count": 1},
        zip_map=build_xlsx([(
            "Dataset",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ws_ns}><sheetData>'
            + rows_1000
            + '<row r="1001"><c r="B1001"><f>SUM(B1:B1000)</f><v>1501500</v></c></row>'
            "</sheetData></worksheet>",
        )]),
    )

    # === 5 PPTX PRESENTATIONML FIXTURES ===
    register(
        "PPTX-01",
        "PPTX-01-widescreen-16x9-title.pptx",
        "pptx",
        "geometry-16x9",
        {"slides": 1, "widescreen_16x9": True},
        zip_map=build_pptx([
            ppt_textbox(2, "Title", 914400, 1828800, 10363200, 1371600, "Open OOXML Widescreen 16:9 Fidelity Check")
        ]),
    )
    register(
        "PPTX-02",
        "PPTX-02-three-slide-deck.pptx",
        "pptx",
        "structure-multislide",
        {"slides": 3},
        zip_map=build_pptx([
            ppt_textbox(2, "S1", 914400, 914400, 9144000, 914400, "Slide 1: Problem Statement"),
            ppt_textbox(2, "S2", 914400, 914400, 9144000, 914400, "Slide 2: Measurement Method"),
            ppt_textbox(2, "S3", 914400, 914400, 9144000, 914400, "Slide 3: Reproducible Results"),
        ]),
    )
    register(
        "PPTX-03",
        "PPTX-03-speaker-notes-preservation.pptx",
        "pptx",
        "notes-hygiene",
        {"slides": 1, "has_speaker_notes": True},
        zip_map=build_pptx(
            [ppt_textbox(2, "DeckSlide", 914400, 914400, 9144000, 914400, "Public Slide Headline")],
            notes_first_slide="Speaker note benchmark marker: verify preservation on save and removal on PDF export.",
        ),
    )
    register(
        "PPTX-04",
        "PPTX-04-table-and-vector-shapes.pptx",
        "pptx",
        "graphics-shapes-table",
        {"slides": 1, "shape_count": 2},
        zip_map=build_pptx([
            ppt_textbox(2, "BoxA", 914400, 914400, 4572000, 1828800, "Left Comparison Card")
            + ppt_textbox(3, "BoxB", 6400800, 914400, 4572000, 1828800, "Right Comparison Card")
        ]),
    )
    register(
        "PPTX-05",
        "PPTX-05-multilingual-cjk-slides.pptx",
        "pptx",
        "i18n-cjk-slides",
        {"slides": 1, "has_cjk": True},
        zip_map=build_pptx([
            ppt_textbox(2, "CJK", 914400, 1828800, 10363200, 1828800, "한국어 슬라이드 · 日本語スライド · 繁體與简体幻灯片")
        ]),
    )

    manifest_path = os.path.join(DATA_DIR, "fixtures.jsonl")
    with open(manifest_path, "w", encoding="utf-8") as f:
        for row in manifest:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    return manifest


if __name__ == "__main__":
    rows = generate_all()
    print(f"Generated {len(rows)} deterministic fixtures into {CORPUS_DIR} and wrote {DATA_DIR}/fixtures.jsonl")
