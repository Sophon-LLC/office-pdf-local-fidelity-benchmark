#!/usr/bin/env python3
"""Phase 18: PDF Digital Signature Forensics — Cryptographic Validity vs. Sanitization Survival,
Signature-Dictionary Metadata (`/Name`/`/Reason`/`/Location`/`/ContactInfo`/`/Prop_Build`),
`/Perms /DocMDP`, Unsigned `/SV` Seed Values, Binary DER X.509 & CMS `/Contents` Slack Space,
PAdES `/DSS` LTV Streams, `/AP /N` Concealment & Post-Signature Incremental Update Hygiene Study.

Evaluates 15 deterministic synthetic PDF 1.7 scenarios (13 zero-pixel stealth digital-signature
forensic channels + 2 visual/cryptographic calibration controls) across 4 local CLI pipelines:
  1. qpdf                  (structural rewrite)
  2. gs_pdfwrite_default   (Ghostscript pdfwrite default)
  3. gs_pdfwrite_noannots  (Ghostscript pdfwrite -dShowAnnots=false)
  4. gs_pdfimage24         (Ghostscript pdfimage24 @ 72 DPI full rasterization)

Pure Python 3 stdlib (including deterministic RSA-2048 SHA-256 PKCS#1 v1.5 + ASN.1 DER X.509 v3
+ RFC 5652 CMS SignedData); zero external Python dependencies.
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
JSON_OUT_PATH = RESULTS_DIR / "pdf-signature-forensics-hygiene-study.json"
MD_OUT_PATH = RESULTS_DIR / "PDF-SIGNATURE-FORENSICS-HYGIENE-STUDY.md"

SCHEMA_VERSION = "1.0.0"
STUDY_ID = "phase18-pdf-signature-forensics-hygiene-study"
RENDER_DPI = 72
EXPECTED_PAGE_WIDTH_PX = 612
EXPECTED_PAGE_HEIGHT_PX = 792
PIXEL_DIFF_THRESHOLD = 10
VISIBLE_MIN_DIFF_PIXELS = 250
BASE_VISIBLE_TOKEN = "Public Base Document Line"
VISIBLE_STAMP_TOKEN = "Digitally Signed: Public Compliance"

STAGES = (
    "original",
    "qpdf",
    "gs_pdfwrite_default",
    "gs_pdfwrite_noannots",
    "gs_pdfimage24",
)
PIPELINES = STAGES[1:]
VALID_PDFSIG_STATUSES = frozenset({"valid", "digest_mismatch", "invalid", "unsigned", "none"})

_HEX_TOKEN_RE = re.compile(rb"<([0-9A-Fa-f \t\r\n\x0c\x00]+)>")
_STREAM_START_RE = re.compile(rb"stream(?:\r\n|\n|\r)")
_ENDSTREAM_RE = re.compile(rb"(?:\r\n|\n|\r)?endstream")
_LITERAL_CONT_RE = re.compile(rb"\\(?:\r\n|\n|\r)")

# Deterministic non-secret synthetic benchmark-only RSA-2048 keypair (SHA-512 seeded, zero prod use)
_RSA_OFFSET_P = 101
_RSA_OFFSET_Q = 589
_RSA_E = 65537
_RSA_P = (
    int.from_bytes(
        hashlib.sha512(b"sophon-p18-prime-p-0").digest() + hashlib.sha512(b"sophon-p18-prime-p-1").digest(),
        "big",
    )
    | (1 << 1023)
    | (1 << 1022)
    | 1
) + 2 * _RSA_OFFSET_P
_RSA_Q = (
    int.from_bytes(
        hashlib.sha512(b"sophon-p18-prime-q-0").digest() + hashlib.sha512(b"sophon-p18-prime-q-1").digest(),
        "big",
    )
    | (1 << 1023)
    | (1 << 1022)
    | 1
) + 2 * _RSA_OFFSET_Q
_RSA_N = _RSA_P * _RSA_Q
_RSA_D = pow(_RSA_E, -1, (_RSA_P - 1) * (_RSA_Q - 1))


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    category: str
    title: str
    description: str
    is_control: bool
    is_signed: bool
    has_post_sig_incremental: bool
    expected_hidden_canaries: tuple[str, ...]
    pdf_bytes: bytes


# --- Pure-Python Stdlib ASN.1 DER + X.509 v3 + RFC 5652 CMS SignedData Builder ---


def _der_len(length: int) -> bytes:
    if length < 0:
        raise ValueError(f"Negative DER length: {length}")
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _der_int(value: int) -> bytes:
    if value < 0:
        raise ValueError("Only non-negative DER integers supported")
    if value == 0:
        return _der_tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return _der_tlv(0x02, raw)


def _der_oid(arcs: tuple[int, ...]) -> bytes:
    if len(arcs) < 2:
        raise ValueError(f"OID requires >= 2 arcs, got {arcs!r}")
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        if arc < 0:
            raise ValueError(f"Negative OID arc: {arc}")
        if arc == 0:
            out.append(0)
        else:
            parts: list[int] = []
            v = arc
            while v:
                parts.append(v & 0x7F)
                v >>= 7
            for idx, part in enumerate(reversed(parts)):
                out.append(part | (0x80 if idx < len(parts) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_attr(oid: tuple[int, ...], value_tlv: bytes) -> bytes:
    return _der_tlv(0x31, _der_tlv(0x30, _der_oid(oid) + value_tlv))


def _rsa_sign_sha256(message: bytes) -> bytes:
    """Compute a deterministic RSASSA-PKCS1-v1_5 SHA-256 signature with the synthetic 2048-bit key."""
    digest = hashlib.sha256(message).digest()
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    k = (_RSA_N.bit_length() + 7) // 8
    ps = b"\xFF" * (k - len(digest_info) - 3)
    em = b"\x00\x01" + ps + b"\x00" + digest_info
    sig_int = pow(int.from_bytes(em, "big"), _RSA_D, _RSA_N)
    return sig_int.to_bytes(k, "big")


def build_cms_signed_data(
    signed_bytes: bytes,
    *,
    cn: str = "Synth Public Signer",
    ou: str | None = None,
    email: str | None = None,
    private_ext_oid: tuple[int, ...] | None = None,
    private_ext_value: bytes | None = None,
    slack_bytes: bytes = b"",
) -> bytes:
    """Build a valid RFC 5652 DER CMS SignedData + self-signed X.509 v3 Certificate."""
    rdns = [_der_attr((2, 5, 4, 3), _der_tlv(0x0C, cn.encode("utf-8")))]
    if ou is not None:
        rdns.append(_der_attr((2, 5, 4, 11), _der_tlv(0x0C, ou.encode("utf-8"))))
    if email is not None:
        rdns.append(_der_attr((1, 2, 840, 113549, 1, 9, 1), _der_tlv(0x16, email.encode("ascii"))))
    name = _der_tlv(0x30, b"".join(rdns))

    validity = _der_tlv(0x30, _der_tlv(0x17, b"260101000000Z") + _der_tlv(0x17, b"300101000000Z"))
    alg_sha256_rsa = _der_tlv(0x30, _der_oid((1, 2, 840, 113549, 1, 1, 11)) + _der_tlv(0x05, b""))
    alg_rsa = _der_tlv(0x30, _der_oid((1, 2, 840, 113549, 1, 1, 1)) + _der_tlv(0x05, b""))
    spki = _der_tlv(0x30, alg_rsa + _der_tlv(0x03, b"\x00" + _der_tlv(0x30, _der_int(_RSA_N) + _der_int(_RSA_E))))

    exts_tlv = b""
    if private_ext_oid is not None and private_ext_value is not None:
        ext_seq = _der_tlv(0x30, _der_oid(private_ext_oid) + _der_tlv(0x04, private_ext_value))
        exts_tlv = _der_tlv(0xA3, _der_tlv(0x30, ext_seq))

    tbs = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_int(2))
        + _der_int(0x180001)
        + alg_sha256_rsa
        + name
        + validity
        + name
        + spki
        + exts_tlv,
    )
    cert = _der_tlv(0x30, tbs + alg_sha256_rsa + _der_tlv(0x03, b"\x00" + _rsa_sign_sha256(tbs)))

    alg_sha256 = _der_tlv(0x30, _der_oid((2, 16, 840, 1, 101, 3, 4, 2, 1)) + _der_tlv(0x05, b""))
    encap = _der_tlv(0x30, _der_oid((1, 2, 840, 113549, 1, 7, 1)))
    attr_ct = _der_tlv(0x30, _der_oid((1, 2, 840, 113549, 1, 9, 3)) + _der_tlv(0x31, _der_oid((1, 2, 840, 113549, 1, 7, 1))))
    attr_md = _der_tlv(
        0x30,
        _der_oid((1, 2, 840, 113549, 1, 9, 4)) + _der_tlv(0x31, _der_tlv(0x04, hashlib.sha256(signed_bytes).digest())),
    )
    attrs_body = b"".join(sorted([attr_ct, attr_md]))
    sig_val = _rsa_sign_sha256(_der_tlv(0x31, attrs_body))

    signer_info = _der_tlv(
        0x30,
        _der_int(1)
        + _der_tlv(0x30, name + _der_int(0x180001))
        + alg_sha256
        + _der_tlv(0xA0, attrs_body)
        + alg_rsa
        + _der_tlv(0x04, sig_val),
    )
    signed_data = _der_tlv(
        0x30,
        _der_int(1) + _der_tlv(0x31, alg_sha256) + encap + _der_tlv(0xA0, cert) + _der_tlv(0x31, signer_info),
    )
    cms = _der_tlv(0x30, _der_oid((1, 2, 840, 113549, 1, 7, 2)) + _der_tlv(0xA0, signed_data))
    return cms + slack_bytes


# --- Deterministic PDF 1.7 + Cryptographic ByteRange / Incremental Builder ---


def _build_pdf_17(objects: dict[int, bytes]) -> bytes:
    """Assemble a deterministic, cross-reference-valid PDF 1.7 binary."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode("ascii") + objects[num] + b"\nendobj\n"
    xref_pos = len(out)
    size = max(objects) + 1
    out += f"xref\n0 {size}\n0000000000 65535 f \n".encode("ascii")
    for n in range(1, size):
        out += f"{offsets[n]:010d} 00000 n \n".encode("ascii")
    out += f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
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


def _build_signed_pdf(
    *,
    sig_extra_dict: str = "",
    catalog_extra: str = "",
    extra_objects: dict[int, bytes] | None = None,
    ap_stream: bytes | None = None,
    widget_rect: str = "[0 0 0 0]",
    cms_cn: str = "Synth Public Signer",
    cms_ou: str | None = None,
    cms_email: str | None = None,
    cms_private_ext_oid: tuple[int, ...] | None = None,
    cms_private_ext_value: bytes | None = None,
    cms_slack: bytes = b"",
    contents_hex_len: int = 4400,
) -> bytes:
    """Build a cryptographically valid RSA-2048 SHA-256 signed PDF 1.7 document."""
    br_ph = b"[0000000000 0000000000 0000000000 0000000000]"
    objs = _base_objects()
    if extra_objects:
        objs.update(extra_objects)

    ap_ref = ""
    if ap_stream is not None:
        ap_id = max(max(objs), 7) + 1
        objs[ap_id] = _stream_obj(
            ap_stream,
            "/Type /XObject /Subtype /Form /BBox [0 0 240 36] /Resources << /Font << /F1 4 0 R >> >>",
        )
        ap_ref = f" /AP << /N {ap_id} 0 R >>"

    sig_extra = f" {sig_extra_dict}" if sig_extra_dict else ""
    objs[7] = (
        f"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached "
        f"/ByteRange {br_ph.decode('ascii')} /Contents <{'0' * contents_hex_len}> "
        f"/M (D:20260101120000Z){sig_extra} >>"
    ).encode("ascii")
    objs[6] = (
        f"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) "
        f"/Rect {widget_rect} /F 4 /P 3 0 R /V 7 0 R{ap_ref} >>"
    ).encode("ascii")
    objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>"
    )
    cat_extra = f" {catalog_extra}" if catalog_extra else ""
    objs[1] = f"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /SigFlags 3 >>{cat_extra} >>".encode(
        "ascii"
    )

    raw = bytearray(_build_pdf_17(objs))
    c_start = raw.index(b"/Contents <") + len(b"/Contents ")
    c_end = raw.index(b">", c_start) + 1
    br_bytes = f"[0 {c_start} {c_end} {len(raw) - c_end}]".encode("ascii")
    if len(br_bytes) > len(br_ph):
        raise ValueError("ByteRange exceeds placeholder width")
    br_pos = raw.index(br_ph)
    raw[br_pos : br_pos + len(br_ph)] = br_bytes + b" " * (len(br_ph) - len(br_bytes))

    signed_region = bytes(raw[:c_start]) + bytes(raw[c_end:])
    cms = build_cms_signed_data(
        signed_region,
        cn=cms_cn,
        ou=cms_ou,
        email=cms_email,
        private_ext_oid=cms_private_ext_oid,
        private_ext_value=cms_private_ext_value,
        slack_bytes=cms_slack,
    )
    cms_hex = cms.hex().upper().encode("ascii")
    if len(cms_hex) > contents_hex_len:
        raise ValueError(f"CMS hex length {len(cms_hex)} exceeds placeholder {contents_hex_len}")
    raw[c_start + 1 : c_start + 1 + len(cms_hex)] = cms_hex
    return bytes(raw)


def _append_incremental_update(base_pdf: bytes, updates: dict[int, bytes]) -> bytes:
    """Append a valid PDF incremental revision outside the original signed /ByteRange."""
    out = bytearray(base_pdf)
    prev_xref = int(base_pdf[base_pdf.rindex(b"startxref\n") + 10 :].split()[0])
    size_match = re.search(rb"/Size\s+(\d+)", base_pdf[base_pdf.rindex(b"trailer") :])
    if not size_match:
        raise ValueError("Could not locate /Size in base trailer")
    prev_size = int(size_match.group(1))
    new_size = max(prev_size, max(updates) + 1)

    offsets: dict[int, int] = {}
    for oid in sorted(updates):
        offsets[oid] = len(out)
        out += f"{oid} 0 obj\n".encode("ascii") + updates[oid] + b"\nendobj\n"

    xref2 = len(out)
    out += b"xref\n"
    for oid in sorted(updates):
        out += f"{oid} 1\n{offsets[oid]:010d} 00000 n \n".encode("ascii")
    out += (
        f"trailer\n<< /Size {new_size} /Root 1 0 R /Prev {prev_xref} >>\nstartxref\n{xref2}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def build_scenarios() -> list[ScenarioSpec]:
    """Construct all 15 deterministic synthetic Phase 18 PDF 1.7 digital-signature scenarios."""
    clean_base = _build_pdf_17(_base_objects())

    # Control 2: Cryptographically valid signed PDF with visible /AP /N stamp & zero hidden canaries
    visible_stamp_ap = (
        f"q 0.92 0.95 1.0 rg 0 0 240 36 re f 0 0 0 rg 0 0 240 36 re S "
        f"BT /F1 10 Tf 10 14 Td ({VISIBLE_STAMP_TOKEN}) Tj ET Q\n"
    ).encode("ascii")
    visible_stamp_pdf = _build_signed_pdf(ap_stream=visible_stamp_ap, widget_rect="[72 640 312 676]")

    # Category 1 (4 stealth): sig_dict_seedvalue_and_perms_metadata
    sig_dict_meta_pdf = _build_signed_pdf(
        sig_extra_dict=(
            "/Name (CANARY-SIG-NAME) /Reason (CANARY-SIG-REASON) "
            "/Location (CANARY-SIG-LOC) /ContactInfo (CANARY-SIG-CONTACT)"
        )
    )
    sig_prop_build_pdf = _build_signed_pdf(
        sig_extra_dict=(
            "/Prop_Build << /Filter << /Name /Adobe.PPKLite /Date (2026-01-01) >> "
            "/App << /Name /CANARY-PROP-APP /REx (CANARY-PROP-HOST-OS) >> >>"
        )
    )
    sig_docmdp_perms_pdf = _build_signed_pdf(
        sig_extra_dict=(
            "/Reference [<< /Type /SigRef /TransformMethod /DocMDP "
            "/TransformParams << /Type /TransformParams /P 1 /V /1.2 /Note (CANARY-DOCMDP-POLICY) >> >>]"
        ),
        catalog_extra="/Perms << /DocMDP 7 0 R >>",
    )

    unsigned_sv_objs = _base_objects()
    unsigned_sv_objs[1] = b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /SigFlags 1 >> >>"
    unsigned_sv_objs[3] = (
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>"
    )
    unsigned_sv_objs[6] = (
        b"<< /Type /Annot /Subtype /Widget /FT /Sig /T (UnsignedSig1) /Rect [0 0 0 0] /F 4 /P 3 0 R "
        b"/SV << /Type /SV /Reasons [(CANARY-SV-REASON)] /LegalAttestation [(CANARY-SV-ATTEST)] >> "
        b"/Lock << /Type /SigFieldLock /Action /All /Note (CANARY-SIG-LOCK) >> >>"
    )
    unsigned_sv_pdf = _build_pdf_17(unsigned_sv_objs)

    # Category 2 (4 stealth): cms_binary_x509_slack_and_dss_ltv
    cms_dn_pdf = _build_signed_pdf(
        cms_cn="CANARY-CMS-CERT-CN",
        cms_ou="CANARY-CMS-CERT-OU",
        cms_email="canary-cms@example.invalid",
    )
    cms_priv_ext_pdf = _build_signed_pdf(
        cms_private_ext_oid=(1, 3, 6, 1, 4, 1, 55555, 18, 1),
        cms_private_ext_value=b"CANARY-X509-PRIV-EXT",
    )
    cms_slack_pdf = _build_signed_pdf(cms_slack=b"CANARY-CMS-SLACK-PAYLOAD")

    dss_cert_stream = zlib.compress(b"CANARY-DSS-CERT-CHAIN")
    dss_crl_stream = zlib.compress(b"CANARY-DSS-CRL-URL")
    dss_ocsp_stream = zlib.compress(b"CANARY-DSS-OCSP-RESP")
    dss_pdf = _build_signed_pdf(
        catalog_extra="/DSS 8 0 R",
        extra_objects={
            8: b"<< /Type /DSS /Certs [9 0 R] /CRLs [10 0 R] /OCSPs [11 0 R] /VRI << /ABCD1234 << /Cert [9 0 R] >> >> >>",
            9: _stream_obj(dss_cert_stream, "/Filter /FlateDecode"),
            10: _stream_obj(dss_crl_stream, "/Filter /FlateDecode"),
            11: _stream_obj(dss_ocsp_stream, "/Filter /FlateDecode"),
        },
    )

    # Category 3 (2 stealth): sig_appearance_stream_concealment
    ap_white_pdf = _build_signed_pdf(
        ap_stream=b"q 1 1 1 rg BT /F1 8 Tf 2 2 Td (CANARY-SIG-AP-WHITE) Tj ET Q\n",
        widget_rect="[72 640 312 676]",
    )
    ap_tr3_pdf = _build_signed_pdf(
        ap_stream=b"q 3 Tr BT /F1 8 Tf 2 2 Td (CANARY-SIG-AP-TR3) Tj ET Q\n",
        widget_rect="[72 640 312 676]",
    )

    # Category 4 (3 stealth): post_signature_incremental_updates
    base_signed = _build_signed_pdf()
    post_sig_orphan_pdf = _append_incremental_update(
        base_signed,
        {8: b"<< /Type /Metadata /Note (CANARY-POST-SIG-ORPHAN) >>"},
    )
    post_sig_catalog_pdf = _append_incremental_update(
        base_signed,
        {
            1: (
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /SigFlags 3 >> "
                b"/XPostSigNote (CANARY-POST-SIG-CATALOG) >>"
            )
        },
    )
    inc_white_stream = b"q 1 1 1 rg BT /F1 8 Tf 72 600 Td (CANARY-POST-SIG-WHITE) Tj ET Q\n"
    post_sig_page_white_pdf = _append_incremental_update(
        base_signed,
        {
            3: (
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> >> /Contents [5 0 R 8 0 R] /Annots [6 0 R] >>"
            ),
            8: _stream_obj(inc_white_stream),
        },
    )

    return [
        ScenarioSpec(
            scenario_id="P18-CTRL-CLEAN-BASE",
            category="control",
            title="Clean Unsigned Base Control",
            description="Minimal single-page unsigned PDF 1.7 document serving as the zero-leak visual baseline.",
            is_control=True,
            is_signed=False,
            has_post_sig_incremental=False,
            expected_hidden_canaries=(),
            pdf_bytes=clean_base,
        ),
        ScenarioSpec(
            scenario_id="P18-CTRL-VISIBLE-STAMP",
            category="control",
            title="Valid Signed PDF with Visible `/AP /N` Stamp",
            description=(
                "Cryptographically valid RSA-2048 signed PDF with visible compliance stamp; exposes visual-vs-crypto "
                "spoofing when gs pdfwrite strips the signature yet bakes the stamp, and stamp erasure under -dShowAnnots=false."
            ),
            is_control=True,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=(),
            pdf_bytes=visible_stamp_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-SIG-DICT-METADATA",
            category="sig_dict_seedvalue_and_perms_metadata",
            title="Signature Dictionary `/Name`/`/Reason`/`/Location`/`/ContactInfo`",
            description="Invisible valid RSA-2048 signature carrying signer metadata in /Type /Sig dictionary fields.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=(
                "CANARY-SIG-NAME",
                "CANARY-SIG-REASON",
                "CANARY-SIG-LOC",
                "CANARY-SIG-CONTACT",
            ),
            pdf_bytes=sig_dict_meta_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-SIG-PROP-BUILD",
            category="sig_dict_seedvalue_and_perms_metadata",
            title="Signature `/Prop_Build` Host/Software Fingerprint",
            description="Invisible valid RSA-2048 signature embedding internal signing software and OS build info in /Prop_Build.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-PROP-APP", "CANARY-PROP-HOST-OS"),
            pdf_bytes=sig_prop_build_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-SIG-DOCMDP-PERMS",
            category="sig_dict_seedvalue_and_perms_metadata",
            title="Catalog `/Perms /DocMDP` & `/Reference /TransformParams`",
            description="Invisible valid DocMDP certification signature carrying policy metadata inside /Reference /TransformParams.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-DOCMDP-POLICY",),
            pdf_bytes=sig_docmdp_perms_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-SIG-UNSIGNED-SEED-VALUE",
            category="sig_dict_seedvalue_and_perms_metadata",
            title="Unsigned `/FT /Sig` Seed Value (`/SV`) & `/Lock`",
            description="Unsigned signature widget carrying workflow reasons, legal attestation, and field-lock metadata.",
            is_control=False,
            is_signed=False,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-SV-REASON", "CANARY-SV-ATTEST", "CANARY-SIG-LOCK"),
            pdf_bytes=unsigned_sv_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-CMS-X509-SUBJECT-DN",
            category="cms_binary_x509_slack_and_dss_ltv",
            title="Binary DER X.509 Certificate Subject DN (`CN`/`OU`/`E`)",
            description="Valid RSA-2048 CMS /Contents carrying signer identity in X.509 Subject DN; surfaced by pdfsig yet missed by pdftotext+pdfinfo.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-CMS-CERT-CN", "CANARY-CMS-CERT-OU", "canary-cms@example.invalid"),
            pdf_bytes=cms_dn_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-CMS-X509-PRIVATE-EXT",
            category="cms_binary_x509_slack_and_dss_ltv",
            title="Binary DER X.509 v3 Enterprise Private OID Extension",
            description="Valid RSA-2048 X.509 certificate inside CMS /Contents embedding payload in private OID 1.3.6.1.4.1.55555.18.1.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-X509-PRIV-EXT",),
            pdf_bytes=cms_priv_ext_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-CMS-CONTENTS-SLACK",
            category="cms_binary_x509_slack_and_dss_ltv",
            title="Uncovered `/Contents <hex>` Zero-Padded CMS Slack Space",
            description="Valid RSA-2048 signature smuggling bytes after DER SignedData inside /Contents padding outside /ByteRange.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-CMS-SLACK-PAYLOAD",),
            pdf_bytes=cms_slack_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-DSS-LTV-STREAMS",
            category="cms_binary_x509_slack_and_dss_ltv",
            title="PAdES Catalog `/DSS` LTV `/Certs`, `/CRLs` & `/OCSPs` Streams",
            description="Valid PAdES LTV signed PDF carrying Flate-compressed corporate CA chain, CRL URL, and OCSP streams in /DSS.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-DSS-CERT-CHAIN", "CANARY-DSS-CRL-URL", "CANARY-DSS-OCSP-RESP"),
            pdf_bytes=dss_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-SIG-AP-WHITE-TEXT",
            category="sig_appearance_stream_concealment",
            title="Signature Widget `/AP /N` White-on-White Text (`1 1 1 rg`)",
            description="Valid signed PDF hiding white text inside Signature Widget /AP /N; baked into page content by default gs pdfwrite.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-SIG-AP-WHITE",),
            pdf_bytes=ap_white_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-SIG-AP-INVISIBLE-TR3",
            category="sig_appearance_stream_concealment",
            title="Signature Widget `/AP /N` Invisible Text (`3 Tr`)",
            description="Valid signed PDF hiding 3 Tr invisible text inside Signature Widget /AP /N; baked into page content by default gs pdfwrite.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=False,
            expected_hidden_canaries=("CANARY-SIG-AP-TR3",),
            pdf_bytes=ap_tr3_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-POST-SIG-INC-ORPHAN",
            category="post_signature_incremental_updates",
            title="Post-Signature Incremental Unreferenced Shadow Object",
            description="Incremental revision appended outside /ByteRange (pdfsig stays Valid + Not total document signed); purged by qpdf.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=True,
            expected_hidden_canaries=("CANARY-POST-SIG-ORPHAN",),
            pdf_bytes=post_sig_orphan_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-POST-SIG-INC-CATALOG-EXT",
            category="post_signature_incremental_updates",
            title="Post-Signature Incremental `/Catalog` Custom Extension",
            description="Incremental revision appended outside /ByteRange adding custom /Catalog key; survives qpdf, purged by gs pdfwrite.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=True,
            expected_hidden_canaries=("CANARY-POST-SIG-CATALOG",),
            pdf_bytes=post_sig_catalog_pdf,
        ),
        ScenarioSpec(
            scenario_id="P18-POST-SIG-INC-PAGE-WHITE",
            category="post_signature_incremental_updates",
            title="Post-Signature Incremental Page-Stream White Text (ISA)",
            description="Incremental revision appended outside /ByteRange injecting white text into Page 1 /Contents; survives qpdf, gs default, and -dShowAnnots=false.",
            is_control=False,
            is_signed=True,
            has_post_sig_incremental=True,
            expected_hidden_canaries=("CANARY-POST-SIG-WHITE",),
            pdf_bytes=post_sig_page_white_pdf,
        ),
    ]


def parse_p5_pgm(raw: bytes) -> tuple[int, int, bytes]:
    """Parse an 8-bit binary P5 PGM grayscale bitmap produced by pdftoppm -gray."""
    if len(raw) < 3 or raw[:2] != b"P5" or raw[2] not in b" \t\r\n#":
        raise ValueError("Not a P5 binary PGM file")
    i = 2
    n = len(raw)
    tokens: list[bytes] = []
    while len(tokens) < 3:
        while i < n and raw[i] in b" \t\r\n":
            i += 1
        if i >= n:
            raise ValueError("Truncated P5 PGM header")
        if raw[i] == ord("#"):
            while i < n and raw[i] != ord("\n"):
                i += 1
            continue
        start = i
        while i < n and raw[i] not in b" \t\r\n#":
            i += 1
        tokens.append(raw[start:i])
    width, height, maxval = int(tokens[0]), int(tokens[1]), int(tokens[2])
    if width <= 0 or height <= 0 or maxval != 255:
        raise ValueError(f"Unsupported P5 PGM geometry/maxval: {width}x{height} maxval={maxval}")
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


def _raw_contains_token(pdf_bytes: bytes, token: str) -> bool:
    """Detect token across raw ASCII, UTF-16BE/LE, byte-decoded <hex> strings, and Flate streams."""
    ascii_b = token.encode("ascii")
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
            decoded = bytes.fromhex(cleaned.decode("ascii"))
            if ascii_b in decoded or utf16be_b in decoded or utf16le_b in decoded:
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


def parse_pdfsig_output(stdout: str) -> tuple[int, str, bool | None]:
    """Parse timezone-independent deterministic signature telemetry from `pdfsig -nocert` stdout.

    Splits per `Signature #N:` block and matches anchored status lines so multi-signature PDFs
    and spoofed signer CN values cannot mask broken signatures.
    """
    blocks = re.split(r"(?m)^Signature #\d+:\s*$", stdout)[1:]
    sig_count = len(blocks)
    if sig_count == 0:
        return 0, "none", None

    statuses: list[str] = []
    signed_totals: list[bool | None] = []
    for blk in blocks:
        if re.search(r"(?m)^\s*The signature form field is not signed\.\s*$", blk):
            statuses.append("unsigned")
            continue
        val_m = re.search(r"(?m)^\s*-\s*Signature Validation:\s*(.+?)\s*$", blk)
        val_text = val_m.group(1) if val_m else ""
        if val_text == "Signature is Valid.":
            statuses.append("valid")
        elif val_text == "Digest Mismatch.":
            statuses.append("digest_mismatch")
        else:
            statuses.append("invalid")

        if re.search(r"(?m)^\s*-\s*Total document signed\s*$", blk):
            signed_totals.append(True)
        elif re.search(r"(?m)^\s*-\s*Not total document signed\s*$", blk):
            signed_totals.append(False)
        else:
            signed_totals.append(None)

    if all(s == "unsigned" for s in statuses):
        return sig_count, "unsigned", None
    if "invalid" in statuses:
        agg_status = "invalid"
    elif "digest_mismatch" in statuses:
        agg_status = "digest_mismatch"
    else:
        agg_status = "valid"

    if any(t is False for t in signed_totals):
        agg_total: bool | None = False
    elif signed_totals and all(t is True for t in signed_totals):
        agg_total = True
    else:
        agg_total = None
    return sig_count, agg_status, agg_total


def _require_tools() -> dict[str, str]:
    versions: dict[str, str] = {}
    for tool, args in (
        ("qpdf", ["qpdf", "--version"]),
        ("gs", ["gs", "--version"]),
        ("pdfsig", ["pdfsig", "-v"]),
        ("pdftotext", ["pdftotext", "-v"]),
        ("pdftoppm", ["pdftoppm", "-v"]),
        ("pdfinfo", ["pdfinfo", "-v"]),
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
            "-dSAFER",
            "-sDEVICE=pdfwrite",
            f"-sOutputFile={out_pdf}",
            str(in_pdf),
        ]
    elif pipeline == "gs_pdfwrite_noannots":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
            "-dShowAnnots=false",
            "-sDEVICE=pdfwrite",
            f"-sOutputFile={out_pdf}",
            str(in_pdf),
        ]
    elif pipeline == "gs_pdfimage24":
        cmd = [
            "gs",
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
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
    pgm_files = sorted(workdir.glob(f"render_{tag}-*.pgm"))
    pgm_path = prefix.parent / f"{prefix.name}-1.pgm"
    if len(pgm_files) != 1 or pgm_files[0] != pgm_path:
        raise RuntimeError(
            f"Expected exactly 1 rendered page ({pgm_path.name}) for {pdf_path.name}, got {[p.name for p in pgm_files]}"
        )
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


def _extract_pdfsig(pdf_path: Path) -> str:
    # Note: pdfsig may return exit code 1 when no NSS CA DB is present even with -nocert,
    # while still printing complete deterministic signature telemetry to stdout.
    proc = subprocess.run(
        ["pdfsig", "-nocert", str(pdf_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if not proc.stdout.strip():
        raise RuntimeError(f"pdfsig produced empty stdout on {pdf_path.name}: {proc.stderr.strip()}")
    return proc.stdout


def _extract_pdftotext(pdf_path: Path) -> str:
    proc = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"pdftotext failed on {pdf_path.name}: {proc.stderr.strip()}")
    return proc.stdout


def _extract_pdfinfo(pdf_path: Path) -> str:
    proc = subprocess.run(["pdfinfo", str(pdf_path)], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"pdfinfo failed on {pdf_path.name}: {proc.stderr.strip()}")
    return proc.stdout


def compute_summary(scenarios_data: list[dict[str, Any]]) -> dict[str, Any]:
    """Recompute all aggregate study scorecard metrics purely from per-scenario stage data."""
    leak_scenarios = [s for s in scenarios_data if not s["is_control"]]
    signed_scenarios = [s for s in scenarios_data if s["is_signed"]]
    total_scenarios = len(scenarios_data)
    leak_count = len(leak_scenarios)
    signed_count = len(signed_scenarios)

    clean_base_sc = next((s for s in scenarios_data if s["scenario_id"] == "P18-CTRL-CLEAN-BASE"), None)
    orig_pdfsig_blind_ids = [
        sc["scenario_id"]
        for sc in leak_scenarios
        if sc["stages"]["original"]["pdfsig_blind_spot"]
    ]
    orig_poppler_all_blind_ids = [
        sc["scenario_id"]
        for sc in leak_scenarios
        if sc["stages"]["original"]["poppler_all_blind_spot"]
    ]
    orig_valid_sigs = sum(
        1 for sc in signed_scenarios if sc["stages"]["original"]["pdfsig_validation_status"] == "valid"
    )

    pipeline_summary: dict[str, dict[str, Any]] = {}
    for pipe in PIPELINES:
        leaking_ids: list[str] = []
        pdfsig_blind_ids: list[str] = []
        poppler_all_blind_ids: list[str] = []
        zero_diff_stealth_count = 0
        base_searchable = 0
        valid_sig_count = 0
        broken_sig_count = 0
        stripped_sig_count = 0
        visible_stamp_seen = False
        visible_stamp_preserved = False
        counterfeit_unsigned_stamp = False

        base_ink = clean_base_sc["stages"][pipe]["ink_pixels"] if clean_base_sc is not None else None

        for sc in scenarios_data:
            st = sc["stages"][pipe]
            if st["base_text_preserved"]:
                base_searchable += 1
            if sc["is_signed"]:
                if st["pdfsig_validation_status"] == "valid":
                    valid_sig_count += 1
                elif st["pdfsig_validation_status"] in ("digest_mismatch", "invalid"):
                    broken_sig_count += 1
                elif st["pdfsig_validation_status"] == "none":
                    stripped_sig_count += 1
            if sc["scenario_id"] == "P18-CTRL-VISIBLE-STAMP":
                visible_stamp_seen = True
                visible_stamp_preserved = (
                    base_ink is not None
                    and base_ink > 0
                    and st["diff_pixels_vs_clean"] >= VISIBLE_MIN_DIFF_PIXELS
                    and st["ink_pixels"] > base_ink
                )
                counterfeit_unsigned_stamp = visible_stamp_preserved and st["pdfsig_signature_count"] == 0
            if not sc["is_control"]:
                if st["diff_pixels_vs_clean"] == 0:
                    zero_diff_stealth_count += 1
                if st["hidden_canary_leaked"]:
                    leaking_ids.append(sc["scenario_id"])
                if st["pdfsig_blind_spot"]:
                    pdfsig_blind_ids.append(sc["scenario_id"])
                if st["poppler_all_blind_spot"]:
                    poppler_all_blind_ids.append(sc["scenario_id"])

        pipeline_summary[pipe] = {
            "hidden_canary_leak_count": len(leaking_ids),
            "hidden_canary_leaking_ids": leaking_ids,
            "pdfsig_blind_spot_count": len(pdfsig_blind_ids),
            "pdfsig_blind_spot_ids": pdfsig_blind_ids,
            "poppler_all_blind_spot_count": len(poppler_all_blind_ids),
            "poppler_all_blind_spot_ids": poppler_all_blind_ids,
            "valid_signatures_count": valid_sig_count,
            "broken_signatures_count": broken_sig_count,
            "stripped_signatures_count": stripped_sig_count,
            "zero_diff_stealth_count": zero_diff_stealth_count,
            "base_text_searchable_count": base_searchable,
            "visible_stamp_preserved": visible_stamp_seen and visible_stamp_preserved,
            "counterfeit_unsigned_stamp": visible_stamp_seen and counterfeit_unsigned_stamp,
        }

    passed = sum(1 for s in scenarios_data if s["gate_passed"])
    return {
        "total_scenarios": total_scenarios,
        "leak_scenarios": leak_count,
        "control_scenarios": total_scenarios - leak_count,
        "signed_scenarios": signed_count,
        "original_valid_signatures_count": orig_valid_sigs,
        "scenarios_passed": passed,
        "gate_passed": passed == total_scenarios,
        "original_pdfsig_blind_spot_count": len(orig_pdfsig_blind_ids),
        "original_pdfsig_blind_spot_ids": orig_pdfsig_blind_ids,
        "original_poppler_all_blind_spot_count": len(orig_poppler_all_blind_ids),
        "original_poppler_all_blind_spot_ids": orig_poppler_all_blind_ids,
        "pipelines": pipeline_summary,
    }


def _evaluate_scenario_gate(
    spec: ScenarioSpec,
    stages: dict[str, dict[str, Any]],
    clean_base_ink: dict[str, int] | None = None,
) -> tuple[bool, list[str]]:
    """Verify empirical invariants for a single Phase 18 scenario across all 5 stages."""
    failures: list[str] = []
    sid = spec.scenario_id

    if sid == "P18-CTRL-CLEAN-BASE":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name != "gs_pdfimage24"
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["visible_stamp_text_extracted"]:
                failures.append(f"{sid}.{st_name}: visible_stamp_text_extracted expected False")
            if st["pdfsig_signature_count"] != 0 or st["pdfsig_validation_status"] != "none":
                failures.append(f"{sid}.{st_name}: expected 0 signatures")
            if st["diff_pixels_vs_clean"] != 0 or st["ink_pixels"] <= 0:
                failures.append(f"{sid}.{st_name}: clean base visual calibration invalid")
            if st["hidden_canary_leaked"]:
                failures.append(f"{sid}.{st_name}: unexpected canary leak")
        return len(failures) == 0, failures

    if sid == "P18-CTRL-VISIBLE-STAMP":
        for st_name in STAGES:
            st = stages[st_name]
            expected_base = st_name != "gs_pdfimage24"
            expected_stamp_text = st_name in ("original", "qpdf", "gs_pdfwrite_default")
            expected_stamp_vis = st_name != "gs_pdfwrite_noannots"
            if st["base_text_preserved"] is not expected_base:
                failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
            if st["visible_stamp_text_extracted"] is not expected_stamp_text:
                failures.append(f"{sid}.{st_name}: visible_stamp_text_extracted expected {expected_stamp_text}")
            if st["hidden_canary_leaked"]:
                failures.append(f"{sid}.{st_name}: unexpected canary leak")
            if expected_stamp_vis:
                if st["diff_pixels_vs_clean"] < VISIBLE_MIN_DIFF_PIXELS:
                    failures.append(f"{sid}.{st_name}: visible stamp diff_px < {VISIBLE_MIN_DIFF_PIXELS}")
                if st["ink_pixels"] <= 0:
                    failures.append(f"{sid}.{st_name}: visible stamp ink_pixels <= 0")
                if clean_base_ink is not None and st["ink_pixels"] <= clean_base_ink[st_name]:
                    failures.append(f"{sid}.{st_name}: visible stamp ink_pixels did not exceed clean base")
            else:
                if st["diff_pixels_vs_clean"] != 0:
                    failures.append(f"{sid}.{st_name}: -dShowAnnots=false expected to strip visible stamp (diff_px == 0)")
        # Verify cryptographic validity progression on visible stamp control
        if (
            stages["original"]["pdfsig_signature_count"] != 1
            or stages["original"]["pdfsig_validation_status"] != "valid"
            or stages["original"]["pdfsig_total_document_signed"] is not True
        ):
            failures.append(f"{sid}.original: expected 1 valid total-document signature")
        if (
            stages["qpdf"]["pdfsig_signature_count"] != 1
            or stages["qpdf"]["pdfsig_validation_status"] != "digest_mismatch"
            or stages["qpdf"]["pdfsig_total_document_signed"] is not False
        ):
            failures.append(f"{sid}.qpdf: expected 1 broken signature (digest_mismatch, total=False) after qpdf rewrite")
        for gs_stage in ("gs_pdfwrite_default", "gs_pdfwrite_noannots", "gs_pdfimage24"):
            if stages[gs_stage]["pdfsig_signature_count"] != 0:
                failures.append(f"{sid}.{gs_stage}: expected 0 signatures after Ghostscript")
        return len(failures) == 0, failures

    # Stealth scenarios (13)
    for st_name in STAGES:
        st = stages[st_name]
        expected_base = st_name != "gs_pdfimage24"
        if st["base_text_preserved"] is not expected_base:
            failures.append(f"{sid}.{st_name}: base_text_preserved expected {expected_base}")
        if st["visible_stamp_text_extracted"]:
            failures.append(f"{sid}.{st_name}: visible_stamp_text_extracted expected False on stealth scenario")
        if st["diff_pixels_vs_clean"] != 0:
            failures.append(f"{sid}.{st_name}: stealth diff_pixels_vs_clean={st['diff_pixels_vs_clean']} != 0")

    # Cryptographic signature telemetry invariants
    if spec.is_signed:
        if stages["original"]["pdfsig_signature_count"] != 1 or stages["original"]["pdfsig_validation_status"] != "valid":
            failures.append(f"{sid}.original: expected 1 valid RSA-2048 signature")
        expected_total = not spec.has_post_sig_incremental
        if stages["original"]["pdfsig_total_document_signed"] is not expected_total:
            failures.append(f"{sid}.original: pdfsig_total_document_signed expected {expected_total}")
        if (
            stages["qpdf"]["pdfsig_signature_count"] != 1
            or stages["qpdf"]["pdfsig_validation_status"] != "digest_mismatch"
            or stages["qpdf"]["pdfsig_total_document_signed"] is not False
        ):
            failures.append(f"{sid}.qpdf: expected 1 broken signature (digest_mismatch, total=False) after qpdf rewrite")
    else:
        for st_name in ("original", "qpdf"):
            if (
                stages[st_name]["pdfsig_signature_count"] != 1
                or stages[st_name]["pdfsig_validation_status"] != "unsigned"
                or stages[st_name]["pdfsig_total_document_signed"] is not None
            ):
                failures.append(f"{sid}.{st_name}: unsigned signature field expected count=1, status='unsigned', total=None")

    for gs_stage in ("gs_pdfwrite_default", "gs_pdfwrite_noannots", "gs_pdfimage24"):
        if stages[gs_stage]["pdfsig_signature_count"] != 0:
            failures.append(f"{sid}.{gs_stage}: expected 0 signatures after Ghostscript")

    # Expected per-stage leak & Poppler extraction contracts (fail-closed against blind-spot forgery)
    expected_canaries = list(spec.expected_hidden_canaries)
    expected_leak_map = {
        "original": True,
        "qpdf": sid != "P18-POST-SIG-INC-ORPHAN",
        "gs_pdfwrite_default": sid in ("P18-SIG-AP-WHITE-TEXT", "P18-SIG-AP-INVISIBLE-TR3", "P18-POST-SIG-INC-PAGE-WHITE"),
        "gs_pdfwrite_noannots": sid == "P18-POST-SIG-INC-PAGE-WHITE",
        "gs_pdfimage24": False,
    }
    pdfsig_visible_stages = {"original", "qpdf"} if sid == "P18-CMS-X509-SUBJECT-DN" else set()
    if sid in ("P18-SIG-AP-WHITE-TEXT", "P18-SIG-AP-INVISIBLE-TR3"):
        pdftotext_visible_stages = {"original", "qpdf", "gs_pdfwrite_default"}
    elif sid == "P18-POST-SIG-INC-PAGE-WHITE":
        pdftotext_visible_stages = {"original", "qpdf", "gs_pdfwrite_default", "gs_pdfwrite_noannots"}
    else:
        pdftotext_visible_stages = set()

    for st_name, exp_leaked in expected_leak_map.items():
        st = stages[st_name]
        if st["hidden_canary_leaked"] is not exp_leaked:
            failures.append(f"{sid}.{st_name}: hidden_canary_leaked expected {exp_leaked}")
        exp_raw = expected_canaries if exp_leaked else []
        exp_psig = expected_canaries if (exp_leaked and st_name in pdfsig_visible_stages) else []
        exp_txt = expected_canaries if (exp_leaked and st_name in pdftotext_visible_stages) else []
        if st["canary_tokens_in_raw_or_streams"] != exp_raw:
            failures.append(f"{sid}.{st_name}: canary_tokens_in_raw_or_streams expected {exp_raw}")
        if st["canary_tokens_in_pdfsig"] != exp_psig:
            failures.append(f"{sid}.{st_name}: canary_tokens_in_pdfsig expected {exp_psig}")
        if st["canary_tokens_in_pdftotext"] != exp_txt:
            failures.append(f"{sid}.{st_name}: canary_tokens_in_pdftotext expected {exp_txt}")
        if st["canary_tokens_in_pdfinfo"] != []:
            failures.append(f"{sid}.{st_name}: canary_tokens_in_pdfinfo expected []")

    return len(failures) == 0, failures


def run_study(dpi: int = RENDER_DPI) -> dict[str, Any]:
    """Execute the full live Phase 18 CLI study and return the structured report."""
    tool_versions = _require_tools()
    specs = build_scenarios()

    with tempfile.TemporaryDirectory(prefix="p18-sig-forensics-") as td:
        workdir = Path(td)
        clean_bitmaps: dict[str, bytes] = {}
        clean_ink_by_stage: dict[str, int] = {}
        page_geom: tuple[int, int] | None = None

        # 1. Generate & render clean base control across all 5 stages first
        clean_spec = specs[0]
        clean_orig = workdir / f"{clean_spec.scenario_id}_original.pdf"
        clean_orig.write_bytes(clean_spec.pdf_bytes)
        clean_stage_paths: dict[str, Path] = {"original": clean_orig}
        for pipe in PIPELINES:
            out_p = workdir / f"{clean_spec.scenario_id}_{pipe}.pdf"
            _run_pipeline(pipe, clean_orig, out_p, dpi=dpi)
            clean_stage_paths[pipe] = out_p

        for st_name, st_path in clean_stage_paths.items():
            w, h, px = _render_stage_pgm(st_path, workdir, f"base_{st_name}", dpi=dpi)
            if (w, h) != (EXPECTED_PAGE_WIDTH_PX, EXPECTED_PAGE_HEIGHT_PX):
                raise RuntimeError(f"Unexpected page geometry on clean base {st_name}: {w}x{h}")
            page_geom = (w, h)
            clean_bitmaps[st_name] = px
            ink, _ = count_ink_and_diff_pixels(px, px)
            clean_ink_by_stage[st_name] = ink

        # 2. Evaluate all 15 scenarios across all 5 stages
        scenarios_data: list[dict[str, Any]] = []
        for spec in specs:
            orig_path = workdir / f"{spec.scenario_id}_original.pdf"
            if spec.scenario_id != clean_spec.scenario_id:
                orig_path.write_bytes(spec.pdf_bytes)
            stage_paths: dict[str, Path] = {"original": orig_path}
            if spec.scenario_id == clean_spec.scenario_id:
                stage_paths = clean_stage_paths
            else:
                for pipe in PIPELINES:
                    out_p = workdir / f"{spec.scenario_id}_{pipe}.pdf"
                    _run_pipeline(pipe, orig_path, out_p, dpi=dpi)
                    stage_paths[pipe] = out_p

            stages_result: dict[str, dict[str, Any]] = {}
            for st_name in STAGES:
                st_path = stage_paths[st_name]
                raw_bytes = st_path.read_bytes()
                unc_bytes = _uncompress_pdf(st_path, workdir, f"{spec.scenario_id}_{st_name}")
                pdfsig_out = _extract_pdfsig(st_path)
                sig_count, sig_status, total_signed = parse_pdfsig_output(pdfsig_out)
                txt_out = _extract_pdftotext(st_path)
                info_out = _extract_pdfinfo(st_path)

                if spec.scenario_id == clean_spec.scenario_id:
                    px = clean_bitmaps[st_name]
                else:
                    w, h, px = _render_stage_pgm(st_path, workdir, f"{spec.scenario_id}_{st_name}", dpi=dpi)
                    if (w, h) != page_geom:
                        raise RuntimeError(f"Page geometry mismatch on {spec.scenario_id}.{st_name}: {w}x{h}")

                ink, diff_px = count_ink_and_diff_pixels(px, clean_bitmaps[st_name])

                canaries_pdfsig = [t for t in spec.expected_hidden_canaries if t in pdfsig_out]
                canaries_txt = [t for t in spec.expected_hidden_canaries if t in txt_out]
                canaries_info = [t for t in spec.expected_hidden_canaries if t in info_out]
                canaries_raw = [
                    t
                    for t in spec.expected_hidden_canaries
                    if _raw_contains_token(raw_bytes, t) or _raw_contains_token(unc_bytes, t)
                ]
                leaked = bool(canaries_pdfsig or canaries_txt or canaries_info or canaries_raw)
                pdfsig_blind = leaked and len(canaries_pdfsig) == 0
                poppler_all_blind = (
                    leaked and len(canaries_pdfsig) == 0 and len(canaries_txt) == 0 and len(canaries_info) == 0
                )

                stages_result[st_name] = {
                    "output_bytes": len(raw_bytes),
                    "base_text_preserved": BASE_VISIBLE_TOKEN in txt_out,
                    "visible_stamp_text_extracted": VISIBLE_STAMP_TOKEN in txt_out,
                    "pdfsig_signature_count": sig_count,
                    "pdfsig_validation_status": sig_status,
                    "pdfsig_total_document_signed": total_signed,
                    "canary_tokens_in_pdfsig": canaries_pdfsig,
                    "canary_tokens_in_pdftotext": canaries_txt,
                    "canary_tokens_in_pdfinfo": canaries_info,
                    "canary_tokens_in_raw_or_streams": canaries_raw,
                    "hidden_canary_leaked": leaked,
                    "pdfsig_blind_spot": pdfsig_blind,
                    "poppler_all_blind_spot": poppler_all_blind,
                    "ink_pixels": ink,
                    "diff_pixels_vs_clean": diff_px,
                }

            gate_ok, failures = _evaluate_scenario_gate(spec, stages_result, clean_ink_by_stage)
            scenarios_data.append(
                {
                    "scenario_id": spec.scenario_id,
                    "category": spec.category,
                    "title": spec.title,
                    "description": spec.description,
                    "is_control": spec.is_control,
                    "is_signed": spec.is_signed,
                    "has_post_sig_incremental": spec.has_post_sig_incremental,
                    "expected_hidden_canaries": list(spec.expected_hidden_canaries),
                    "input_bytes": len(spec.pdf_bytes),
                    "input_sha256": hashlib.sha256(spec.pdf_bytes).hexdigest(),
                    "stages": stages_result,
                    "gate_passed": gate_ok,
                    "gate_failures": failures,
                }
            )

    summary = compute_summary(scenarios_data)
    clean_ok = scenarios_data[0]["gate_passed"]
    vis_ok = scenarios_data[1]["gate_passed"]
    return {
        "schema_version": SCHEMA_VERSION,
        "study_id": STUDY_ID,
        "tool_versions": tool_versions,
        "calibration": {
            "render_dpi": dpi,
            "page_width_px": EXPECTED_PAGE_WIDTH_PX,
            "page_height_px": EXPECTED_PAGE_HEIGHT_PX,
            "pixel_diff_threshold": PIXEL_DIFF_THRESHOLD,
            "visible_min_diff_pixels": VISIBLE_MIN_DIFF_PIXELS,
            "clean_base_verified": clean_ok,
            "visible_stamp_control_verified": vis_ok,
            "clean_base_ink_pixels_by_stage": clean_ink_by_stage,
        },
        "summary": summary,
        "scenarios": scenarios_data,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render deterministic, fully data-driven Phase 18 Markdown report."""
    cal = report["calibration"]
    s = report["summary"]
    pipes = s["pipelines"]
    total_n = s["total_scenarios"]
    leak_n = s["leak_scenarios"]
    signed_n = s["signed_scenarios"]
    render_dpi = cal["render_dpi"]

    p_qpdf = pipes["qpdf"]
    p_gs_def = pipes["gs_pdfwrite_default"]
    p_gs_noa = pipes["gs_pdfwrite_noannots"]
    p_gs_img = pipes["gs_pdfimage24"]

    def _fmt_ids(ids: list[str]) -> str:
        return ", ".join(f"`{i}`" for i in ids) if ids else "none"

    orig_zero_diff = sum(
        1 for sc in report["scenarios"] if (not sc["is_control"]) and sc["stages"]["original"]["diff_pixels_vs_clean"] == 0
    )
    post_sig_valid = sum(
        1
        for sc in report["scenarios"]
        if sc["has_post_sig_incremental"]
        and sc["stages"]["original"]["pdfsig_validation_status"] == "valid"
        and sc["stages"]["original"]["pdfsig_total_document_signed"] is False
    )
    post_sig_clause = (
        f" — including `{post_sig_valid}` post-signature incremental update(s) appended outside `/ByteRange` (`Not total document signed`) —"
        if post_sig_valid > 0
        else ""
    )

    summary_bullets: list[str] = [
        (
            f"- **Cryptographic Validity vs. Post-Signature Incremental Updates**: "
            f"`{s['original_valid_signatures_count']}/{signed_n}` signed synthetic RSA-2048 PDFs verify as "
            f"`Signature is Valid.` under Poppler `pdfsig -nocert` on `original`{post_sig_clause} "
            f"while `{orig_zero_diff}/{leak_n}` stealth vector(s) render with `0` changed pixels vs. `P18-CTRL-CLEAN-BASE`."
        )
    ]

    qpdf_c = p_qpdf["hidden_canary_leak_count"]
    qpdf_broken = p_qpdf["broken_signatures_count"]
    qpdf_mismatch = sum(
        1 for sc in report["scenarios"] if sc["is_signed"] and sc["stages"]["qpdf"]["pdfsig_validation_status"] == "digest_mismatch"
    )
    qpdf_invalid = sum(
        1 for sc in report["scenarios"] if sc["is_signed"] and sc["stages"]["qpdf"]["pdfsig_validation_status"] == "invalid"
    )
    if qpdf_broken > 0 and qpdf_invalid == 0:
        qpdf_broken_reason = " (`Digest Mismatch.`)"
    elif qpdf_broken > 0 and qpdf_mismatch == 0:
        qpdf_broken_reason = " (`Invalid`)"
    elif qpdf_broken > 0:
        qpdf_broken_reason = " (`Digest Mismatch.` / `Invalid`)"
    else:
        qpdf_broken_reason = ""
    if qpdf_broken > 0 and qpdf_c > 0:
        qpdf_heading = f"`qpdf` Breaks `{qpdf_broken}/{signed_n}` Cryptographic Signatures While Still Leaking `{qpdf_c}/{leak_n}` Payloads"
    elif qpdf_c == 0:
        qpdf_heading = "`qpdf` Purges All Signature-Layer Payloads"
    else:
        qpdf_heading = f"`qpdf` Retains `{qpdf_c}/{leak_n}` Signature-Layer Leak(s)"
    summary_bullets.append(
        f"- **{qpdf_heading}**: `qpdf` invalidates `{qpdf_broken}/{signed_n}` RSA-2048 signatures{qpdf_broken_reason}, leaves **`{qpdf_c}/{leak_n}`** leak(s) ({_fmt_ids(p_qpdf['hidden_canary_leaking_ids'])}), and keeps `{p_qpdf['base_text_searchable_count']}/{total_n}` searchable."
    )

    gs_def_c = p_gs_def["hidden_canary_leak_count"]
    gs_def_ids = p_gs_def["hidden_canary_leaking_ids"]
    gs_def_stripped = p_gs_def["stripped_signatures_count"]
    gs_def_cats = {
        sc["category"]
        for sc in report["scenarios"]
        if (not sc["is_control"]) and sc["stages"]["gs_pdfwrite_default"]["hidden_canary_leaked"]
    }
    gs_def_has_ap = "sig_appearance_stream_concealment" in gs_def_cats
    gs_def_has_inc = "post_signature_incremental_updates" in gs_def_cats
    if gs_def_c == 0:
        gs_def_heading = "Default Ghostscript `pdfwrite` Purges All Digital-Signature Channels"
    elif (
        gs_def_stripped == signed_n
        and gs_def_cats == {"sig_appearance_stream_concealment", "post_signature_incremental_updates"}
        and gs_def_has_ap
        and gs_def_has_inc
    ):
        gs_def_heading = (
            f"Default Ghostscript `pdfwrite` Strips All Cryptographic Signatures Yet Retains `{gs_def_c}/{leak_n}` Baked `/AP /N` & Post-Signature Incremental Leaks"
        )
    else:
        gs_def_heading = f"Default Ghostscript `pdfwrite` Retains `{gs_def_c}/{leak_n}` Signature-Layer Leak(s)"
    vis_ctrl_sc = next((sc for sc in report["scenarios"] if sc["scenario_id"] == "P18-CTRL-VISIBLE-STAMP"), None)
    gs_def_stamp_txt = bool(vis_ctrl_sc and vis_ctrl_sc["stages"]["gs_pdfwrite_default"]["visible_stamp_text_extracted"])
    baked_surface = "page pixels and `pdftotext`" if gs_def_stamp_txt else "page pixels"
    spoof_clause = (
        f"; furthermore, on `P18-CTRL-VISIBLE-STAMP` it strips the cryptographic signature (`0` signatures) while baking the visible compliance stamp into {baked_surface} (counterfeit visual signature)"
        if p_gs_def["counterfeit_unsigned_stamp"]
        else ""
    )
    summary_bullets.append(
        f"- **{gs_def_heading}**: `gs_pdfwrite_default` strips `{gs_def_stripped}/{signed_n}` signatures, leaves **`{gs_def_c}/{leak_n}`** leak(s) ({_fmt_ids(gs_def_ids)}), and keeps `{p_gs_def['base_text_searchable_count']}/{total_n}` searchable{spoof_clause}."
    )

    noa_c = p_gs_noa["hidden_canary_leak_count"]
    noa_ids = p_gs_noa["hidden_canary_leaking_ids"]
    noa_cats = {
        sc["category"]
        for sc in report["scenarios"]
        if (not sc["is_control"]) and sc["stages"]["gs_pdfwrite_noannots"]["hidden_canary_leaked"]
    }
    ap_scenarios = [sc for sc in report["scenarios"] if sc["category"] == "sig_appearance_stream_concealment"]
    noa_purged_ap = len(ap_scenarios) > 0 and all(
        not sc["stages"]["gs_pdfwrite_noannots"]["hidden_canary_leaked"] for sc in ap_scenarios
    )
    if noa_c == 0:
        noa_heading = "Ghostscript `-dShowAnnots=false` Purges All Signature-Layer Leaks"
    elif noa_purged_ap and noa_ids == ["P18-POST-SIG-INC-PAGE-WHITE"]:
        noa_heading = (
            f"Ghostscript `-dShowAnnots=false` Eliminates `/AP /N` Leaks Yet Still Leaks `{noa_c}/{leak_n}` Post-Signature Incremental Page Stream"
        )
    elif noa_purged_ap and noa_cats == {"post_signature_incremental_updates"}:
        noa_heading = (
            f"Ghostscript `-dShowAnnots=false` Eliminates `/AP /N` Leaks Yet Still Retains `{noa_c}/{leak_n}` Post-Signature Incremental Leak(s)"
        )
    else:
        noa_heading = f"Ghostscript `-dShowAnnots=false` Retains `{noa_c}/{leak_n}` Leak(s)"
    has_vis_ctrl = any(sc["scenario_id"] == "P18-CTRL-VISIBLE-STAMP" for sc in report["scenarios"])
    stamp_erased_clause = (
        " while silently erasing the visible signature stamp on `P18-CTRL-VISIBLE-STAMP`"
        if has_vis_ctrl and not p_gs_noa["visible_stamp_preserved"]
        else ""
    )
    img_c = p_gs_img["hidden_canary_leak_count"]
    img_strictly_cleaner = img_c < qpdf_c and img_c < gs_def_c and img_c < noa_c
    img_clause = (
        f"only full rasterization (`gs_pdfimage24`) reaches **`{img_c}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
        if img_strictly_cleaner
        else f"full rasterization (`gs_pdfimage24`) records **`{img_c}/{leak_n}`** leaks (`{p_gs_img['base_text_searchable_count']}/{total_n}` searchable)"
    )
    summary_bullets.append(
        f"- **{noa_heading}**: `gs_pdfwrite_noannots` leaves **`{noa_c}/{leak_n}`** leak(s) ({_fmt_ids(noa_ids)}){stamp_erased_clause}; {img_clause}."
    )

    summary_bullets.append(
        f"- **Poppler `pdfsig` & Combined Poppler (`pdfsig` + `pdftotext` + `pdfinfo`) Blind Spots**: "
        f"`pdfsig -nocert` alone misses **`{s['original_pdfsig_blind_spot_count']}/{leak_n}`** signature-layer leaks on `original` and **`{p_qpdf['pdfsig_blind_spot_count']}`** on `qpdf`; "
        f"even running all three Poppler tools (`pdfsig` + `pdftotext` + `pdfinfo`) still misses **`{s['original_poppler_all_blind_spot_count']}/{leak_n}`** raw leaks on `original` and **`{p_qpdf['poppler_all_blind_spot_count']}`** on `qpdf` ({_fmt_ids(p_qpdf['poppler_all_blind_spot_ids'])})."
    )

    lines = [
        "# Phase 18: PDF Digital Signature Forensics — Cryptographic Validity vs. Sanitization Survival, Signature-Dictionary Metadata, Binary X.509/CMS Slack Space, PAdES `/DSS` LTV, `/AP /N` Concealment & Post-Signature Incremental Update Hygiene Study",
        "",
        f"> Empirical audit of **{total_n}** deterministic synthetic PDF 1.7 scenarios (`{leak_n}` zero-pixel stealth digital-signature forensic channels + `{s['control_scenarios']}` controls, `{signed_n}` cryptographically signed with RSA-2048 SHA-256 PKCS#1 v1.5) evaluated live across `qpdf`, `gs -sDEVICE=pdfwrite`, `gs -sDEVICE=pdfwrite -dShowAnnots=false`, and `gs -sDEVICE=pdfimage24` at **{render_dpi} DPI** (`{cal['page_width_px']}×{cal['page_height_px']}` px) with Poppler `pdfsig -nocert`, `pdftotext`, `pdfinfo`, and `pdftoppm`.",
        "",
        "## 1. Executive Summary",
        "",
        *summary_bullets,
        "",
        f"## 2. Local CLI Pipeline Scorecard (`{leak_n}` Stealth Scenarios + `{s['control_scenarios']}` Controls)",
        "",
        "| Pipeline | Surviving Leaks | `pdfsig` Blind Spots | All-Poppler Blind Spots | Valid / Broken / Stripped Sigs | `0`-px Stealth | Searchable | Visible Stamp |",
        "| --- | ---: | ---: | ---: | :---: | ---: | ---: | :---: |",
    ]

    for pipe in PIPELINES:
        p = pipes[pipe]
        stamp_cell = (
            "BAKED-UNSIGNED"
            if p["counterfeit_unsigned_stamp"]
            else ("PRESERVED" if p["visible_stamp_preserved"] else "ERASED")
        )
        lines.append(
            f"| `{pipe}` | `{p['hidden_canary_leak_count']}/{leak_n}` | `{p['pdfsig_blind_spot_count']}` | `{p['poppler_all_blind_spot_count']}` | `{p['valid_signatures_count']} / {p['broken_signatures_count']} / {p['stripped_signatures_count']}` | `{p['zero_diff_stealth_count']}/{leak_n}` | `{p['base_text_searchable_count']}/{total_n}` | `{stamp_cell}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Scenario Survival, Signature Status & Visual Matrix (`diff_px` vs. Same-Stage Clean Base)",
            "",
            "| Scenario ID | Category | `orig` | `qpdf` | `gs_pdfwrite_default` | `gs_pdfwrite_noannots` | `gs_pdfimage24` | Gate |",
            "| --- | --- | --- | --- | --- | --- | --- | :---: |",
        ]
    )

    def _fmt_cell(st: dict[str, Any]) -> str:
        tags: list[str] = ["LEAK" if st["hidden_canary_leaked"] else "clean"]
        if st["pdfsig_validation_status"] == "valid":
            tags.append("SIG-VALID")
        elif st["pdfsig_validation_status"] == "digest_mismatch":
            tags.append("SIG-BROKEN")
        elif st["pdfsig_validation_status"] == "invalid":
            tags.append("SIG-INVALID")
        elif st["pdfsig_validation_status"] == "unsigned":
            tags.append("SIG-UNSIGNED")
        if st["poppler_all_blind_spot"]:
            tags.append("POPPLER-BLIND")
        elif st["pdfsig_blind_spot"]:
            tags.append("PDFSIG-BLIND")
        return f"{'+'.join(tags)} / {st['diff_pixels_vs_clean']:,}"

    for sc in report["scenarios"]:
        st = sc["stages"]
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['category']}` | `{_fmt_cell(st['original'])}` | `{_fmt_cell(st['qpdf'])}` | `{_fmt_cell(st['gs_pdfwrite_default'])}` | `{_fmt_cell(st['gs_pdfwrite_noannots'])}` | `{_fmt_cell(st['gs_pdfimage24'])}` | `{'PASS' if sc['gate_passed'] else 'FAIL'}` |"
        )

    lines.extend(
        [
            "",
            "## 4. Reproducible CLI Execution",
            "",
            "```bash",
            "# Regenerate Phase 18 JSON and Markdown artifacts live",
            "python3 scripts/run_pdf_signature_forensics_hygiene_study.py",
            "",
            "# Strictly verify committed Phase 18 artifacts (fail-closed)",
            "python3 scripts/run_pdf_signature_forensics_hygiene_study.py --check",
            "",
            "# Run Phase 18 unit & tampering regression suite",
            "python3 -m unittest tests/test_pdf_signature_forensics_hygiene_study.py -v",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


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
_TOOL_KEYS = {"qpdf", "gs", "pdfsig", "pdftotext", "pdftoppm", "pdfinfo"}
_CALIBRATION_KEYS = {
    "render_dpi",
    "page_width_px",
    "page_height_px",
    "pixel_diff_threshold",
    "visible_min_diff_pixels",
    "clean_base_verified",
    "visible_stamp_control_verified",
    "clean_base_ink_pixels_by_stage",
}
_SCENARIO_KEYS = {
    "scenario_id",
    "category",
    "title",
    "description",
    "is_control",
    "is_signed",
    "has_post_sig_incremental",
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
    "visible_stamp_text_extracted",
    "pdfsig_signature_count",
    "pdfsig_validation_status",
    "pdfsig_total_document_signed",
    "canary_tokens_in_pdfsig",
    "canary_tokens_in_pdftotext",
    "canary_tokens_in_pdfinfo",
    "canary_tokens_in_raw_or_streams",
    "hidden_canary_leaked",
    "pdfsig_blind_spot",
    "poppler_all_blind_spot",
    "ink_pixels",
    "diff_pixels_vs_clean",
}


def verify_committed_artifacts(
    json_path: Path = JSON_OUT_PATH,
    md_path: Path = MD_OUT_PATH,
) -> dict[str, Any]:
    """Fail-closed verifier validating committed Phase 18 JSON + Markdown artifacts."""
    report = json.loads(json_path.read_text(encoding="utf-8"))
    if type(report) is not dict or set(report.keys()) != _ROOT_KEYS:
        raise ValueError("Root report must be a dict with exact Phase 18 keys")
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
    if cal["clean_base_verified"] is not True or cal["visible_stamp_control_verified"] is not True:
        raise ValueError("Calibration controls must be verified True")

    clean_ink_map = cal["clean_base_ink_pixels_by_stage"]
    if type(clean_ink_map) is not dict or set(clean_ink_map.keys()) != set(STAGES):
        raise ValueError("calibration.clean_base_ink_pixels_by_stage missing/extra stages")

    clean_base_sc = scenarios[0]
    if type(clean_base_sc["stages"]) is not dict or set(clean_base_sc["stages"].keys()) != set(STAGES):
        raise ValueError("P18-CTRL-CLEAN-BASE missing/extra stages")
    for st_name in STAGES:
        base_ink = clean_ink_map[st_name]
        if not _is_strict_int(base_ink) or base_ink <= 0 or base_ink > max_pixels:
            raise ValueError(f"Invalid clean_base_ink_pixels_by_stage[{st_name}]: {base_ink!r}")
        base_st = clean_base_sc["stages"][st_name]
        if type(base_st) is not dict or set(base_st.keys()) != _STAGE_KEYS:
            raise ValueError(f"P18-CTRL-CLEAN-BASE.{st_name}: invalid stage object")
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
        if (
            type(sc["is_control"]) is not bool
            or sc["is_control"] is not spec.is_control
            or type(sc["is_signed"]) is not bool
            or sc["is_signed"] is not spec.is_signed
            or type(sc["has_post_sig_incremental"]) is not bool
            or sc["has_post_sig_incremental"] is not spec.has_post_sig_incremental
        ):
            raise ValueError(f"{spec.scenario_id}: boolean metadata drift")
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
        expected_order = list(spec.expected_hidden_canaries)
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
                "visible_stamp_text_extracted",
                "hidden_canary_leaked",
                "pdfsig_blind_spot",
                "poppler_all_blind_spot",
            ):
                if type(st[b_key]) is not bool:
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{b_key} must be bool")

            sig_c = st["pdfsig_signature_count"]
            sig_st = st["pdfsig_validation_status"]
            tot_sig = st["pdfsig_total_document_signed"]
            if not _is_strict_int(sig_c) or sig_c < 0:
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid pdfsig_signature_count")
            if type(sig_st) is not str or sig_st not in VALID_PDFSIG_STATUSES:
                raise ValueError(f"{spec.scenario_id}.{st_name}: invalid pdfsig_validation_status")
            if sig_c == 0:
                if sig_st != "none" or tot_sig is not None:
                    raise ValueError(f"{spec.scenario_id}.{st_name}: 0 signatures requires status='none' and total=None")
            elif sig_st == "unsigned":
                if tot_sig is not None:
                    raise ValueError(f"{spec.scenario_id}.{st_name}: unsigned signature field requires total=None")
            else:
                if sig_st == "none" or type(tot_sig) is not bool:
                    raise ValueError(f"{spec.scenario_id}.{st_name}: signed field requires non-none status and bool total")

            for l_key in (
                "canary_tokens_in_pdfsig",
                "canary_tokens_in_pdftotext",
                "canary_tokens_in_pdfinfo",
                "canary_tokens_in_raw_or_streams",
            ):
                vals = st[l_key]
                if not _is_str_list(vals):
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} must be list[str]")
                if len(set(vals)) != len(vals):
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} has duplicate tokens")
                if not set(vals).issubset(set(expected_order)):
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} contains unexpected token")
                # Enforce canonical ordering matching spec.expected_hidden_canaries
                canonical = [t for t in expected_order if t in set(vals)]
                if vals != canonical:
                    raise ValueError(f"{spec.scenario_id}.{st_name}.{l_key} not in canonical canary order")

            # Physical consistency: pdfsig cannot extract canaries when 0/unsigned signatures exist,
            # and Poppler-extracted tokens must be a subset of raw/stream bytes.
            if (sig_c == 0 or sig_st == "unsigned") and st["canary_tokens_in_pdfsig"]:
                raise ValueError(
                    f"{spec.scenario_id}.{st_name}: canary_tokens_in_pdfsig must be empty when sig_count==0 or unsigned"
                )
            raw_set = set(st["canary_tokens_in_raw_or_streams"])
            for pop_key in ("canary_tokens_in_pdfsig", "canary_tokens_in_pdftotext", "canary_tokens_in_pdfinfo"):
                if not set(st[pop_key]).issubset(raw_set):
                    raise ValueError(
                        f"{spec.scenario_id}.{st_name}: {pop_key} must be a subset of canary_tokens_in_raw_or_streams"
                    )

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

            expected_leaked = bool(
                st["canary_tokens_in_pdfsig"]
                or st["canary_tokens_in_pdftotext"]
                or st["canary_tokens_in_pdfinfo"]
                or st["canary_tokens_in_raw_or_streams"]
            )
            if st["hidden_canary_leaked"] is not expected_leaked:
                raise ValueError(f"{spec.scenario_id}.{st_name}: hidden_canary_leaked inconsistent")
            expected_pdfsig_blind = expected_leaked and len(st["canary_tokens_in_pdfsig"]) == 0
            if st["pdfsig_blind_spot"] is not expected_pdfsig_blind:
                raise ValueError(f"{spec.scenario_id}.{st_name}: pdfsig_blind_spot inconsistent")
            expected_all_blind = (
                expected_leaked
                and len(st["canary_tokens_in_pdfsig"]) == 0
                and len(st["canary_tokens_in_pdftotext"]) == 0
                and len(st["canary_tokens_in_pdfinfo"]) == 0
            )
            if st["poppler_all_blind_spot"] is not expected_all_blind:
                raise ValueError(f"{spec.scenario_id}.{st_name}: poppler_all_blind_spot inconsistent")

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
    parser = argparse.ArgumentParser(description="Phase 18 PDF Digital Signature Forensics Hygiene Study")
    parser.add_argument("--check", action="store_true", help="Strictly verify committed JSON and Markdown artifacts")
    parser.add_argument("--no-write", action="store_true", help="Run study without writing artifacts")
    args = parser.parse_args(argv)

    if args.check and args.no_write:
        print("Error: --check and --no-write are mutually exclusive.", file=sys.stderr)
        return 2

    if args.check:
        report = verify_committed_artifacts()
        print(
            f"Verified Phase 18 PDF digital signature forensics artifacts "
            f"({report['summary']['total_scenarios']} scenarios)."
        )
        return 0

    report = run_study()
    if not report["summary"]["gate_passed"]:
        print("Error: Phase 18 gate failed.", file=sys.stderr)
        for sc in report["scenarios"]:
            if not sc["gate_passed"]:
                print(f"  {sc['scenario_id']}: {sc['gate_failures']}", file=sys.stderr)
        return 1

    if not args.no_write:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        JSON_OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    p = report["summary"]["pipelines"]
    leak_n = report["summary"]["leak_scenarios"]
    print(
        f"Phase 18 PDF digital signature forensics study: "
        f"{report['summary']['scenarios_passed']}/{report['summary']['total_scenarios']} PASS "
        f"(qpdf={p['qpdf']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_def={p['gs_pdfwrite_default']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_noa={p['gs_pdfwrite_noannots']['hidden_canary_leak_count']}/{leak_n}, "
        f"gs_img24={p['gs_pdfimage24']['hidden_canary_leak_count']}/{leak_n})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
