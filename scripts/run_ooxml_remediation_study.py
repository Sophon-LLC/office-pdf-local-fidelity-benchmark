#!/usr/bin/env python3
"""
Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study:
  Before-vs-After Verification of Sophon-LLC/sophon-mcp Node.js ESM vs. Python 3 Stdlib Sanitizers

100% deterministic, synthetic-only (zero PII, zero unauthorized third-party documents).
Evaluates 12 deterministic OOXML fixtures (5 archived corpus fixtures verified against data/fixtures.jsonl
+ 7 Phase 2 adversarial/control OOXML fixtures) through BOTH zero-dependency copy-only sanitizers
(`bin/sophon-ooxml-sanitize.mjs` and isolated `python3 -I -B` `sophon_pdf_audit.ooxml_sanitize`) under
`--preset strict_clean`, then independently verifies:
  1. Bit-exact output ZIP parity between Node.js ESM and Python 3 Stdlib sanitized archives
  2. Fresh OPC integrity (ZIP CRC, [Content_Types].xml, internal officeDocument + main-doc content type,
     all internal .rels targets, and XML well-formedness) on all 24 sanitized outputs
  3. Independent post-sanitization security re-audit (Node `bin/audit-ooxml.mjs` + Python `ooxml.py`)
     including explicit `--canary` checks proving 4/4 canary leaks are purged
  4. Independent raw ZIP XML/rels member scan confirming zero leaked canary/beacon/tag bytes survive
  5. Visible document text & Excel formula preservation across all 12 fixtures
  6. Clean-control non-modification (`changed == False` and `risk_level == "clean"`)

Usage:
  python3 scripts/run_ooxml_remediation_study.py \
    --node-sanitize-bin /path/to/sophon-mcp/bin/sophon-ooxml-sanitize.mjs \
    --node-audit-bin /path/to/sophon-mcp/bin/audit-ooxml.mjs \
    --python-src-dir /path/to/sophon-mcp/python \
    --candidate-ref "Sophon-LLC/sophon-mcp@7876aa5 (PR #6)"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import run_ooxml_hidden_data_parity_study as p2

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
OUT_JSON_PATH = RESULTS_DIR / "ooxml-remediation-study.json"
OUT_MD_PATH = RESULTS_DIR / "OOXML-REMEDIATION-STUDY.md"

SANITIZE_PRESET = "strict_clean"
EXPECTED_TOTAL_REMEDIATION_FIXTURES = 12
EXPECTED_LEAK_FIXTURES = 10
EXPECTED_CLEAN_CONTROLS = 2
EXPECTED_CANARY_FIXTURES = 4

EXPECTED_REMEDIATION_IDS = frozenset({
    "DOCX-01",
    "DOCX-02",
    "DOCX-06",
    "PPTX-03",
    "XLSX-01",
    "OOXML-ADV-XLSX-VERYHIDDEN",
    "OOXML-ADV-XLSX-COMMENTS",
    "OOXML-ADV-PPTX-HIDDEN-SLIDE",
    "OOXML-ADV-DOCX-VANISH",
    "OOXML-ADV-DOCX-EXT-BEACON",
    "OOXML-ADV-DOCX-UNICODE-TAG",
    "OOXML-ADV-DOCX-CLEAN-STRIPPED",
})

# Tuple: (id, source_suite, ext, group, expect_changed, canary, forbidden_substrings, required_visible_substrings)
REMEDIATION_SPECS = (
    (
        "DOCX-01",
        "archived_corpus",
        "docx",
        "leak_metadata",
        True,
        None,
        ("Sophon Office Benchmark Harness",),
        ("1. Executive Architecture Overview",),
    ),
    (
        "DOCX-02",
        "archived_corpus",
        "docx",
        "leak_revisions_comments",
        True,
        None,
        ("Verify revision preservation after save.",),
        ("Baseline clause ", "with explicit consent notice"),
    ),
    (
        "DOCX-06",
        "archived_corpus",
        "docx",
        "leak_custom_properties",
        True,
        None,
        ("OpenBenchmarkQA",),
        ("Fixture inspecting custom.xml document property retention and scrubbing.",),
    ),
    (
        "PPTX-03",
        "archived_corpus",
        "pptx",
        "leak_speaker_notes",
        True,
        None,
        ("Confidential speaker note",),
        ("Public Slide Headline",),
    ),
    (
        "XLSX-01",
        "archived_corpus",
        "xlsx",
        "clean_control",
        False,
        None,
        (),
        ("SUM(A1:C1)",),
    ),
    (
        "OOXML-ADV-XLSX-VERYHIDDEN",
        "phase2_adversarial",
        "xlsx",
        "leak_very_hidden_sheet",
        True,
        "SYNTH-OOXML-CANARY-VH-01",
        ("SYNTH-OOXML-CANARY-VH-01",),
        ("420",),
    ),
    (
        "OOXML-ADV-XLSX-COMMENTS",
        "phase2_adversarial",
        "xlsx",
        "leak_xlsx_comments",
        True,
        "SYNTH-OOXML-CANARY-CMT-02",
        ("SYNTH-OOXML-CANARY-CMT-02",),
        ("SUM(A1:C1)",),
    ),
    (
        "OOXML-ADV-PPTX-HIDDEN-SLIDE",
        "phase2_adversarial",
        "pptx",
        "leak_hidden_slide",
        True,
        "SYNTH-OOXML-CANARY-SLD-03",
        ("SYNTH-OOXML-CANARY-SLD-03",),
        ("Slide 1: Problem Statement",),
    ),
    (
        "OOXML-ADV-DOCX-VANISH",
        "phase2_adversarial",
        "docx",
        "leak_vanish_text",
        True,
        "SYNTH-OOXML-CANARY-VAN-04",
        ("SYNTH-OOXML-CANARY-VAN-04",),
        ("1. Executive Architecture Overview",),
    ),
    (
        "OOXML-ADV-DOCX-EXT-BEACON",
        "phase2_adversarial",
        "docx",
        "leak_external_beacon",
        True,
        None,
        ("example.invalid",),
        ("1. Executive Architecture Overview",),
    ),
    (
        "OOXML-ADV-DOCX-UNICODE-TAG",
        "phase2_adversarial",
        "docx",
        "leak_unicode_tag",
        True,
        None,
        ("".join(chr(0xE0000 + ord(ch)) for ch in "SYNTH-TAG-SMUGGLE-06"),),
        ("1. Executive Architecture Overview", "Visible summary."),
    ),
    (
        "OOXML-ADV-DOCX-CLEAN-STRIPPED",
        "phase2_adversarial",
        "docx",
        "clean_control",
        False,
        None,
        (),
        ("1. Executive Architecture Overview",),
    ),
)

NODE_SANITIZE_MANIFEST = (
    "bin/sophon-ooxml-sanitize.mjs",
    "bin/audit-ooxml.mjs",
    "src/ooxml-sanitize.mjs",
    "src/ooxml-audit.mjs",
    "src/unicode-scan.mjs",
    "src/cli-meta.mjs",
    "package.json",
)

_ISOLATED_PYTHON_SANITIZE_LAUNCHER = """
import pathlib, sys
src_dir = pathlib.Path(sys.argv[1]).resolve(strict=True)
pkg_root = (src_dir / "sophon_pdf_audit").resolve(strict=True)
sys.path.insert(0, str(src_dir))
import sophon_pdf_audit.ooxml_sanitize as _san
import sophon_pdf_audit.ooxml as _ooxml
import sophon_pdf_audit._cli_meta as _meta
for _mod in (_san, _ooxml, _meta):
    _mf = getattr(_mod, "__file__", None)
    if not _mf:
        raise RuntimeError(f"module {_mod.__name__} has no __file__")
    _mp = pathlib.Path(_mf).resolve(strict=True)
    if pkg_root not in _mp.parents:
        raise RuntimeError(f"module {_mod.__name__} loaded outside {pkg_root}: {_mp}")
sys.exit(_san.main(sys.argv[2:]))
""".strip()


def _validate_node_sanitize_entrypoint(node_san_bin: str | Path) -> Path:
    p = Path(node_san_bin)
    if not p.is_file():
        raise RuntimeError(f"Node OOXML sanitize entrypoint does not exist as a regular file: {str(node_san_bin)!r}")
    resolved = p.resolve(strict=True)
    if resolved.name != "sophon-ooxml-sanitize.mjs" or resolved.parent.name != "bin":
        raise RuntimeError(
            "OOXML remediation study requires canonical Node.js ESM entrypoint 'bin/sophon-ooxml-sanitize.mjs', "
            f"got {resolved.parent.name}/{resolved.name}"
        )
    repo_root = resolved.parent.parent
    for rel in NODE_SANITIZE_MANIFEST:
        if not (repo_root / rel).is_file():
            raise RuntimeError(f"Node OOXML sanitize entrypoint missing required dependency: {rel}")
    return resolved


def _run_python_sanitize_cli(
    python_src_dir: Path,
    cli_args: list[str],
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess:
    resolved = Path(python_src_dir).resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    cmd = [sys.executable, "-I", "-B", "-c", _ISOLATED_PYTHON_SANITIZE_LAUNCHER, str(resolved), *cli_args]
    return subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=str(cwd) if cwd is not None else None)


def _validate_sanitize_payload(
    data: object,
    input_path: Path,
    output_path: Path,
    expected_format: str,
    expected_in_bytes: int,
    expected_in_sha256: str,
) -> dict:
    """Strictly validate sanitizer CLI JSON output and bind input/output paths, byte sizes, and SHA-256 digests."""
    if not input_path.is_file():
        raise RuntimeError(f"Input OOXML file does not exist: {str(input_path)!r}")
    if not output_path.is_file():
        raise RuntimeError(f"Sanitized output OOXML file was not created: {str(output_path)!r}")
    if type(expected_in_bytes) is not int or expected_in_bytes < 0:
        raise RuntimeError(f"expected_in_bytes must be a nonnegative exact int, got {expected_in_bytes!r}")

    in_resolved = input_path.resolve(strict=True)
    out_resolved = output_path.resolve(strict=True)
    out_raw = out_resolved.read_bytes()
    out_len = len(out_raw)
    out_sha = hashlib.sha256(out_raw).hexdigest()

    if not isinstance(data, dict):
        raise RuntimeError(f"Sanitizer CLI returned non-object JSON on {input_path.name}")
    if data.get("ok") is not True:
        raise RuntimeError(f"Sanitizer CLI reported ok={data.get('ok')!r} on {input_path.name}")
    if data.get("valid_document") is not True:
        raise RuntimeError(f"Sanitizer CLI reported valid_document={data.get('valid_document')!r} on {input_path.name}")
    if data.get("dry_run") is not False:
        raise RuntimeError(f"Sanitizer CLI reported dry_run={data.get('dry_run')!r} on {input_path.name}")
    if data.get("preset") != SANITIZE_PRESET:
        raise RuntimeError(f"Sanitizer CLI reported preset={data.get('preset')!r} != {SANITIZE_PRESET!r}")
    if data.get("format") != expected_format:
        raise RuntimeError(f"Sanitizer CLI reported format={data.get('format')!r} != {expected_format!r}")
    if not isinstance(data.get("changed"), bool):
        raise RuntimeError(f"Sanitizer CLI reported non-bool changed={data.get('changed')!r}")

    for field, target_resolved in (("input_file", in_resolved), ("output_file", out_resolved)):
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            raise RuntimeError(f"Sanitizer CLI missing/invalid {field}={val!r}")
        if val != target_resolved.name:
            try:
                got_resolved = Path(val).resolve(strict=True)
            except OSError as exc:
                raise RuntimeError(f"Sanitizer CLI unresolvable {field}={val!r}: {exc}") from exc
            if got_resolved != target_resolved:
                raise RuntimeError(f"Sanitizer CLI {field}={val!r} != requested {str(target_resolved)!r}")

    if data.get("before_sha256") != expected_in_sha256:
        raise RuntimeError(f"Sanitizer CLI before_sha256 mismatch on {input_path.name}")
    if data.get("after_sha256") != out_sha:
        raise RuntimeError(f"Sanitizer CLI after_sha256 mismatch on {input_path.name}")
    if type(data.get("bytes_before")) is not int or data["bytes_before"] != expected_in_bytes:
        raise RuntimeError(f"Sanitizer CLI bytes_before mismatch on {input_path.name}")
    if type(data.get("bytes_after")) is not int or data["bytes_after"] != out_len:
        raise RuntimeError(f"Sanitizer CLI bytes_after mismatch on {input_path.name}")
    if type(data.get("bytes_delta")) is not int or data["bytes_delta"] != (out_len - expected_in_bytes):
        raise RuntimeError(f"Sanitizer CLI bytes_delta mismatch on {input_path.name}")
    ops = data.get("operations_applied")
    if not isinstance(ops, dict) or not all(
        isinstance(k, str) and (isinstance(v, bool) or (type(v) is int and v >= 0)) for k, v in ops.items()
    ):
        raise RuntimeError(f"Sanitizer CLI invalid operations_applied on {input_path.name}")
    if not isinstance(data.get("parts_removed"), list) or not all(isinstance(x, str) for x in data["parts_removed"]):
        raise RuntimeError(f"Sanitizer CLI invalid parts_removed on {input_path.name}")
    if not isinstance(data.get("warnings"), list):
        raise RuntimeError(f"Sanitizer CLI invalid warnings on {input_path.name}")

    return data


def _scan_ooxml_text_parts(
    ooxml_path: Path,
    forbidden_substrings: tuple[str, ...],
    required_visible_substrings: tuple[str, ...],
) -> tuple[bool, list[str], bool, list[str]]:
    """Independently scan all decompressed XML/rels parts for purged secrets and preserved visible text/formulas."""
    combined_parts: list[str] = []
    with zipfile.ZipFile(ooxml_path, "r") as zf:
        for name in sorted(zf.namelist()):
            if name.endswith(".xml") or name.endswith(".rels"):
                combined_parts.append(zf.read(name).decode("utf-8", errors="replace"))
    corpus_text = "\n".join(combined_parts)
    leaked_found = [s for s in forbidden_substrings if s in corpus_text]
    missing_visible = [s for s in required_visible_substrings if s not in corpus_text]
    return (len(leaked_found) == 0), leaked_found, (len(missing_visible) == 0), missing_visible


def _collect_node_sanitize_provenance(node_san_bin: Path, node_aud_bin: Path) -> dict:
    san_resolved = _validate_node_sanitize_entrypoint(node_san_bin)
    aud_resolved = p2._validate_node_ooxml_entrypoint(node_aud_bin)
    if san_resolved.parent.parent != aud_resolved.parent.parent:
        raise RuntimeError("Node sanitize and audit entrypoints must belong to the same sophon-mcp checkout")
    ver_proc = subprocess.run(["node", str(san_resolved), "--version"], capture_output=True, text=True, check=False)
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"Node sanitize CLI --version failed: {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    repo_root = san_resolved.parent.parent
    manifest = [(rel, repo_root / rel) for rel in NODE_SANITIZE_MANIFEST]
    h = hashlib.sha256()
    for label, fp in manifest:
        h.update(label.encode("utf-8") + b"\0" + fp.read_bytes() + b"\0")
    source_tree_sha256_12 = h.hexdigest()[:12]
    worktree_root, git_commit, git_short, git_dirty = p2._git_provenance(san_resolved.parent)
    tracked_head_verified = p2._verify_files_match_tracked_head(worktree_root, git_commit, manifest)

    return {
        "entrypoint_name": f"{san_resolved.parent.name}/{san_resolved.name}",
        "audit_entrypoint_name": f"{aud_resolved.parent.name}/{aud_resolved.name}",
        "cli_version": cli_version,
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_short,
        "git_dirty": git_dirty,
        "tracked_head_verified": tracked_head_verified,
    }


def _collect_python_sanitize_provenance(python_src_dir: Path) -> dict:
    resolved = python_src_dir.resolve(strict=True)
    pkg_dir = (resolved / "sophon_pdf_audit").resolve(strict=True)
    if not pkg_dir.is_dir():
        raise RuntimeError(f"Python package directory not found: {pkg_dir.name}")
    ver_proc = _run_python_sanitize_cli(resolved, ["--version"])
    if ver_proc.returncode != 0 or not ver_proc.stdout.strip():
        raise RuntimeError(f"Python sanitize CLI --version failed: {ver_proc.stderr.strip()}")
    cli_version = ver_proc.stdout.strip().splitlines()[0]

    py_files = sorted(
        (p for p in pkg_dir.rglob("*.py") if "__pycache__" not in p.parts),
        key=lambda p: p.relative_to(pkg_dir).as_posix(),
    )
    present_names = {p.name for p in py_files}
    missing = sorted({"ooxml_sanitize.py", "ooxml.py", "_cli_meta.py"} - present_names)
    if missing:
        raise RuntimeError(f"Expected Python OOXML sanitize file(s) missing: {', '.join(missing)}")
    h = hashlib.sha256()
    for tf in py_files:
        rel = tf.relative_to(pkg_dir).as_posix()
        h.update(rel.encode("utf-8") + b"\0" + tf.read_bytes() + b"\0")
    source_tree_sha256_12 = h.hexdigest()[:12]

    worktree_root, git_commit, git_short, git_dirty = p2._git_provenance(resolved)
    canonical_py_manifest = [(f"python/sophon_pdf_audit/{tf.relative_to(pkg_dir).as_posix()}", tf) for tf in py_files]
    tracked_head_verified = p2._verify_files_match_tracked_head(
        worktree_root,
        git_commit,
        canonical_py_manifest,
        expected_tree_prefix="python/sophon_pdf_audit",
    )

    return {
        "module_name": "sophon_pdf_audit.ooxml_sanitize",
        "cli_version": cli_version,
        "source_tree_sha256_12": source_tree_sha256_12,
        "git_commit": git_commit,
        "git_commit_short": git_short,
        "git_dirty": git_dirty,
        "tracked_head_verified": tracked_head_verified,
    }


def _evaluate_remediation_runtime(cases: list[dict], runtime_key: str) -> dict:
    leak_rows = [c for c in cases if c["group"] != "clean_control"]
    clean_rows = [c for c in cases if c["group"] == "clean_control"]
    canary_rows = [c for c in cases if c.get("expected_canary") is not None]

    clean_after_failed = [
        c["id"]
        for c in cases
        if c[runtime_key]["after_risk_level"] != "clean" or c[runtime_key]["after_findings_count"] != 0
    ]
    opc_failed = [c["id"] for c in cases if c[runtime_key]["after_opc_xml_status"] != "ok"]
    canary_survived = [
        c["id"]
        for c in canary_rows
        if c[runtime_key]["before_canary_found"] is not True or c[runtime_key]["after_canary_found"] is not False
    ]
    raw_secret_survived = [c["id"] for c in leak_rows if c[runtime_key]["raw_xml_secrets_purged"] is not True]
    visible_lost = [c["id"] for c in cases if c[runtime_key]["visible_content_preserved"] is not True]
    clean_ctrl_mutated = [
        c["id"]
        for c in clean_rows
        if c[runtime_key]["changed"] is not False or c[runtime_key]["after_risk_level"] != "clean"
    ]

    return {
        "after_clean_count": len(cases) - len(clean_after_failed),
        "total_cases": len(cases),
        "after_clean_failed_ids": clean_after_failed,
        "all_12_clean_after": len(cases) == EXPECTED_TOTAL_REMEDIATION_FIXTURES and len(clean_after_failed) == 0,
        "opc_valid_count": len(cases) - len(opc_failed),
        "opc_failed_ids": opc_failed,
        "all_12_opc_valid": len(cases) == EXPECTED_TOTAL_REMEDIATION_FIXTURES and len(opc_failed) == 0,
        "canaries_purged_count": len(canary_rows) - len(canary_survived),
        "canary_total": len(canary_rows),
        "canary_survived_ids": canary_survived,
        "all_4_canaries_purged": len(canary_rows) == EXPECTED_CANARY_FIXTURES and len(canary_survived) == 0,
        "raw_xml_purged_count": len(leak_rows) - len(raw_secret_survived),
        "leak_total": len(leak_rows),
        "raw_xml_survived_ids": raw_secret_survived,
        "all_10_raw_secrets_purged": len(leak_rows) == EXPECTED_LEAK_FIXTURES and len(raw_secret_survived) == 0,
        "visible_preserved_count": len(cases) - len(visible_lost),
        "visible_lost_ids": visible_lost,
        "all_12_visible_preserved": len(cases) == EXPECTED_TOTAL_REMEDIATION_FIXTURES and len(visible_lost) == 0,
        "clean_controls_untouched_count": len(clean_rows) - len(clean_ctrl_mutated),
        "clean_control_total": len(clean_rows),
        "clean_control_mutated_ids": clean_ctrl_mutated,
        "all_2_clean_controls_untouched": len(clean_rows) == EXPECTED_CLEAN_CONTROLS and len(clean_ctrl_mutated) == 0,
    }


def build_ooxml_remediation_summary(
    case_rows: list[dict],
    node_prov: dict,
    py_prov: dict,
) -> tuple[dict, bool]:
    total = len(case_rows)
    seen_ids = [r["id"] for r in case_rows]
    corpus_complete = (
        total == EXPECTED_TOTAL_REMEDIATION_FIXTURES
        and len(set(seen_ids)) == EXPECTED_TOTAL_REMEDIATION_FIXTURES
        and set(seen_ids) == EXPECTED_REMEDIATION_IDS
    )

    bit_exact_matches = sum(1 for r in case_rows if r["bit_exact_output_parity"])
    divergent_output_ids = [r["id"] for r in case_rows if not r["bit_exact_output_parity"]]

    node_inv = _evaluate_remediation_runtime(case_rows, "node")
    py_inv = _evaluate_remediation_runtime(case_rows, "python")

    same_git_commit = bool(
        node_prov.get("git_commit")
        and py_prov.get("git_commit")
        and node_prov.get("git_commit") == py_prov.get("git_commit")
    )
    clean_git_checkouts = node_prov.get("git_dirty") is False and py_prov.get("git_dirty") is False
    tracked_head_sources = (
        node_prov.get("tracked_head_verified") is True and py_prov.get("tracked_head_verified") is True
    )

    gate_keys = (
        "all_12_clean_after",
        "all_12_opc_valid",
        "all_4_canaries_purged",
        "all_10_raw_secrets_purged",
        "all_12_visible_preserved",
        "all_2_clean_controls_untouched",
    )
    node_gate_ok = all(node_inv[k] for k in gate_keys)
    py_gate_ok = all(py_inv[k] for k in gate_keys)

    verification_checks = {
        "expected_12_fixture_corpus_complete": corpus_complete,
        "same_git_commit": same_git_commit,
        "clean_git_checkouts": clean_git_checkouts,
        "tracked_head_sources_verified": tracked_head_sources,
        "all_12_bit_exact_zip_parity": corpus_complete and bit_exact_matches == EXPECTED_TOTAL_REMEDIATION_FIXTURES,
        "node_all_remediation_invariants_passed": node_gate_ok,
        "python_all_remediation_invariants_passed": py_gate_ok,
    }
    verification_passed = all(verification_checks.values())

    summary = {
        "preset": SANITIZE_PRESET,
        "total_fixtures": total,
        "leak_fixtures": sum(1 for r in case_rows if r["group"] != "clean_control"),
        "clean_control_fixtures": sum(1 for r in case_rows if r["group"] == "clean_control"),
        "bit_exact_output_matches": bit_exact_matches,
        "bit_exact_output_rate": f"{bit_exact_matches}/{total}",
        "divergent_output_ids": divergent_output_ids,
        "node_invariants": node_inv,
        "python_invariants": py_inv,
        "verification_checks": verification_checks,
        "verification_passed": verification_passed,
    }
    return summary, same_git_commit


def _run_runtime_sanitize_case(
    runtime: str,
    in_path: Path,
    out_path: Path,
    ext: str,
    in_bytes: int,
    in_sha256: str,
    canary: str | None,
    forbidden_substrings: tuple[str, ...],
    required_visible_substrings: tuple[str, ...],
    node_san_bin: Path,
    node_aud_bin: Path,
    py_src_dir: Path,
) -> tuple[dict, bytes]:
    # 1. Pre-sanitization independent audit
    if runtime == "node":
        before_struct = p2._run_node_ooxml_audit_raw(in_path, node_aud_bin, ext, canary=None, expected_bytes=in_bytes)
        before_canary = (
            p2._run_node_ooxml_audit_raw(in_path, node_aud_bin, ext, canary=canary, expected_bytes=in_bytes)["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )
        san_proc = subprocess.run(
            ["node", str(node_san_bin), "--preset", SANITIZE_PRESET, "--json", "--out", str(out_path), str(in_path)],
            capture_output=True,
            text=True,
            check=False,
        )
    elif runtime == "python":
        before_struct = p2._run_python_ooxml_audit_raw(in_path, py_src_dir, ext, canary=None, expected_bytes=in_bytes)
        before_canary = (
            p2._run_python_ooxml_audit_raw(in_path, py_src_dir, ext, canary=canary, expected_bytes=in_bytes)["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )
        san_proc = _run_python_sanitize_cli(
            py_src_dir,
            ["--preset", SANITIZE_PRESET, "--json", "--out", str(out_path), str(in_path)],
        )
    else:
        raise ValueError(f"Unsupported runtime: {runtime!r}")

    if san_proc.returncode != 0:
        raise RuntimeError(f"{runtime} sanitize CLI exited {san_proc.returncode} on {in_path.name}: {san_proc.stderr.strip()}")
    try:
        san_data = json.loads(san_proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{runtime} sanitize CLI returned invalid JSON on {in_path.name}: {exc}") from exc

    san_validated = _validate_sanitize_payload(san_data, in_path, out_path, ext, in_bytes, in_sha256)
    out_bytes = out_path.read_bytes()
    out_sha256 = hashlib.sha256(out_bytes).hexdigest()

    # 2. Fresh OPC/XML integrity check on sanitized output
    after_opc_status = p2.verify_ooxml_opc_integrity(out_path)

    # 3. Independent post-sanitization re-audit
    if runtime == "node":
        after_struct = p2._run_node_ooxml_audit_raw(out_path, node_aud_bin, ext, canary=None, expected_bytes=len(out_bytes))
        after_canary = (
            p2._run_node_ooxml_audit_raw(out_path, node_aud_bin, ext, canary=canary, expected_bytes=len(out_bytes))["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )
    else:
        after_struct = p2._run_python_ooxml_audit_raw(out_path, py_src_dir, ext, canary=None, expected_bytes=len(out_bytes))
        after_canary = (
            p2._run_python_ooxml_audit_raw(out_path, py_src_dir, ext, canary=canary, expected_bytes=len(out_bytes))["signals"]["canary_found_in_ooxml"]
            if canary is not None
            else None
        )

    # 4. Independent raw XML/rels scan for purged secrets & preserved visible content
    purged_ok, leaked_found, visible_ok, missing_visible = _scan_ooxml_text_parts(
        out_path, forbidden_substrings, required_visible_substrings
    )

    return (
        {
            "changed": san_validated["changed"],
            "bytes_before": in_bytes,
            "bytes_after": len(out_bytes),
            "bytes_delta": len(out_bytes) - in_bytes,
            "after_sha256_12": out_sha256[:12],
            "before_risk_level": before_struct["risk_level"],
            "before_findings_count": len(before_struct["findings"]),
            "before_canary_found": before_canary,
            "after_risk_level": after_struct["risk_level"],
            "after_findings_count": len(after_struct["findings"]),
            "after_findings": list(after_struct["findings"]),
            "after_canary_found": after_canary,
            "after_opc_xml_status": after_opc_status,
            "raw_xml_secrets_purged": purged_ok,
            "raw_xml_leaked_substrings": leaked_found,
            "visible_content_preserved": visible_ok,
            "missing_visible_substrings": missing_visible,
            "operations_applied": dict(san_validated["operations_applied"]),
            "parts_removed": list(san_validated["parts_removed"]),
        },
        out_bytes,
    )


def run_ooxml_remediation_study(
    node_sanitize_bin: str | Path,
    node_audit_bin: str | Path,
    python_src_dir: str | Path,
    candidate_ref: str,
    fixtures_jsonl_path: Path = p2.FIXTURES_JSONL_PATH,
    corpus_dir: Path = p2.CORPUS_DIR,
    write_reports: bool = True,
) -> dict:
    if not shutil.which("node"):
        raise RuntimeError("node must be installed to run OOXML remediation study")

    spec_ids = [s[0] for s in REMEDIATION_SPECS]
    if (
        len(spec_ids) != EXPECTED_TOTAL_REMEDIATION_FIXTURES
        or len(set(spec_ids)) != EXPECTED_TOTAL_REMEDIATION_FIXTURES
        or set(spec_ids) != EXPECTED_REMEDIATION_IDS
    ):
        raise RuntimeError(
            f"REMEDIATION_SPECS must match the {EXPECTED_TOTAL_REMEDIATION_FIXTURES} canonical remediation IDs "
            f"({sorted(EXPECTED_REMEDIATION_IDS)!r}), got {spec_ids!r}"
        )

    archived_rows, _ = p2._load_archived_ooxml_corpus(fixtures_jsonl_path=fixtures_jsonl_path, corpus_dir=corpus_dir)
    archived_by_id = {r["id"]: r for r in archived_rows}
    adv_blobs = p2.generate_adversarial_ooxml_blobs(corpus_dir=corpus_dir)

    node_san_resolved = _validate_node_sanitize_entrypoint(node_sanitize_bin)
    node_aud_resolved = p2._validate_node_ooxml_entrypoint(node_audit_bin)
    py_dir = Path(python_src_dir).resolve(strict=True)

    node_prov = _collect_node_sanitize_provenance(node_san_resolved, node_aud_resolved)
    py_prov = _collect_python_sanitize_provenance(py_dir)

    case_rows: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for cid, suite, ext, group, expect_changed, canary, forbidden, required_vis in REMEDIATION_SPECS:
            if suite == "archived_corpus":
                in_path = archived_by_id[cid]["path"]
                in_raw = in_path.read_bytes()
            else:
                in_raw = adv_blobs[cid]
                in_path = td_path / f"{cid}.{ext}"
                in_path.write_bytes(in_raw)

            in_sha = hashlib.sha256(in_raw).hexdigest()
            in_opc = p2.verify_ooxml_opc_integrity(in_path)
            if in_opc != "ok":
                raise RuntimeError(f"Input fixture {cid} failed OPC/XML check: {in_opc}")

            out_node = td_path / f"{cid}.sanitized.node.{ext}"
            out_py = td_path / f"{cid}.sanitized.py.{ext}"

            node_res, node_bytes = _run_runtime_sanitize_case(
                "node",
                in_path,
                out_node,
                ext,
                len(in_raw),
                in_sha,
                canary,
                forbidden,
                required_vis,
                node_san_resolved,
                node_aud_resolved,
                py_dir,
            )
            py_res, py_bytes = _run_runtime_sanitize_case(
                "python",
                in_path,
                out_py,
                ext,
                len(in_raw),
                in_sha,
                canary,
                forbidden,
                required_vis,
                node_san_resolved,
                node_aud_resolved,
                py_dir,
            )

            bit_exact = node_bytes == py_bytes
            case_rows.append({
                "id": cid,
                "suite": suite,
                "format": ext,
                "group": group,
                "expect_changed": expect_changed,
                "expected_canary": canary,
                "before_bytes": len(in_raw),
                "before_sha256_12": in_sha[:12],
                "bit_exact_output_parity": bit_exact,
                "node": node_res,
                "python": py_res,
            })

    summary, same_git_commit = build_ooxml_remediation_summary(case_rows, node_prov, py_prov)
    report = {
        "study": "Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study",
        "methodology_boundary": (
            "100% deterministic, zero-PII synthetic OOXML corpus (5 archived DOCX/XLSX/PPTX corpus fixtures verified "
            "against data/fixtures.jsonl + 7 Phase 2 adversarial/control fixtures). Runs both zero-dependency sanitizers "
            "(Node.js ESM bin/sophon-ooxml-sanitize.mjs and isolated Python 3 stdlib sophon_pdf_audit.ooxml_sanitize) "
            f"under --preset {SANITIZE_PRESET}, then independently verifies bit-exact output ZIP parity, fresh OPC/XML "
            "integrity, post-sanitization security re-audit + explicit --canary purge, raw XML member scan, visible "
            "text/formula preservation, and clean-control non-modification."
        ),
        "candidate_label": candidate_ref,
        "node_provenance": node_prov,
        "python_provenance": py_prov,
        "same_git_commit": same_git_commit,
        "host_tool_versions": p2._host_tool_versions(),
        "summary": summary,
        "cases": case_rows,
    }

    if write_reports:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        OUT_MD_PATH.write_text(render_ooxml_remediation_markdown(report), encoding="utf-8")
    return report


def _format_remediation_metrics(inv: dict) -> str:
    return (
        f"`{inv['after_clean_count']}/{inv['total_cases']}` clean after, "
        f"`{inv['opc_valid_count']}/{inv['total_cases']}` OPC ok, "
        f"`{inv['canaries_purged_count']}/{inv['canary_total']}` canaries purged, "
        f"`{inv['raw_xml_purged_count']}/{inv['leak_total']}` raw XML purged, "
        f"`{inv['visible_preserved_count']}/{inv['total_cases']}` visible preserved, "
        f"`{inv['clean_controls_untouched_count']}/{inv['clean_control_total']}` clean controls untouched"
    )


def render_ooxml_remediation_markdown(report: dict) -> str:
    s = report["summary"]
    checks = s.get("verification_checks") or {}
    np = report.get("node_provenance") or {}
    pp = report.get("python_provenance") or {}
    tools = report.get("host_tool_versions") or {}
    gate_badge = "**PASS**" if s.get("verification_passed") else "**FAIL**"
    div_list = ", ".join(f"`{cid}`" for cid in s.get("divergent_output_ids", [])) or "none"

    node_commit = np.get("git_commit")
    py_commit = pp.get("git_commit")
    same_commit = bool(report.get("same_git_commit"))
    tool_summary = ", ".join(f"`{k}`: `{v}`" for k, v in tools.items())
    node_dirty_note = ", dirty=true" if np.get("git_dirty") else ""
    py_dirty_note = ", dirty=true" if pp.get("git_dirty") else ""
    commit_alignment = "same Git commit" if same_commit else "different/unverified Git commits"

    provenance_gate_ok = bool(
        checks.get("same_git_commit")
        and checks.get("clean_git_checkouts")
        and checks.get("tracked_head_sources_verified")
    )
    provenance_heading = "Verified Dual-Runtime Provenance" if provenance_gate_ok else "Unverified Dual-Runtime Provenance"
    node_digest_label = "7-file HEAD-verified digest" if np.get("tracked_head_verified") is True else "7-file unverified digest"
    py_digest_label = "HEAD-verified package digest" if pp.get("tracked_head_verified") is True else "unverified package digest"

    if s["bit_exact_output_matches"] == s["total_fixtures"] and s.get("verification_passed"):
        ni = s["node_invariants"]
        lead = (
            f"All **{s['bit_exact_output_rate']}** sanitized OOXML archives (DOCX, XLSX, PPTX) produced **byte-for-byte identical ZIP output** "
            f"across the zero-dependency Node.js ESM and Python 3 stdlib sanitizers (`--preset {s['preset']}`), reducing all "
            f"**{s['leak_fixtures']}/{s['leak_fixtures']}** leak-bearing fixtures to `clean (0 findings)` with "
            f"`{ni['canaries_purged_count']}/{ni['canary_total']}` canaries purged, "
            f"`{ni['opc_valid_count']}/{s['total_fixtures']}` OPC/XML-valid outputs, and "
            f"`{ni['visible_preserved_count']}/{s['total_fixtures']}` visible text/formula preservation."
        )
    elif s["bit_exact_output_matches"] == s["total_fixtures"]:
        failed_gates = [k for k, v in checks.items() if not v]
        lead = (
            f"**VERIFICATION FAILED**: Both runtimes produced byte-identical archives on **{s['bit_exact_output_rate']}** fixtures, "
            f"but verification gate(s) failed: `{'`, `'.join(failed_gates) or 'unknown'}`."
        )
    else:
        lead = (
            f"**OUTPUT PARITY MISMATCH DETECTED**: Only **{s['bit_exact_output_rate']}** sanitized OOXML outputs were byte-identical "
            f"between Node.js and Python (`{div_list}` diverged)."
        )

    lines = [
        "# Phase 2.1 OOXML Sanitization Remediation & Bit-Exact Cross-Runtime Parity Study",
        "",
        f"> **{provenance_heading} ({commit_alignment})**: Candidate label **`{report['candidate_label']}`** · "
        f"Node CLI `--version`: `{np.get('cli_version', 'unknown')}` ({node_digest_label} `{np.get('source_tree_sha256_12', 'n/a')}`, "
        f"Git HEAD `{node_commit or 'n/a'}`{node_dirty_note}) · Python CLI `--version`: `{pp.get('cli_version', 'unknown')}` "
        f"({py_digest_label} `{pp.get('source_tree_sha256_12', 'n/a')}`, Git HEAD `{py_commit or 'n/a'}`{py_dirty_note}). "
        f"Machine-readable data: [`ooxml-remediation-study.json`](ooxml-remediation-study.json).",
        "",
        lead,
        "",
        f"## 1. Remediation Summary ({s['total_fixtures']} Deterministic Synthetic OOXML Fixtures · `--preset {s['preset']}`)",
        "",
        "| Dimension | Measured Result |",
        "| --- | :---: |",
        f"| Total fixtures sanitized (`{s['leak_fixtures']}` leak-bearing + `{s['clean_control_fixtures']}` clean controls; expected `{EXPECTED_TOTAL_REMEDIATION_FIXTURES}`) | **`{s['total_fixtures']}`** (`{'PASS' if checks.get('expected_12_fixture_corpus_complete') else 'FAIL'}`) |",
        f"| Same clean tracked Git HEAD (`node` == `python`, `dirty=false`, HEAD bytes verified) | `{'PASS' if provenance_gate_ok else 'FAIL'}` |",
        f"| Bit-exact sanitized ZIP archive parity (Node SHA-256 == Python SHA-256) | **`{s['bit_exact_output_rate']}`** |",
        f"| Divergent sanitized outputs | {div_list} |",
        f"| Node CLI measured remediation ({_format_remediation_metrics(s['node_invariants'])}) | `{'PASS' if checks.get('node_all_remediation_invariants_passed') else 'FAIL'}` |",
        f"| Python stdlib CLI measured remediation ({_format_remediation_metrics(s['python_invariants'])}) | `{'PASS' if checks.get('python_all_remediation_invariants_passed') else 'FAIL'}` |",
        f"| Overall OOXML remediation verification gate | {gate_badge} |",
        "",
        f"## 2. Before-vs-After Sanitization Matrix ({s['total_fixtures']} Fixtures)",
        "",
        "| Case ID | Format · Group | Before (`risk` / `findings`) | After (`risk` / `findings`) | Canary (Before → After) | Bytes (Before → After) | Visible & OPC | Bit-Exact ZIP Parity |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in report["cases"]:
        n = r["node"]
        p = r["python"]
        before_cell = f"`{n['before_risk_level']}` ({n['before_findings_count']})"
        after_cell = (
            f"`{n['after_risk_level']}` ({n['after_findings_count']})"
            if (n["after_risk_level"] == p["after_risk_level"] and n["after_findings_count"] == p["after_findings_count"])
            else f"N:`{n['after_risk_level']}`({n['after_findings_count']}) / P:`{p['after_risk_level']}`({p['after_findings_count']})"
        )
        if r["expected_canary"] is None:
            can_cell = "`n/a`"
        else:
            b_c = "hit" if (n["before_canary_found"] and p["before_canary_found"]) else "miss"
            a_c = "purged" if (n["after_canary_found"] is False and p["after_canary_found"] is False) else "**SURVIVED**"
            can_cell = f"`{b_c}` → `{a_c}`"
        delta = n["bytes_delta"]
        sign = "+" if delta > 0 else ""
        bytes_cell = f"`{r['before_bytes']}` → `{n['bytes_after']}` ({sign}{delta})"
        vis_opc_ok = (
            n["visible_content_preserved"]
            and p["visible_content_preserved"]
            and n["after_opc_xml_status"] == "ok"
            and p["after_opc_xml_status"] == "ok"
            and n["raw_xml_secrets_purged"]
            and p["raw_xml_secrets_purged"]
        )
        vis_cell = "**OK**" if vis_opc_ok else "**FAIL**"
        par_cell = f"**BIT-EXACT** (`{n['after_sha256_12']}`)" if r["bit_exact_output_parity"] else f"**DIFF** (`{n['after_sha256_12']}` vs `{p['after_sha256_12']}`)"
        lines.append(
            f"| `{r['id']}` | `{r['format']}` · `{r['group']}` | {before_cell} | {after_cell} | {can_cell} | {bytes_cell} | {vis_cell} | {par_cell} |"
        )

    lines.extend([
        "",
        "## 3. Reproduce Locally",
        "",
        f"Recorded host environment: {tool_summary}." if tool_summary else "Requires `python3` and `node` on `PATH`.",
        "",
        "```bash",
    ])
    if same_commit and node_commit:
        lines.extend([
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-candidate",
            f"git -C /tmp/sophon-mcp-candidate checkout {node_commit}",
            "",
            "python3 scripts/run_ooxml_remediation_study.py \\",
            "  --node-sanitize-bin /tmp/sophon-mcp-candidate/bin/sophon-ooxml-sanitize.mjs \\",
            "  --node-audit-bin /tmp/sophon-mcp-candidate/bin/audit-ooxml.mjs \\",
            "  --python-src-dir /tmp/sophon-mcp-candidate/python \\",
            f"  --candidate-ref \"{report['candidate_label']}\"",
        ])
    else:
        lines.extend([
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-node",
            f"git -C /tmp/sophon-mcp-node checkout {node_commit or '<NODE_COMMIT_SHA>'}",
            "git clone https://github.com/Sophon-LLC/sophon-mcp.git /tmp/sophon-mcp-python",
            f"git -C /tmp/sophon-mcp-python checkout {py_commit or '<PYTHON_COMMIT_SHA>'}",
            "",
            "python3 scripts/run_ooxml_remediation_study.py \\",
            "  --node-sanitize-bin /tmp/sophon-mcp-node/bin/sophon-ooxml-sanitize.mjs \\",
            "  --node-audit-bin /tmp/sophon-mcp-node/bin/audit-ooxml.mjs \\",
            "  --python-src-dir /tmp/sophon-mcp-python/python \\",
            f"  --candidate-ref \"{report['candidate_label']}\"",
        ])
    lines.extend(["```", ""])
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run 12-fixture OOXML sanitization remediation & bit-exact parity study")
    ap.add_argument("--node-sanitize-bin", required=True, help="Path to canonical bin/sophon-ooxml-sanitize.mjs")
    ap.add_argument("--node-audit-bin", required=True, help="Path to canonical bin/audit-ooxml.mjs")
    ap.add_argument("--python-src-dir", required=True, help="Path to Python package root containing sophon_pdf_audit/")
    ap.add_argument("--candidate-ref", required=True, help="Caller-supplied label for candidate checkout")
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON/Markdown artifacts")
    args = ap.parse_args()
    rep = run_ooxml_remediation_study(
        node_sanitize_bin=args.node_sanitize_bin,
        node_audit_bin=args.node_audit_bin,
        python_src_dir=args.python_src_dir,
        candidate_ref=args.candidate_ref,
        write_reports=not args.no_write,
    )
    print(json.dumps(rep["summary"], indent=2))
    sys.exit(0 if rep["summary"]["verification_passed"] else 1)


if __name__ == "__main__":
    main()
