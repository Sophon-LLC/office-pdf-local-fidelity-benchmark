#!/usr/bin/env python3
"""Dynamic Master Forensic Matrix Aggregator & ReadTheDocs Study Mirror.

Discovers and aggregates ALL empirical study JSON reports in ``results/*.json``
(excluding ``master-forensic-matrix.json`` itself) via a schema adapter supporting
both early (``results``/``experiments``/``cases``/``fixtures``/``detection_cases``)
and modern (``scenarios``/``study_id``/``summary.pipelines``/``summary.stages``)
formats with zero hardcoded study counts.

Generates deterministically (byte-for-byte reproducible):
  1. ``results/master-forensic-matrix.json``
  2. ``results/MASTER-FORENSIC-MATRIX.md``
  3. ``docs/MASTER_FORENSIC_MATRIX.md``
  4. ``docs/studies/<REPORT>.md`` mirrors for every report in ``results/*.md``
     with rewritten relative links so ReadTheDocs has zero broken links.

Pure Python 3 stdlib; zero external dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _pdf_study_lib import strict_json_equal  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_RESULTS_DIR = REPO_ROOT / "results"
DEFAULT_DOCS_DIR = REPO_ROOT / "docs"

MATRIX_JSON_FILENAME = "master-forensic-matrix.json"
MATRIX_MD_FILENAME = "MASTER-FORENSIC-MATRIX.md"
DOCS_MATRIX_MD_FILENAME = "MASTER_FORENSIC_MATRIX.md"
DOCS_STUDIES_SUBDIR = "studies"
SCHEMA_VERSION = "1.0.0"

GITHUB_REPO_BLOB_BASE = (
    "https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main"
)

_PHASE_RE = re.compile(r"phase[\s._-]*(\d+(?:\.\d+)?)", re.IGNORECASE)
_INLINE_CODE_OR_LINK_RE = re.compile(
    r"(?P<ticks>`+)(?!`).+?(?<!`)(?P=ticks)|(?P<prefix>!?\[[^\]]*\]\()(?P<url>[^)\s]+)(?P<suffix>[^)]*\))"
)
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")

PILLAR_ORDER = (
    "pdf-redaction-visual-deception",
    "pdf-crypto-structure-forensic-hygiene",
    "ooxml-fidelity-export-hygiene",
    "baseline-cross-runtime-parity",
)

PILLAR_LABELS = {
    "pdf-redaction-visual-deception": "PDF Redaction & Visual Deception",
    "pdf-crypto-structure-forensic-hygiene": "PDF Crypto, Structure & Forensic Hygiene",
    "ooxml-fidelity-export-hygiene": "OOXML Fidelity & Export Hygiene",
    "baseline-cross-runtime-parity": "Baseline & Cross-Runtime Parity",
}

_PILLAR2_KEYWORDS = (
    "sanitization-pipeline",
    "sanitization_pipeline",
    "pdf sanitization,",
    "encryption",
    "merge-split",
    "merge_split",
    "active-actions",
    "active_actions",
    "attachments",
    "incremental",
    "shadow-object",
    "shadow_object",
    "font-forensics",
    "font_forensics",
    "colorspace",
    "icc",
    "signature",
)

_VOLATILE_BASELINE_METRICS = frozenset(
    {"soffice_pdf_export_ok", "soffice_export_ms", "qpdf_check_clean", "pdftotext_canaries"}
)
_BASELINE_SOFFICE_FLAG_RE = re.compile(r"`soffice=(?:True|False|skipped)`")
_BASELINE_SOFFICE_MS_RE = re.compile(r", soffice_pdf=[0-9]+(?:\.[0-9]+)?ms")
_CLI_REM05_OUTCOME_RE = re.compile(
    r"\*\*`-[0-9]+(?:\.[0-9]+)?%` lossless\*\* \(`[0-9]+B → [0-9]+B`\)"
)
_CLI_REM05_FINDING_RE = re.compile(
    r"reduced file size from [0-9]+B to [0-9]+B \(-[0-9]+(?:\.[0-9]+)?%\)\."
)


def _extract_h1(md_path: Path) -> str | None:
    if not md_path.is_file():
        return None
    for line in md_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    return None


def _compute_stable_json_sha256_prefix(raw_bytes: bytes, data: dict[str, Any]) -> str:
    """Compute a deterministic 12-hex SHA-256 digest invariant to CI host-runtime volatility.

    CI runs ``scripts/audit_suite.py`` (without ``--roundtrip-soffice``) and
    ``scripts/benchmark_cli_remediations.py`` before ``unittest``, overwriting host-timing
    and qpdf-version compression fields in those two baseline JSONs. Normalize only those
    volatile host-runtime fields structurally; all immutable empirical study JSONs are
    hashed over their exact raw file bytes.
    """
    if (
        isinstance(data.get("results"), list)
        and "totalFixtures" in data
        and "toolsDetected" in data
    ):
        stable_results = []
        for row in data["results"]:
            if not isinstance(row, dict):
                stable_results.append(row)
                continue
            metrics = row.get("metrics")
            if isinstance(metrics, dict):
                clean_metrics = {
                    k: v for k, v in metrics.items() if k not in _VOLATILE_BASELINE_METRICS
                }
            else:
                clean_metrics = metrics
            stable_results.append({**row, "metrics": clean_metrics})
        normalized = {
            "totalFixtures": data.get("totalFixtures"),
            "passedFixtures": data.get("passedFixtures"),
            "failedFixtures": data.get("failedFixtures"),
            "results": stable_results,
        }
        canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()[:12]

    if isinstance(data.get("experiments"), list) and "allAssertionsPassed" in data:
        stable_exps = []
        for exp in data["experiments"]:
            if not isinstance(exp, dict):
                stable_exps.append(exp)
                continue
            if "expected_min_reduction_pct" in exp:
                red = exp.get("reduction_pct")
                min_red = exp.get("expected_min_reduction_pct")
                met = (
                    isinstance(red, (int, float))
                    and not isinstance(red, bool)
                    and isinstance(min_red, (int, float))
                    and not isinstance(min_red, bool)
                    and red >= min_red
                )
                stable_exps.append(
                    {
                        "id": exp.get("id"),
                        "fixture": exp.get("fixture"),
                        "command": exp.get("command"),
                        "orig_bytes": exp.get("orig_bytes"),
                        "expected_min_reduction_pct": min_red,
                        "reduction_met": met,
                    }
                )
            else:
                stable_exps.append(exp)
        normalized = {
            "allAssertionsPassed": data.get("allAssertionsPassed"),
            "experiments": stable_exps,
        }
        canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()[:12]

    return hashlib.sha256(raw_bytes).hexdigest()[:12]


def _normalize_volatile_host_md(md_filename: str, text: str) -> str:
    """Normalize CI-regenerated host-runtime fields when verifying baseline Markdown mirrors."""
    if md_filename == "BASELINE-REPORT.md":
        text = _BASELINE_SOFFICE_FLAG_RE.sub("`soffice=<host>`", text)
        text = _BASELINE_SOFFICE_MS_RE.sub("", text)
    elif md_filename == "CLI-REMEDIATION-MATRIX.md":
        text = _CLI_REM05_OUTCOME_RE.sub("**`-<pct>%` lossless** (`<orig>B → <comp>B`)", text)
        text = _CLI_REM05_FINDING_RE.sub(
            "reduced file size from <orig>B to <comp>B (-<pct>%).", text
        )
    return text


def _discover_report_md_map(results_dir: Path, json_files: list[Path]) -> dict[str, Path | None]:
    """Dynamically match each ``results/*.json`` to its companion ``results/*.md`` report."""
    md_files = sorted(
        p for p in results_dir.glob("*.md") if p.name != MATRIX_MD_FILENAME
    )
    md_by_lower_stem = {p.stem.lower(): p for p in md_files}
    md_contents = {p: p.read_text(encoding="utf-8") for p in md_files}

    assigned: dict[str, Path | None] = {}
    used_mds: set[Path] = set()

    # Pass 1: exact case-insensitive stem match
    for jf in json_files:
        match = md_by_lower_stem.get(jf.stem.lower())
        if match is not None:
            assigned[jf.name] = match
            used_mds.add(match)

    # Pass 2: explicit reference to JSON filename inside an unassigned Markdown report
    for jf in json_files:
        if jf.name in assigned:
            continue
        candidates = [p for p in md_files if p not in used_mds and jf.name in md_contents[p]]
        if len(candidates) == 1:
            assigned[jf.name] = candidates[0]
            used_mds.add(candidates[0])

    # Pass 3: shared leading hyphenated token prefix among remaining unassigned files
    for jf in json_files:
        if jf.name in assigned:
            continue
        j_tokens = jf.stem.lower().split("-")
        best_score = 0
        best_md: Path | None = None
        for p in md_files:
            if p in used_mds:
                continue
            m_tokens = p.stem.lower().split("-")
            common = 0
            for a, b in zip(j_tokens, m_tokens):
                if a == b:
                    common += 1
                else:
                    break
            if common > best_score:
                best_score = common
                best_md = p
        if best_md is not None and best_score >= 1:
            assigned[jf.name] = best_md
            used_mds.add(best_md)
        else:
            assigned[jf.name] = None

    return assigned


def _parse_phase_label(study_id: str, raw_study: str, title: str, stem: str) -> str | None:
    for text in (study_id, raw_study, title, stem):
        if not text:
            continue
        m = _PHASE_RE.search(text)
        if m:
            return m.group(1)
    return None


def _phase_sort_key(phase: str | None, stem: str) -> tuple[int, int, int, str]:
    if phase is None:
        return (0, 0, 0, stem)
    parts = phase.split(".")
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 else 0
    return (1, major, minor, stem)


def _classify_domain(
    stem: str, study_id: str, title: str, data: dict[str, Any]
) -> str:
    haystack = f"{stem} {study_id} {title}".lower()
    if "baseline" in haystack or ("totalFixtures" in data and "results" in data):
        return "corpus-baseline"
    if "ooxml" in haystack:
        return "ooxml"
    if "cross-runtime" in haystack or "cross_runtime" in haystack:
        return "cross-runtime"
    if "node_provenance" in data and "python_provenance" in data:
        return "cross-runtime"
    if any(tok in haystack for tok in ("pdf", "redaction", "remediation", "phase-1.1", "phase 1.1")):
        return "pdf"
    return "cross-runtime"


def _classify_pillar(domain: str, stem: str, study_id: str, title: str) -> str:
    if domain == "ooxml":
        return "ooxml-fidelity-export-hygiene"
    if domain in ("cross-runtime", "corpus-baseline"):
        return "baseline-cross-runtime-parity"
    haystack = f"{stem} {study_id} {title}".lower()
    if any(kw in haystack for kw in _PILLAR2_KEYWORDS):
        return "pdf-crypto-structure-forensic-hygiene"
    return "pdf-redaction-visual-deception"


def _extract_scenario_count(data: dict[str, Any], summary: dict[str, Any]) -> int:
    if isinstance(data.get("scenarios"), list):
        return len(data["scenarios"])
    if isinstance(data.get("cases"), list):
        return len(data["cases"])
    if isinstance(data.get("fixtures"), list):
        return len(data["fixtures"])
    if isinstance(data.get("detection_cases"), list):
        return len(data["detection_cases"])
    if isinstance(data.get("phase1_comparisons"), list):
        adv = data.get("adversarial_regressions")
        return len(data["phase1_comparisons"]) + (len(adv) if isinstance(adv, list) else 0)
    if isinstance(data.get("results"), list):
        return len(data["results"])
    if isinstance(data.get("experiments"), list):
        return len(data["experiments"])
    for key in ("total_scenarios", "total_cases", "total_fixtures", "phase1_total_cases"):
        val = summary.get(key)
        if type(val) is int:
            return val
    if type(data.get("totalFixtures")) is int:
        return int(data["totalFixtures"])
    return 0


def _extract_leak_count(data: dict[str, Any], summary: dict[str, Any]) -> int | None:
    for key in (
        "leak_scenarios",
        "leak_scenarios_count",
        "threat_scenarios",
        "stealth_scenarios",
        "threat_fixtures",
        "leak_cases",
        "leak_fixtures",
        "unsanitized_cases",
        "hidden_data_cases",
    ):
        val = summary.get(key)
        if type(val) is int:
            return val
    scenarios = data.get("scenarios")
    if isinstance(scenarios, list) and scenarios:
        if all(isinstance(s, dict) and "is_control" in s for s in scenarios):
            return sum(1 for s in scenarios if not s.get("is_control"))
        if all(isinstance(s, dict) and "is_clean_control" in s for s in scenarios):
            return sum(1 for s in scenarios if not s.get("is_clean_control"))
    return None


def _is_strict_number(v: Any) -> bool:
    return type(v) is int or type(v) is float


def _evaluate_experiment_passed(exp: dict[str, Any]) -> bool | None:
    checks: list[bool] = []
    if "expected_still_leaks" in exp:
        checks.append(exp.get("still_leaks") == exp["expected_still_leaks"])
    if "expected_min_reduction_pct" in exp:
        red = exp.get("reduction_pct")
        min_red = exp.get("expected_min_reduction_pct")
        checks.append(
            _is_strict_number(red) and _is_strict_number(min_red) and red >= min_red
        )
    if not checks:
        return None
    return all(checks)


def _extract_pass_metrics(
    data: dict[str, Any], summary: dict[str, Any], scenario_count: int
) -> tuple[int | None, bool | None]:
    passed_count: int | None = None
    for key in (
        "scenarios_passed",
        "cases_passed",
        "fixtures_passed_count",
        "expected_outcome_matches",
        "expectations_matched_count",
        "structured_parity_matches",
        "bit_exact_output_matches",
    ):
        val = summary.get(key)
        if type(val) is int:
            passed_count = val
            break
    if passed_count is None and type(data.get("passedFixtures")) is int:
        passed_count = int(data["passedFixtures"])
    if passed_count is None and isinstance(data.get("experiments"), list):
        exps = data["experiments"]
        if exps and all(isinstance(e, dict) for e in exps):
            evals = [_evaluate_experiment_passed(e) for e in exps]
            if all(r is not None for r in evals):
                passed_count = sum(1 for r in evals if r is True)
    if passed_count is None and type(summary.get("adversarial_passed_cases")) is int:
        p1_total = summary.get("phase1_total_cases")
        if type(p1_total) is int and summary.get("verification_passed") is True:
            passed_count = p1_total + int(summary["adversarial_passed_cases"])

    all_passed: bool | None = None
    for bkey in (
        "gate_passed",
        "verification_passed",
        "all_scenarios_match_expected",
    ):
        val = summary.get(bkey)
        if type(val) is bool:
            all_passed = val
            break
    if all_passed is None and type(data.get("allAssertionsPassed")) is bool:
        all_passed = bool(data["allAssertionsPassed"])
    if all_passed is None and type(data.get("failedFixtures")) is int:
        all_passed = int(data["failedFixtures"]) == 0
    if all_passed is None and passed_count is not None and scenario_count > 0:
        all_passed = passed_count == scenario_count
    return passed_count, all_passed


def _rate_entry(leaked: int, total: int, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    pct = round(100.0 * leaked / total, 1) if total > 0 else 0.0
    out: dict[str, Any] = {
        "leaked": leaked,
        "total": total,
        "survival_rate_pct": pct,
    }
    if extra:
        out.update(extra)
    return out


def _extract_pipeline_survival_rates(
    data: dict[str, Any], summary: dict[str, Any], leak_count: int | None
) -> dict[str, dict[str, Any]]:
    rates: dict[str, dict[str, Any]] = {}

    # 1. Modern Phase 11-18+ summary.pipelines dict
    sp = summary.get("pipelines")
    if isinstance(sp, dict) and sp:
        denom = leak_count or 0
        for pname, pvals in sp.items():
            if not isinstance(pvals, dict):
                continue
            leaked: int | None = None
            for lk in ("hidden_canary_leak_count", "threats_leaked", "threat_leak_count", "leaks_surviving"):
                if type(pvals.get(lk)) is int:
                    leaked = int(pvals[lk])
                    break
            if leaked is not None and denom > 0:
                extra: dict[str, Any] = {}
                if type(pvals.get("base_text_searchable_count")) is int:
                    extra["base_text_searchable_count"] = int(pvals["base_text_searchable_count"])
                rates[pname] = _rate_entry(leaked, denom, extra)
        if rates:
            return rates

    # 1b. Modern Phase 19+ summary.stages dict (excluding raw/original baseline stage)
    ss = summary.get("stages")
    if isinstance(ss, dict) and ss:
        denom = leak_count or 0
        for sname, svals in ss.items():
            if sname in ("original", "raw_ooxml", "raw") or not isinstance(svals, dict):
                continue
            leaked = None
            for lk in ("threat_leak_count", "hidden_canary_leak_count", "threats_leaked"):
                if type(svals.get(lk)) is int:
                    leaked = int(svals[lk])
                    break
            if leaked is not None and denom > 0:
                extra = {}
                if type(svals.get("visible_text_preserved_count")) is int:
                    extra["visible_text_preserved_count"] = int(svals["visible_text_preserved_count"])
                rates[sname] = _rate_entry(leaked, denom, extra)
        if rates:
            return rates

    # 2. Phase 4 top-level pipelines dict with threats_leaked / threats_total
    tp = data.get("pipelines")
    if isinstance(tp, dict) and tp:
        for pname, pvals in tp.items():
            if not isinstance(pvals, dict):
                continue
            if type(pvals.get("threats_leaked")) is int and type(pvals.get("threats_total")) is int:
                extra = {}
                if type(pvals.get("searchable_count")) is int:
                    extra["base_text_searchable_count"] = int(pvals["searchable_count"])
                rates[pname] = _rate_entry(
                    int(pvals["threats_leaked"]), int(pvals["threats_total"]), extra
                )
        if rates:
            return rates

    # 3. Phase 5 OOXML round-trip summary.pipeline_summary
    ps = summary.get("pipeline_summary")
    if isinstance(ps, dict) and ps and leak_count and leak_count > 0:
        for pname, pvals in ps.items():
            if not isinstance(pvals, dict):
                continue
            if type(pvals.get("hidden_data_persisted")) is int:
                persisted = int(pvals["hidden_data_persisted"])
                raw_downgraded = pvals.get("hidden_state_downgraded", 0)
                downgraded = int(raw_downgraded) if type(raw_downgraded) is int else 0
                surviving = persisted + downgraded
                rates[pname] = _rate_entry(
                    surviving,
                    leak_count,
                    {
                        "hidden_data_persisted": persisted,
                        "hidden_state_downgraded": downgraded,
                    },
                )
        if rates:
            return rates

    # 4. Phase 10 flat summary keys (*_hidden_canary_leaks)
    if leak_count and leak_count > 0:
        for k, v in summary.items():
            if k.endswith("_hidden_canary_leaks") and type(v) is int:
                pname = k[: -len("_hidden_canary_leaks")]
                rates[pname] = _rate_entry(int(v), leak_count)
        if rates:
            return rates

    # 5. Phase 9 flat summary keys (leak_*_surviving_count)
    if leak_count and leak_count > 0:
        for k, v in summary.items():
            if k.startswith("leak_") and k.endswith("_surviving_count") and type(v) is int:
                pname = k[len("leak_") : -len("_surviving_count")]
                rates[pname] = _rate_entry(int(v), leak_count)
        if rates:
            return rates

    # 6. Phase 8 flat summary keys (stealth_*_raw_surviving_count + vector_outline_surviving_count)
    if leak_count and leak_count > 0:
        for k, v in summary.items():
            if k.startswith("stealth_") and k.endswith("_raw_surviving_count") and type(v) is int:
                pname = k[len("stealth_") : -len("_raw_surviving_count")]
                raw_surv = int(v)
                vec_key = f"stealth_{pname}_vector_outline_surviving_count"
                vec_val = summary.get(vec_key)
                if type(vec_val) is int and vec_val > 0:
                    rates[pname] = _rate_entry(
                        raw_surv + vec_val,
                        leak_count,
                        {
                            "raw_surviving": raw_surv,
                            "vector_outline_surviving": vec_val,
                        },
                    )
                else:
                    rates[pname] = _rate_entry(raw_surv, leak_count)
        if rates:
            return rates

    return rates


def _extract_poppler_blind_spots(
    summary: dict[str, Any], leak_count: int | None
) -> dict[str, Any] | None:
    """Extract Poppler/extractor blind-spot highlights dynamically from summary metrics."""
    highlights: dict[str, Any] = {}
    per_pipeline: dict[str, dict[str, int]] = {}

    # Top-level summary blind-spot keys
    for k, v in summary.items():
        kl = k.lower()
        if type(v) is not int:
            continue
        # Phase 9 flat per-pipeline blind spot key -> place under by_pipeline.gs_pdfwrite_default
        if k == "pdfimages_blindspot_gs_pdfwrite_still_surviving_count":
            per_pipeline.setdefault("gs_pdfwrite_default", {})["pdfimages_blind_spot_count"] = v
            continue
        if (
            "blind_spot_count" in kl
            or "blindspot" in kl
            or "missed_by_pdftotext" in kl
        ):
            highlights[k] = v

    # Per-pipeline blind-spot keys inside summary.pipelines or summary.stages
    for container_key in ("pipelines", "stages"):
        container = summary.get(container_key)
        if not isinstance(container, dict):
            continue
        for pname, pvals in container.items():
            if not isinstance(pvals, dict):
                continue
            p_bs = {
                pk: int(pv)
                for pk, pv in pvals.items()
                if type(pv) is int and ("blind_spot_count" in pk.lower() or "blindspot" in pk.lower())
            }
            if p_bs:
                per_pipeline.setdefault(pname, {}).update(p_bs)

    if per_pipeline:
        highlights["by_pipeline"] = per_pipeline

    if not highlights:
        return None
    if leak_count is not None:
        highlights["leak_scenarios"] = leak_count
    return highlights


_PIPELINE_SHORT_NAMES = {
    "qpdf": "qpdf",
    "qpdf_rewrite": "qpdf",
    "qpdf_linearize": "qpdf-lin",
    "gs_pdfwrite_default": "gs-def",
    "gs_pdfwrite": "gs-def",
    "gs_pdfwrite_hardened": "gs-hard",
    "gs_pdfwrite_reencode_jpeg": "gs-reenc",
    "gs_pdfwrite_no_annots": "gs-noann",
    "gs_pdfwrite_noannots": "gs-noann",
    "gs_pdfwrite_no_mc": "gs-nomc",
    "gs_pdfwrite_pdf13": "gs-pdf13",
    "gs_pdfwrite_no_output_fonts": "gs-nofont",
    "gs_no_output_fonts": "gs-nofont",
    "gs_pdfwrite_srgb": "gs-srgb",
    "gs_pdfimage24": "img24",
    "gs_pdfimage24_raster": "img24",
    "gs_pdfimage24_view": "img24-v",
    "gs_pdfimage24_print": "img24-p",
    "ooxml_direct_resave": "ooxml",
    "odf_roundtrip": "odf",
    "legacy_bin_roundtrip": "bin97",
    "naive_body_xml_strip": "naive-xml",
    "soffice_pdf_export": "soffice-pdf",
    "strict_opc_media_sanitizer": "strict-opc",
}


def _summarize_blind_spot_cell(
    blind_spots: dict[str, Any] | None,
    pipeline_survival: dict[str, dict[str, Any]] | None = None,
) -> str:
    if not blind_spots:
        return "—"
    denom = blind_spots.get("leak_scenarios")
    parts: list[str] = []
    for k, v in blind_spots.items():
        if k in ("by_pipeline", "leak_scenarios") or type(v) is not int:
            continue
        label = (
            k.replace("original_", "")
            .replace("stealth_raw_only_missed_by_", "")
            .replace("_blind_spot_count", "")
            .replace("pdfimages_blindspot_source_missed_by_pdfimages_count", "pdfimages (source)")
            .replace("_count", "")
            .replace("_", " ")
        )
        if denom:
            parts.append(f"{label}: {v}/{denom}")
        else:
            parts.append(f"{label}: {v}")

    # Include per-pipeline blind spots when either no top-level source blind spot exists
    # (e.g. Phase 19 soffice_pdf_export) OR when a pipeline carries a specific extractor blind spot
    # (e.g. Phase 9 gs_pdfwrite_default pdfimages blind spot), always using THAT pipeline's leak count.
    by_pipe = blind_spots.get("by_pipeline")
    if isinstance(by_pipe, dict):
        include_pipelines = not parts or "pdfimages_blindspot_source_missed_by_pdfimages_count" in blind_spots
        if include_pipelines:
            for pname, pmetrics in by_pipe.items():
                if not isinstance(pmetrics, dict):
                    continue
                ptag = _PIPELINE_SHORT_NAMES.get(pname, pname)
                p_denom = None
                if pipeline_survival and pname in pipeline_survival:
                    p_denom = pipeline_survival[pname].get("leaked")
                for pk, pv in pmetrics.items():
                    if type(pv) is not int or pv <= 0:
                        continue
                    plabel = pk.replace("_blind_spot_count", "").replace("_", " ")
                    if type(p_denom) is int and p_denom > 0:
                        parts.append(f"{plabel} ({ptag}): {pv}/{p_denom}")
                    else:
                        parts.append(f"{plabel} ({ptag}): {pv}")

    return "; ".join(parts) if parts else "—"


def _summarize_pipeline_cell(rates: dict[str, dict[str, Any]]) -> str:
    if not rates:
        return "—"
    chunks = []
    for pname, info in rates.items():
        tag = _PIPELINE_SHORT_NAMES.get(pname, pname)
        chunks.append(f"{tag}:{info['leaked']}/{info['total']}")
    return " · ".join(chunks)


def build_matrix_data(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    docs_dir: Path = DEFAULT_DOCS_DIR,
) -> dict[str, Any]:
    """Dynamically scan ``results_dir/*.json`` and construct the master matrix payload."""
    json_files = sorted(
        p for p in results_dir.glob("*.json") if p.name != MATRIX_JSON_FILENAME
    )
    md_map = _discover_report_md_map(results_dir, json_files)

    entries: list[dict[str, Any]] = []
    for jf in json_files:
        raw_bytes = jf.read_bytes()
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            continue
        sha256_prefix = _compute_stable_json_sha256_prefix(raw_bytes, data)

        summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
        md_path = md_map.get(jf.name)
        md_h1 = _extract_h1(md_path) if md_path is not None else None

        raw_study_id = data.get("study_id")
        raw_study = data.get("study") if isinstance(data.get("study"), str) else ""
        if isinstance(raw_study_id, str) and raw_study_id.strip():
            study_id = raw_study_id.strip()
        elif raw_study and " " not in raw_study:
            study_id = raw_study
        else:
            study_id = jf.stem

        if md_h1:
            title = md_h1
        elif isinstance(data.get("title"), str) and data["title"].strip():
            title = data["title"].strip()
        elif raw_study and " " in raw_study:
            title = raw_study
        else:
            title = jf.stem.replace("-", " ").replace("_", " ").title()

        phase = _parse_phase_label(study_id, raw_study, title, jf.stem)
        domain = _classify_domain(jf.stem, study_id, title, data)
        pillar = _classify_pillar(domain, jf.stem, study_id, title)
        scenario_count = _extract_scenario_count(data, summary)
        leak_count = _extract_leak_count(data, summary)
        passed_count, all_passed = _extract_pass_metrics(data, summary, scenario_count)
        pipeline_survival = _extract_pipeline_survival_rates(data, summary, leak_count)
        poppler_blind_spots = _extract_poppler_blind_spots(summary, leak_count)

        report_rel = f"results/{md_path.name}" if md_path is not None else None
        docs_study_rel = (
            f"docs/{DOCS_STUDIES_SUBDIR}/{md_path.name}" if md_path is not None else None
        )

        entries.append(
            {
                "study_id": study_id,
                "phase": phase,
                "title": title,
                "domain": domain,
                "pillar": pillar,
                "scenario_count": scenario_count,
                "leak_scenario_count": leak_count,
                "passed_count": passed_count,
                "all_passed": all_passed,
                "pipeline_survival_rates": pipeline_survival,
                "poppler_blind_spots": poppler_blind_spots,
                "report_path": report_rel,
                "docs_study_path": docs_study_rel,
                "json_path": f"results/{jf.name}",
                "json_sha256_prefix": sha256_prefix,
                "_sort_key": _phase_sort_key(phase, jf.stem),
            }
        )

    entries.sort(key=lambda e: e["_sort_key"])
    for e in entries:
        e.pop("_sort_key", None)

    domain_counts: dict[str, int] = {
        "pdf": 0,
        "ooxml": 0,
        "cross-runtime": 0,
        "corpus-baseline": 0,
    }
    pillar_counts: dict[str, int] = {p: 0 for p in PILLAR_ORDER}
    total_scenarios = 0
    total_leak_scenarios = 0
    studies_with_pipeline_rates = 0
    studies_with_blind_spots = 0
    gated_studies_count = 0
    gated_studies_passed = 0
    ungated_studies_count = 0

    for e in entries:
        domain_counts[e["domain"]] = domain_counts.get(e["domain"], 0) + 1
        pillar_counts[e["pillar"]] = pillar_counts.get(e["pillar"], 0) + 1
        total_scenarios += int(e["scenario_count"])
        if type(e["leak_scenario_count"]) is int:
            total_leak_scenarios += int(e["leak_scenario_count"])
        if e["pipeline_survival_rates"]:
            studies_with_pipeline_rates += 1
        if e["poppler_blind_spots"]:
            studies_with_blind_spots += 1
        if e["all_passed"] is None:
            ungated_studies_count += 1
        else:
            gated_studies_count += 1
            if e["all_passed"] is True:
                gated_studies_passed += 1

    all_gated_studies_passed = (
        gated_studies_count > 0 and gated_studies_passed == gated_studies_count
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "generator": "scripts/build_master_matrix.py",
        "summary": {
            "total_studies": len(entries),
            "phased_studies": sum(1 for e in entries if e["phase"] is not None),
            "total_scenarios": total_scenarios,
            "total_leak_scenarios": total_leak_scenarios,
            "studies_with_pipeline_rates": studies_with_pipeline_rates,
            "studies_with_poppler_blind_spots": studies_with_blind_spots,
            "gated_studies_count": gated_studies_count,
            "gated_studies_passed": gated_studies_passed,
            "ungated_studies_count": ungated_studies_count,
            "all_gated_studies_passed": all_gated_studies_passed,
            "domain_counts": domain_counts,
            "pillar_counts": pillar_counts,
        },
        "studies": entries,
    }


def _short_title(title: str, max_len: int = 84) -> str:
    cleaned = re.sub(r"^Phase\s+\d+(?:\.\d+)?[:\s—–-]+", "", title, flags=re.IGNORECASE).strip()
    if not cleaned:
        cleaned = title
    if len(cleaned) <= max_len:
        return cleaned
    if " — " in cleaned:
        head = cleaned.split(" — ", 1)[0].strip()
        if 20 <= len(head) <= max_len:
            return head
    cut = cleaned[: max_len - 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    cut = cut.rstrip(" ,;:-—–(/")
    if cut.count("`") % 2 == 1:
        cut = cut[: cut.rfind("`")].rstrip(" ,;:-—–(/")
    if cut.count("(") > cut.count(")"):
        cut = cut[: cut.rfind("(")].rstrip(" ,;:-—–")
    return cut + "…"


def _format_gate_status(all_passed: bool | None) -> str:
    if all_passed is True:
        return "`PASS`"
    if all_passed is False:
        return "`FAIL`"
    return "`BASELINE`"


def render_master_markdown(matrix: dict[str, Any], *, target: str = "results") -> str:
    """Render deterministic Markdown for either ``results/`` or ``docs/``."""
    if target not in ("results", "docs"):
        raise ValueError(f"Unsupported render target: {target!r}")

    s = matrix["summary"]
    studies = matrix["studies"]

    def _report_link(entry: dict[str, Any]) -> str:
        rp = entry.get("report_path")
        if not rp:
            return f"`{entry['study_id']}`"
        md_name = Path(rp).name
        label = _short_title(entry["title"])
        if target == "results":
            return f"[{label}]({md_name})"
        return f"[{label}]({DOCS_STUDIES_SUBDIR}/{md_name})"

    def _json_link(entry: dict[str, Any]) -> str:
        jp = entry["json_path"]
        jname = Path(jp).name
        sha = entry["json_sha256_prefix"]
        if target == "results":
            return f"[`{sha}`]({jname})"
        return f"[`{sha}`]({GITHUB_REPO_BLOB_BASE}/{jp})"

    if s["ungated_studies_count"] > 0:
        gate_summary = (
            f"**{s['gated_studies_passed']}/{s['gated_studies_count']} GATED "
            f"{'PASS' if s['all_gated_studies_passed'] else 'FAIL'}** "
            f"(`{s['ungated_studies_count']}` ungated baseline)"
        )
    else:
        gate_summary = (
            f"**{s['gated_studies_passed']}/{s['gated_studies_count']} GATED "
            f"{'PASS' if s['all_gated_studies_passed'] else 'FAIL'}**"
        )

    dc = s["domain_counts"]
    lines: list[str] = [
        "# Master Forensic Matrix — Empirical PDF & OOXML Hygiene Suite",
        "",
        "> **Auto-Generated & Deterministically Verified**: Built dynamically from every JSON study in "
        f"`results/*.json` by `scripts/build_master_matrix.py` (`schema_version={matrix['schema_version']}`). "
        "Zero hardcoded counts or manual edits — adding a new study JSON automatically updates this matrix.",
        "",
        "## Aggregate Coverage Summary",
        "",
        "| Metric | Measured Value |",
        "| --- | ---: |",
        f"| Empirical Study Reports Aggregated | **{s['total_studies']}** (`{s['phased_studies']}` phased studies + `{s['total_studies'] - s['phased_studies']}` baseline/parity reports) |",
        f"| Total Deterministic Scenarios / Fixtures | **{s['total_scenarios']}** |",
        f"| Total Hidden-Leak / Threat Scenarios | **{s['total_leak_scenarios']}** |",
        f"| Studies with Multi-Pipeline Survival Rates | **{s['studies_with_pipeline_rates']}** |",
        f"| Studies Documenting Poppler / Extractor Blind Spots | **{s['studies_with_poppler_blind_spots']}** |",
        f"| Domain Split (`pdf` / `ooxml` / `cross-runtime` / `corpus-baseline`) | `{dc.get('pdf', 0)}` / `{dc.get('ooxml', 0)}` / `{dc.get('cross-runtime', 0)}` / `{dc.get('corpus-baseline', 0)}` |",
        f"| Committed Gate Status | {gate_summary} |",
        "",
        "---",
        "",
        "## Master Empirical Study Matrix",
        "",
        "| Phase | Domain | Study Report | Scenarios | Pipeline Leak Survival | Poppler / Tool Blind Spots | JSON SHA-256 |",
        "| :---: | :---: | --- | ---: | --- | --- | :---: |",
    ]

    for e in studies:
        phase_cell = f"`P{e['phase']}`" if e["phase"] else "`Base`"
        scen_cell = (
            f"`{e['scenario_count']}` ({e['leak_scenario_count']} leak)"
            if type(e["leak_scenario_count"]) is int
            else f"`{e['scenario_count']}`"
        )
        pipe_cell = _summarize_pipeline_cell(e["pipeline_survival_rates"])
        bs_cell = _summarize_blind_spot_cell(
            e["poppler_blind_spots"], e["pipeline_survival_rates"]
        )
        lines.append(
            f"| {phase_cell} | `{e['domain']}` | {_report_link(e)} | {scen_cell} | {pipe_cell} | {bs_cell} | {_json_link(e)} |"
        )

    lines.extend(["", "---", "", "## Pillar Synthesis", ""])

    for pillar_key in PILLAR_ORDER:
        p_studies = [e for e in studies if e["pillar"] == pillar_key]
        if not p_studies:
            continue
        p_scenarios = sum(int(e["scenario_count"]) for e in p_studies)
        lines.append(f"### {PILLAR_LABELS[pillar_key]} ({len(p_studies)} reports · {p_scenarios} scenarios)")
        lines.append("")
        lines.append("| Phase | Study | Scenarios | Status | Pipeline Survival Summary |")
        lines.append("| :---: | --- | ---: | :---: | --- |")
        for e in p_studies:
            phase_cell = f"`P{e['phase']}`" if e["phase"] else "`Base`"
            status_cell = _format_gate_status(e["all_passed"])
            pipe_cell = _summarize_pipeline_cell(e["pipeline_survival_rates"])
            lines.append(
                f"| {phase_cell} | {_report_link(e)} | `{e['scenario_count']}` | {status_cell} | {pipe_cell} |"
            )
        lines.append("")

    bs_studies = [e for e in studies if e["poppler_blind_spots"]]
    if bs_studies:
        lines.extend(
            [
                "---",
                "",
                "## Poppler & Standard-Extractor Blind-Spot Rollup",
                "",
                "Empirical proof that relying on standard CLI text/metadata extractors (`pdftotext`, `pdfimages`, `pdfdetach`, `pdfinfo`, `pdffonts`, `pdfsig`) leaves hidden payloads undetected even when raw PDF streams carry extractable secrets:",
                "",
                "| Phase | Study | Measured Blind Spots |",
                "| :---: | --- | --- |",
            ]
        )
        for e in bs_studies:
            phase_cell = f"`P{e['phase']}`" if e["phase"] else "`Base`"
            lines.append(
                f"| {phase_cell} | {_report_link(e)} | {_summarize_blind_spot_cell(e['poppler_blind_spots'], e['pipeline_survival_rates'])} |"
            )
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## Reproducible Regeneration & Strict Verification",
            "",
            "```bash",
            "# Regenerate master matrix JSON, Markdown, and ReadTheDocs study mirrors",
            "python3 scripts/build_master_matrix.py --write",
            "",
            "# Strictly verify byte-for-byte determinism across all generated artifacts",
            "python3 scripts/build_master_matrix.py --check",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _rewrite_links_outside_inline_code(line: str, replacer: Any) -> str:
    """Rewrite Markdown links while leaving inline backtick code spans untouched."""

    def _dispatch(match: re.Match[str]) -> str:
        if match.group("ticks") is not None:
            return match.group(0)
        return replacer(match)

    return _INLINE_CODE_OR_LINK_RE.sub(_dispatch, line)


def rewrite_study_markdown_for_docs(
    md_text: str,
    md_filename: str,
    known_study_mds: set[str],
) -> str:
    """Rewrite relative links from ``results/<NAME>.md`` for ``docs/studies/<NAME>.md``."""

    def _replace(match: re.Match[str]) -> str:
        prefix, url, suffix = match.group("prefix"), match.group("url"), match.group("suffix")
        if (
            url.startswith("http://")
            or url.startswith("https://")
            or url.startswith("mailto:")
            or url.startswith("#")
        ):
            return match.group(0)

        if "#" in url:
            path_part, anchor = url.split("#", 1)
            anchor_suffix = f"#{anchor}"
        else:
            path_part, anchor_suffix = url, ""

        if path_part in known_study_mds:
            return f"{prefix}{path_part}{anchor_suffix}{suffix}"
        if path_part.startswith("results/") and path_part[len("results/") :] in known_study_mds:
            return f"{prefix}{path_part[len('results/'):]}{anchor_suffix}{suffix}"

        if path_part.startswith("../docs/"):
            rel_in_docs = path_part[len("../docs/") :]
            return f"{prefix}../{rel_in_docs}{anchor_suffix}{suffix}"

        if "/" not in path_part and path_part.endswith(".json"):
            return f"{prefix}{GITHUB_REPO_BLOB_BASE}/results/{path_part}{anchor_suffix}{suffix}"

        if path_part.startswith("../"):
            repo_rel = path_part[len("../") :]
            return f"{prefix}{GITHUB_REPO_BLOB_BASE}/{repo_rel}{anchor_suffix}{suffix}"

        cleaned = path_part.removeprefix("./")
        if cleaned.startswith("results/"):
            return f"{prefix}{GITHUB_REPO_BLOB_BASE}/{cleaned}{anchor_suffix}{suffix}"
        return f"{prefix}{GITHUB_REPO_BLOB_BASE}/results/{cleaned}{anchor_suffix}{suffix}"

    rewritten_lines: list[str] = []
    in_fence_char: str | None = None
    in_fence_len = 0
    for line in md_text.splitlines():
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if in_fence_char is None:
                in_fence_char = marker[0]
                in_fence_len = len(marker)
            elif marker[0] == in_fence_char and len(marker) >= in_fence_len:
                in_fence_char = None
                in_fence_len = 0
            rewritten_lines.append(line)
            continue
        if in_fence_char is not None:
            rewritten_lines.append(line)
        else:
            rewritten_lines.append(_rewrite_links_outside_inline_code(line, _replace))

    banner = (
        f"> **ReadTheDocs Mirror**: [Home](../index.md) · "
        f"[Master Forensic Matrix](../{DOCS_MATRIX_MD_FILENAME}) · "
        f"[Source Markdown on GitHub]({GITHUB_REPO_BLOB_BASE}/results/{md_filename})"
    )

    out_lines: list[str] = []
    inserted = False
    for line in rewritten_lines:
        out_lines.append(line)
        if not inserted and line.startswith("# "):
            out_lines.append("")
            out_lines.append(banner)
            inserted = True
    if not inserted:
        out_lines = [banner, ""] + out_lines

    return "\n".join(out_lines).rstrip("\n") + "\n"


def compute_docs_study_mirrors(results_dir: Path = DEFAULT_RESULTS_DIR) -> dict[str, str]:
    """Compute exact expected content for every mirrored ``docs/studies/<REPORT>.md``."""
    md_files = sorted(
        p for p in results_dir.glob("*.md") if p.name != MATRIX_MD_FILENAME
    )
    known_names = {p.name for p in md_files}
    mirrors: dict[str, str] = {}
    for p in md_files:
        raw = p.read_text(encoding="utf-8")
        mirrors[p.name] = rewrite_study_markdown_for_docs(raw, p.name, known_names)
    return mirrors


def sync_docs_studies(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    docs_dir: Path = DEFAULT_DOCS_DIR,
) -> list[Path]:
    """Write all ``docs/studies/*.md`` mirrors and prune stale mirrored files."""
    studies_dir = docs_dir / DOCS_STUDIES_SUBDIR
    studies_dir.mkdir(parents=True, exist_ok=True)
    mirrors = compute_docs_study_mirrors(results_dir)

    written: list[Path] = []
    for name, content in mirrors.items():
        dest = studies_dir / name
        dest.write_text(content, encoding="utf-8", newline="\n")
        written.append(dest)

    for existing in sorted(studies_dir.glob("*.md")):
        if existing.name not in mirrors:
            existing.unlink()
    return written


def check_docs_studies(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    docs_dir: Path = DEFAULT_DOCS_DIR,
) -> list[str]:
    """Verify ``docs/studies/*.md`` byte-for-byte parity; return list of drift errors."""
    errors: list[str] = []
    studies_dir = docs_dir / DOCS_STUDIES_SUBDIR
    mirrors = compute_docs_study_mirrors(results_dir)
    if not studies_dir.is_dir():
        return [f"Missing docs studies mirror directory: {studies_dir}"]

    existing = {p.name for p in studies_dir.glob("*.md")}
    expected = set(mirrors.keys())
    for missing in sorted(expected - existing):
        errors.append(f"Missing mirrored study doc: {studies_dir / missing}")
    for extra in sorted(existing - expected):
        errors.append(f"Stale mirrored study doc not in results/: {studies_dir / extra}")
    for name in sorted(expected & existing):
        actual = (studies_dir / name).read_text(encoding="utf-8")
        expected_text = mirrors[name]
        if actual != expected_text:
            if _normalize_volatile_host_md(name, actual) != _normalize_volatile_host_md(
                name, expected_text
            ):
                errors.append(f"Mirrored study doc drifted: {studies_dir / name}")
    return errors


def write_all_artifacts(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    docs_dir: Path = DEFAULT_DOCS_DIR,
) -> dict[str, Any]:
    """Generate and write master matrix JSON, Markdown reports, and docs study mirrors."""
    matrix = build_matrix_data(results_dir, docs_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    docs_dir.mkdir(parents=True, exist_ok=True)

    json_text = json.dumps(matrix, indent=2) + "\n"
    (results_dir / MATRIX_JSON_FILENAME).write_text(json_text, encoding="utf-8", newline="\n")
    (results_dir / MATRIX_MD_FILENAME).write_text(
        render_master_markdown(matrix, target="results"), encoding="utf-8", newline="\n"
    )
    (docs_dir / DOCS_MATRIX_MD_FILENAME).write_text(
        render_master_markdown(matrix, target="docs"), encoding="utf-8", newline="\n"
    )
    sync_docs_studies(results_dir, docs_dir)
    return matrix


def verify_all_artifacts(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    docs_dir: Path = DEFAULT_DOCS_DIR,
) -> dict[str, Any]:
    """Fail-closed verification of master matrix JSON, Markdown, and docs study mirrors."""
    expected_matrix = build_matrix_data(results_dir, docs_dir)
    expected_json_text = json.dumps(expected_matrix, indent=2) + "\n"
    expected_results_md = render_master_markdown(expected_matrix, target="results")
    expected_docs_md = render_master_markdown(expected_matrix, target="docs")

    errors: list[str] = []

    json_path = results_dir / MATRIX_JSON_FILENAME
    if not json_path.is_file():
        errors.append(f"Missing {json_path}")
    else:
        actual_json_text = json_path.read_text(encoding="utf-8")
        try:
            actual_obj = json.loads(actual_json_text)
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in {json_path}: {exc}")
        else:
            if not strict_json_equal(actual_obj, expected_matrix):
                errors.append(f"Strict JSON mismatch in {json_path}")
            elif actual_json_text != expected_json_text:
                errors.append(f"Formatting drift in {json_path}")

    res_md_path = results_dir / MATRIX_MD_FILENAME
    if not res_md_path.is_file():
        errors.append(f"Missing {res_md_path}")
    elif res_md_path.read_text(encoding="utf-8") != expected_results_md:
        errors.append(f"Markdown drift in {res_md_path}")

    docs_md_path = docs_dir / DOCS_MATRIX_MD_FILENAME
    if not docs_md_path.is_file():
        errors.append(f"Missing {docs_md_path}")
    elif docs_md_path.read_text(encoding="utf-8") != expected_docs_md:
        errors.append(f"Markdown drift in {docs_md_path}")

    errors.extend(check_docs_studies(results_dir, docs_dir))

    if errors:
        raise ValueError("Master matrix verification failed:\n- " + "\n- ".join(errors))
    return expected_matrix


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or strictly verify the Master Forensic Matrix and ReadTheDocs study mirrors."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write",
        action="store_true",
        help="Write master-forensic-matrix.json, MASTER-FORENSIC-MATRIX.md, docs/MASTER_FORENSIC_MATRIX.md, and docs/studies/*.md.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Strictly verify byte-for-byte parity of all generated artifacts and docs/studies/*.md.",
    )
    mode.add_argument(
        "--sync-docs-studies",
        action="store_true",
        help="Mirror results/*.md into docs/studies/*.md only (automatically included in --write and verified by --check).",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=DEFAULT_RESULTS_DIR,
        help="Override results directory (default: repo results/).",
    )
    parser.add_argument(
        "--docs-dir",
        type=Path,
        default=DEFAULT_DOCS_DIR,
        help="Override docs directory (default: repo docs/).",
    )
    args = parser.parse_args(argv)

    if args.write:
        matrix = write_all_artifacts(args.results_dir, args.docs_dir)
        s = matrix["summary"]
        print(
            f"Wrote Master Forensic Matrix ({s['total_studies']} studies, "
            f"{s['total_scenarios']} scenarios) and synced docs/studies/."
        )
        return 0

    if args.sync_docs_studies:
        written = sync_docs_studies(args.results_dir, args.docs_dir)
        print(f"Synced {len(written)} study reports into {args.docs_dir / DOCS_STUDIES_SUBDIR}.")
        return 0

    try:
        matrix = verify_all_artifacts(args.results_dir, args.docs_dir)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    s = matrix["summary"]
    print(
        f"Verified Master Forensic Matrix ({s['total_studies']} studies, "
        f"{s['total_scenarios']} scenarios) and docs/studies/ mirrors."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
