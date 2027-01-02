#!/usr/bin/env python3
"""Shared pure-stdlib helpers for deterministic PDF forensic hygiene studies (Phase 19+).

Zero external Python dependencies. Designed for reuse across future study harnesses
without rewriting historical Phase 1-18 scripts.
"""

from __future__ import annotations

import json
import math
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence


def strict_json_equal(a: Any, b: Any) -> bool:
    """Compare two JSON-compatible Python values with strict type and sign equality.

    Unlike Python's ``==``, this enforces:
    - ``type(a) is type(b)`` (so ``True != 1``, ``False != 0``, ``0 != 0.0``),
    - negative zero ``-0.0`` is NOT equal to ``0.0`` (preserving exact JSON serialization),
    - ``NaN`` is never equal to ``NaN``,
    - dicts compare exact key sets and recursively compare values,
    - lists compare exact length and element-wise order.
    """
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        if math.isnan(a) or math.isnan(b):
            return False
        return a == b and math.copysign(1.0, a) == math.copysign(1.0, b)
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(strict_json_equal(x, y) for x, y in zip(a, b))
    return a == b


def verify_committed_artifacts(
    json_path: Path | str,
    md_path: Path | str,
    *,
    render_markdown: Callable[[dict[str, Any]], str] | None = None,
    validate_report: Callable[[dict[str, Any]], None] | None = None,
    recompute_summary: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    summary_key: str = "summary",
) -> dict[str, Any]:
    """Fail-closed verifier validating committed JSON + Markdown study artifacts.

    Checks file presence, JSON parsing, optional structural validation, optional
    strict-typed summary recomputation parity, and optional byte-exact Markdown
    renderer parity. Returns the parsed JSON report dict on success.
    """
    jp = Path(json_path)
    mp = Path(md_path)
    if not jp.is_file():
        raise FileNotFoundError(f"Committed JSON artifact not found: {jp}")
    if not mp.is_file():
        raise FileNotFoundError(f"Committed Markdown artifact not found: {mp}")

    report = json.loads(jp.read_text(encoding="utf-8"))
    if type(report) is not dict:
        raise ValueError(f"Committed JSON root must be an object, got {type(report).__name__}")

    if validate_report is not None:
        validate_report(report)

    if recompute_summary is not None:
        if summary_key not in report:
            raise ValueError(f"Committed JSON missing required summary key: {summary_key!r}")
        recomputed = recompute_summary(report)
        if not strict_json_equal(report[summary_key], recomputed):
            raise ValueError(
                f"Committed {summary_key!r} drifted from recomputed summary (strict JSON equality failed)"
            )

    if render_markdown is not None:
        expected_md = render_markdown(report)
        actual_md = mp.read_text(encoding="utf-8")
        if actual_md != expected_md:
            raise ValueError(f"Committed Markdown artifact drifted from deterministic renderer: {mp}")

    return report


def parse_p5_pgm(raw: bytes) -> tuple[int, int, bytes]:
    """Parse an 8-bit binary P5 PGM grayscale bitmap produced by ``pdftoppm -gray``."""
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
    if not all(tok.isascii() and tok.isdigit() for tok in tokens):
        raise ValueError(f"Invalid P5 PGM header integers: {tokens!r}")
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
    threshold: int = 10,
) -> tuple[int, int]:
    """Return ``(ink_pixels, diff_pixels_vs_clean)`` for equal-length 8-bit grayscale arrays."""
    if len(pixels) != len(clean_pixels):
        raise ValueError(f"Bitmap size mismatch: {len(pixels)} vs {len(clean_pixels)}")
    if type(threshold) is not int or threshold < 0 or threshold > 255:
        raise ValueError(f"Invalid pixel threshold: {threshold!r}")
    ink_cutoff = 255 - threshold
    ink = sum(1 for v in pixels if v < ink_cutoff)
    diff = sum(1 for a, b in zip(pixels, clean_pixels) if abs(a - b) > threshold)
    return ink, diff


def run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Path | str | None = None,
    check: bool = True,
    timeout: float | None = None,
    input_bytes: bytes | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a subprocess command capturing raw stdout/stderr bytes deterministically."""
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd is not None else None,
        input=input_bytes,
        capture_output=True,
        check=False,
        timeout=timeout,
        env=dict(env) if env is not None else None,
    )
    if check and proc.returncode != 0:
        stderr_preview = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout_preview = proc.stdout.decode("utf-8", errors="replace").strip()
        detail = stderr_preview or stdout_preview or "(no output)"
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n{detail}")
    return proc


def require_tools(
    tool_specs: Sequence[tuple[str, Sequence[str]]] | Mapping[str, Sequence[str]],
) -> dict[str, str]:
    """Verify every required CLI tool is on PATH and return its first version line."""
    items = list(tool_specs.items()) if isinstance(tool_specs, Mapping) else list(tool_specs)
    versions: dict[str, str] = {}
    for tool, args in items:
        if not shutil.which(tool):
            raise RuntimeError(f"Required CLI tool not found on PATH: {tool}")
        proc = run_cmd(args, check=False)
        combined = (
            proc.stdout.decode("utf-8", errors="replace")
            + "\n"
            + proc.stderr.decode("utf-8", errors="replace")
        ).strip().splitlines()
        first_line = next((line.strip() for line in combined if line.strip()), "unknown")
        versions[tool] = first_line
    return versions


def build_minimal_pdf_17(
    objects: Mapping[int, bytes],
    *,
    root_id: int = 1,
    info_id: int | None = None,
    extra_trailer: str = "",
) -> bytes:
    """Assemble a deterministic, cross-reference-valid PDF 1.7 binary from indirect objects."""
    if not objects:
        raise ValueError("objects mapping must be non-empty")
    for obj_id, body in objects.items():
        if type(obj_id) is not int or obj_id <= 0:
            raise ValueError(f"PDF object numbers must be positive ints, got {obj_id!r}")
        if not isinstance(body, (bytes, bytearray)):
            raise TypeError(f"PDF object {obj_id} body must be bytes, got {type(body).__name__}")
    if type(root_id) is not int or root_id <= 0:
        raise ValueError(f"root_id must be a positive int, got {root_id!r}")
    if info_id is not None and (type(info_id) is not int or info_id <= 0):
        raise ValueError(f"info_id must be a positive int or None, got {info_id!r}")
    if root_id not in objects:
        raise ValueError(f"root_id={root_id} missing from objects")
    if info_id is not None and info_id not in objects:
        raise ValueError(f"info_id={info_id} missing from objects")

    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += f"{num} 0 obj\n".encode("ascii") + bytes(objects[num]) + b"\nendobj\n"

    xref_pos = len(out)
    size = max(objects) + 1
    out += f"xref\n0 {size}\n0000000000 65535 f \n".encode("ascii")
    for num in range(1, size):
        if num in offsets:
            out += f"{offsets[num]:010d} 00000 n \n".encode("ascii")
        else:
            out += b"0000000000 65535 f \n"

    trailer_parts = [f"/Size {size}", f"/Root {root_id} 0 R"]
    if info_id is not None:
        trailer_parts.append(f"/Info {info_id} 0 R")
    if extra_trailer.strip():
        trailer_parts.append(extra_trailer.strip())
    trailer = " ".join(trailer_parts)
    out += f"trailer\n<< {trailer} >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    return bytes(out)
