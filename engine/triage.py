"""
Crash triage pipeline:
  crash file → afl-tmin (minimize) → run target → parse ASAN → stack hash → dedup
"""

import asyncio
import hashlib
import re
import shlex
import time
import uuid
from pathlib import Path
from typing import Optional

from store import CrashReport

# ── ASAN output parser ─────────────────────────────────────────────────────
_ERROR_RE   = re.compile(r"ERROR: \S+: ([a-z_\-]+) on address", re.I)
_SEGV_RE    = re.compile(r"ERROR: \S+: (SEGV|access-violation|null-dereference)", re.I)
_SUMMARY_RE = re.compile(r"SUMMARY: \S+: (.+)")
_FRAME_RE   = re.compile(r"#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)")
_FRAME2_RE  = re.compile(r"#\d+\s+0x[0-9a-f]+\s+(\S+)\s+")  # without "in"

_SEVERITY_MAP = {
    "heap-use-after-free":     "PROBABLY_EXPLOITABLE",
    "heap-buffer-overflow":    "PROBABLY_EXPLOITABLE",
    "stack-buffer-overflow":   "PROBABLY_EXPLOITABLE",
    "global-buffer-overflow":  "PROBABLY_EXPLOITABLE",
    "use-after-return":        "PROBABLY_EXPLOITABLE",
    "double-free":             "EXPLOITABLE",
    "SEGV":                    "UNKNOWN",
    "null-dereference":        "PROBABLY_NOT_EXPLOITABLE",
    "stack-overflow":          "PROBABLY_NOT_EXPLOITABLE",
    "negative-size-param":     "PROBABLY_EXPLOITABLE",
    "undefined-behavior":      "PROBABLY_NOT_EXPLOITABLE",
    "integer-overflow":        "PROBABLY_NOT_EXPLOITABLE",
}


def parse_asan_output(output: str) -> dict:
    """Extract error_type, summary, stack_frames, severity from ASAN stderr."""
    error_type = "unknown"
    summary    = ""
    frames     = []

    m = _ERROR_RE.search(output)
    if m:
        error_type = m.group(1).lower()
    else:
        m = _SEGV_RE.search(output)
        if m:
            error_type = m.group(1).upper()

    m = _SUMMARY_RE.search(output)
    if m:
        summary = m.group(1).strip()

    # collect stack frames
    for m in _FRAME_RE.finditer(output):
        fn = m.group(1)
        if fn not in ("??", "<unknown>") and not fn.startswith("__asan"):
            frames.append(fn)
        if len(frames) >= 8:
            break

    if not frames:
        for m in _FRAME2_RE.finditer(output):
            fn = m.group(1)
            if not fn.startswith("0x") and fn not in ("??",):
                frames.append(fn)
            if len(frames) >= 8:
                break

    severity = _SEVERITY_MAP.get(error_type, "UNKNOWN")

    return {
        "error_type": error_type,
        "summary":    summary or f"{error_type} crash",
        "frames":     frames,
        "severity":   severity,
    }


def stack_hash(frames: list[str]) -> str:
    """Stable dedup key: SHA256 of first 4 unique function names."""
    sig = "|".join(frames[:4]) if frames else "unknown"
    return hashlib.sha256(sig.encode()).hexdigest()[:16]


# ── afl-tmin integration ───────────────────────────────────────────────────
async def minimize_crash(
    crash_file: Path,
    target_binary: str,
    out_dir: Path,
    timeout_ms: int = 5000,
) -> Optional[Path]:
    """Run afl-tmin on crash_file, return minimized file path (or None on fail)."""
    import shutil
    if not shutil.which("afl-tmin"):
        return None

    min_file = out_dir / f"min_{crash_file.name}"
    cmd = (
        f"afl-tmin -t {timeout_ms} -i {shlex.quote(str(crash_file))} "
        f"-o {shlex.quote(str(min_file))} -- {shlex.quote(target_binary)} @@"
    )
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(proc.communicate(), timeout=120)
        return min_file if min_file.exists() else None
    except Exception:
        return None


# ── Full triage pipeline ───────────────────────────────────────────────────
async def triage_crash(
    crash_file: Path,
    target_binary: str,
    job_id: str,
    workdir: str,
    known_hashes: set[str],
) -> Optional[CrashReport]:
    """
    1. Minimize crash with afl-tmin
    2. Run target with minimized crash → capture ASAN output
    3. Parse ASAN output
    4. Compute stack hash, check for duplicates
    5. Return CrashReport or None (if duplicate)
    """
    out_dir = Path(workdir) / "crashes_min"
    out_dir.mkdir(exist_ok=True)

    original_size = crash_file.stat().st_size

    # Step 1: minimize (best-effort, don't fail if missing)
    min_file = await minimize_crash(crash_file, target_binary, out_dir)
    if not min_file or not min_file.exists():
        min_file = crash_file
    minimized_size = min_file.stat().st_size

    # Step 2: run target to get ASAN output
    asan_output = await _run_for_asan(target_binary, min_file)

    # Step 3: parse
    parsed = parse_asan_output(asan_output)
    frames = parsed["frames"]

    # Step 4: dedup
    sh = stack_hash(frames)
    if sh in known_hashes:
        return None   # duplicate

    known_hashes.add(sh)

    # Extract signal from filename: id:...,sig:11,...
    signal = 0
    for part in crash_file.name.split(","):
        if part.startswith("sig:"):
            try:
                signal = int(part[4:])
            except ValueError:
                pass

    report = CrashReport(
        id=str(uuid.uuid4())[:8],
        job_id=job_id,
        filename=crash_file.name,
        signal=signal,
        error_type=parsed["error_type"],
        summary=parsed["summary"],
        stack_hash=sh,
        stack_frames=frames,
        original_size=original_size,
        minimized_size=minimized_size,
        severity=parsed["severity"],
        found_at=time.time(),
        triaged=True,
    )
    report.save(workdir)
    return report


async def _run_for_asan(target: str, crash_file: Path) -> str:
    """Run target with crash_file, capture stderr (ASAN output)."""
    cmd = f"{shlex.quote(target)} {shlex.quote(str(crash_file))}"
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env={**__import__("os").environ, "ASAN_OPTIONS": "abort_on_error=0"},
        )
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
        return stderr.decode(errors="replace") if stderr else ""
    except Exception:
        return ""
